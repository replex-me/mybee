import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { httpError, resolveBinary } from "./shared.mjs";

const SECRET_KEY_RE = /^[A-Za-z0-9._:/-]{1,120}$/;

/**
 * Resolve `age` or `age-keygen` across Apple Silicon Homebrew, Intel Homebrew, and standard Linux paths.
 * @param {"age"|"age-keygen"} [name]
 * @returns {string | null}
 */
export function resolveAgeBinary(name = "age") {
  return resolveBinary(name, [`/opt/homebrew/bin/${name}`, `/usr/local/bin/${name}`, `/usr/bin/${name}`]);
}

function sanitizedVaultEnv() {
  return {
    HOME: os.homedir(),
    PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
    LANG: "en_US.UTF-8",
  };
}

/**
 * Blind Credential Vault.
 * Secrets stay outside LLM/CLI process environments and are loaded strictly per broker execution.
 */
export class BlindVault {
  /**
   * @param {{ ageFile?: string, ageKeyFile?: string, memoryOverrides?: Record<string, string>, allowKeychain?: boolean }} [opts]
   */
  constructor(opts = {}) {
    this.ageFile = opts.ageFile || "";
    this.ageKeyFile = opts.ageKeyFile || "";
    this.memoryOverrides = new Map(Object.entries(opts.memoryOverrides || {}));
    this.allowKeychain = opts.allowKeychain !== false && process.platform === "darwin";
    this._recentSecrets = new Set();
    this._shortSecrets = new Set();
    for (const [k, v] of this.memoryOverrides.entries()) {
      this._trackSecretValue(k, v);
    }
  }

  /**
   * Track secret raw, URL-encoded, and Base64 forms for thorough scrubbing while skipping routing identifiers.
   * @param {string} key
   * @param {string} value
   */
  _trackSecretValue(key, value) {
    if (!key || !value || typeof value !== "string") return;
    if (/from_address|sender_email|public_/i.test(key)) return;
    const trimmed = value.trim();
    if (!trimmed) return;
    if (value.length < 6) {
      this._shortSecrets.add(value);
      if (trimmed !== value) this._shortSecrets.add(trimmed);
      return;
    }
    this._recentSecrets.add(value);
    const urlEnc = encodeURIComponent(value);
    if (urlEnc.length >= 8) this._recentSecrets.add(urlEnc);
    const b64 = Buffer.from(value, "utf8").toString("base64");
    if (b64.length >= 8) this._recentSecrets.add(b64);
    const b64url = Buffer.from(value, "utf8").toString("base64url");
    if (b64url.length >= 8) this._recentSecrets.add(b64url);
  }

  /**
   * Store a secret reference in memory (tests) or macOS Keychain.
   * @param {string} key
   * @param {string} value
   */
  setSecret(key, value) {
    assertValidKey(key);
    const str = String(value);
    this.memoryOverrides.set(key, str);
    this._trackSecretValue(key, str);
  }

  /**
   * Resolve a credential value strictly at execution time. Never expose raw output directly to CLI prompts.
   * Lookup order: test memory override -> age-encrypted JSON vault -> macOS Keychain.
   * @param {string} key
   * @returns {string | null}
   */
  getSecret(key) {
    assertValidKey(key);
    if (this.memoryOverrides.has(key)) {
      return this.memoryOverrides.get(key) ?? null;
    }

    if (this.ageFile && this.ageKeyFile && fs.existsSync(this.ageFile) && fs.existsSync(this.ageKeyFile)) {
      const ageBin = resolveAgeBinary("age");
      if (ageBin) {
        try {
          const raw = execFileSync(ageBin, ["-d", "-i", this.ageKeyFile, this.ageFile], {
            encoding: "utf8",
            timeout: 4000,
            env: sanitizedVaultEnv(),
          });
          const map = JSON.parse(raw);
          if (map && typeof map === "object" && Object.hasOwn(map, key)) {
            const val = String(map[key]);
            this._trackSecretValue(key, val);
            return val;
          }
        } catch {
          // Fall through cleanly; doctor surfaces vault decryption issues
        }
      }
    }

    if (this.allowKeychain) {
      for (const svc of ["replex.mybee", "replex.agent-kernel"]) {
        try {
          const val = execFileSync(
            "/usr/bin/security",
            ["find-generic-password", "-s", svc, "-a", key, "-w"],
            { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000, env: sanitizedVaultEnv() },
          ).trim();
          if (val) {
            this._trackSecretValue(key, val);
            return val;
          }
        } catch {
          // Try legacy Keychain service name or return null
        }
      }
      return null;
    }

    return null;
  }

  /**
   * Check whether a secret key exists without returning its value.
   * @param {string} key
   * @returns {boolean}
   */
  hasSecret(key) {
    return this.getSecret(key) !== null;
  }

  /**
   * Warm up in-memory secret scrubbing patterns from the encrypted age vault (if configured).
   * Ensures restarted daemons redact previously registered user secrets even before on-demand getSecret().
   */
  warmupAgeSecrets() {
    if (!this.ageFile || !this.ageKeyFile || !fs.existsSync(this.ageFile) || !fs.existsSync(this.ageKeyFile)) {
      return this;
    }
    const ageBin = resolveAgeBinary("age");
    if (!ageBin) return this;
    try {
      const raw = execFileSync(ageBin, ["-d", "-i", this.ageKeyFile, this.ageFile], {
        encoding: "utf8",
        timeout: 4000,
        env: sanitizedVaultEnv(),
      });
      const map = JSON.parse(raw || "{}");
      if (map && typeof map === "object" && !Array.isArray(map)) {
        for (const [k, v] of Object.entries(map)) {
          if (v !== null && v !== undefined) {
            this._trackSecretValue(k, String(v));
          }
        }
      }
    } catch {
      // ignore if vault is corrupt/unavailable; doctor reports details separately
    }
    return this;
  }

  _redactShortSecretsInText(rawText, caseInsensitive = false) {
    let out = String(rawText ?? "");
    if (!out || this._shortSecrets.size === 0) return out;
    const shorts = [...this._shortSecrets]
      .map((s) => String(s || "").trim())
      .filter(Boolean)
      .sort((a, b) => b.length - a.length);
    const outTrimmed = out.trim();
    for (const sec of shorts) {
      if (caseInsensitive ? outTrimmed.toLowerCase() === sec.toLowerCase() : outTrimmed === sec) {
        return "[REDACTED_SECRET]";
      }
      const escaped = sec.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const kvFlags = caseInsensitive ? "giu" : "gu";
      out = out.replace(
        new RegExp(`((?:password|pass|pin|secret|token|key)\\s*[:=]\\s*["']?)${escaped}(?![\\p{L}\\p{N}_])`, kvFlags),
        "$1[REDACTED_SECRET]",
      );
      if (sec.length >= 3) {
        const bdFlags = caseInsensitive ? "giu" : "gu";
        out = out.replace(
          new RegExp(`(?<![\\p{L}\\p{N}_])${escaped}(?![\\p{L}\\p{N}_])`, bdFlags),
          "[REDACTED_SECRET]",
        );
      }
    }
    return out;
  }

  /**
   * Case-insensitive check for whether a split search token equals or contains a tracked secret.
   * @param {string} token
   * @returns {boolean}
   */
  isTrackedSecretInsensitive(token) {
    const norm = String(token || "").trim().toLowerCase();
    if (!norm) return false;
    for (const sec of this._shortSecrets) {
      const secLower = String(sec || "").trim().toLowerCase();
      if (secLower && secLower === norm) return true;
    }
    if (norm.length < 6) return false;
    for (const sec of this._recentSecrets) {
      const secLower = String(sec || "").trim().toLowerCase();
      if (!secLower || secLower.length < 6) continue;
      if (secLower === norm || norm.includes(secLower)) return true;
      for (const seg of secLower.split(/[^\p{L}\p{N}]+/u)) {
        if (seg.length >= 6 && (norm === seg || norm.includes(seg))) return true;
      }
    }
    return false;
  }

  redactSearchQuery(rawQuery) {
    let out = String(rawQuery || "");
    if (!out) return "";
    const secrets = [...this._recentSecrets]
      .map((s) => String(s || "").trim())
      .filter((s) => s.length >= 6)
      .sort((a, b) => b.length - a.length);
    for (const sec of secrets) {
      const escaped = sec.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      out = out.replace(new RegExp(escaped, "gi"), "[REDACTED_SECRET]");
    }
    out = this._redactShortSecretsInText(out, true);
    return this.redactOutput(out);
  }

  redactCaseInsensitive(value) {
    if (typeof value === "string") {
      return this.redactSearchQuery(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactCaseInsensitive(item));
    }
    if (value && typeof value === "object") {
      const copy = Object.create(null);
      for (const [k, v] of Object.entries(value)) {
        if (/^(password|passphrase|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|cookie|set-cookie|authorization|x-api-key)$/i.test(k)) {
          copy[k] = "[REDACTED]";
        } else {
          copy[k] = this.redactCaseInsensitive(v);
        }
      }
      return copy;
    }
    return value;
  }

  /**
   * Scrub any loaded secret strings or common token patterns from broker tool output before returning to CLI.
   * @param {unknown} value
   * @returns {unknown}
   */
  redactOutput(value) {
    if (typeof value === "string") {
      let out = value;
      const sortedSecrets = [...this._recentSecrets]
        .filter(Boolean)
        .map((s) => String(s))
        .sort((a, b) => b.length - a.length);
      for (const secret of sortedSecrets) {
        if (secret && out.includes(secret)) {
          out = out.split(secret).join("[REDACTED_SECRET]");
        }
      }
      out = this._redactShortSecretsInText(out, false);
      out = out.replace(/mb_ext_[0-9a-f]{32,}/gi, "[REDACTED_EXT_TOKEN]");
      out = out.replace(/sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}/g, "[REDACTED_KEY]");
      out = out.replace(/Bearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, "Bearer [REDACTED_TOKEN]");
      out = out.replace(/Basic\s+[A-Za-z0-9+/_-]{8,}={0,2}/gi, "Basic [REDACTED_BASIC]");
      return out;
    }
    if (Array.isArray(value)) {
      return value.map((item) => this.redactOutput(item));
    }
    if (value && typeof value === "object") {
      const copy = Object.create(null);
      for (const [k, v] of Object.entries(value)) {
        if (/^(password|passphrase|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|cookie|set-cookie|authorization|x-api-key)$/i.test(k)) {
          copy[k] = "[REDACTED]";
        } else {
          copy[k] = this.redactOutput(v);
        }
      }
      return copy;
    }
    return value;
  }
}

const REDACTED_MARKER_RE = /\[REDACTED(?:_SECRET|_EXT_TOKEN|_KEY|_TOKEN|_BASIC|_LEGACY_UNVERIFIED)?\]/;
const REDACTED_MARKER_G_RE = /\[REDACTED(?:_SECRET|_EXT_TOKEN|_KEY|_TOKEN|_BASIC|_LEGACY_UNVERIFIED)?\]/g;
const SECRET_FIELD_KEY_RE = /^(password|passphrase|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|cookie|set-cookie|authorization|x-api-key)$/i;
const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(v) {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function assertNoForbiddenKeysDeep(v) {
  if (!v || typeof v !== "object") return;
  if (Array.isArray(v)) {
    for (const item of v) assertNoForbiddenKeysDeep(item);
    return;
  }
  for (const k of Object.keys(v)) {
    if (FORBIDDEN_PROTO_KEYS.has(k)) {
      throw httpError(400, `Forbidden key '${k}' in edited payload.`);
    }
    assertNoForbiddenKeysDeep(v[k]);
  }
}

function countRedactedMarkers(s) {
  return (String(s ?? "").match(REDACTED_MARKER_G_RE) || []).length;
}

/**
 * Merge a freshly-redacted value with a persisted display snapshot, keeping whichever preserves more redactions.
 * Used when the daemon restarted (or secret rotated) so cold vaults never unmask historical fields.
 *
 * @param {BlindVault | null} vault
 * @param {unknown} curVal
 * @param {unknown} savedDisplayVal
 * @returns {unknown}
 */
export function preferMoreRedactedValue(vault, curVal, savedDisplayVal) {
  const applyRedact = (v) => (vault ? vault.redactOutput(v) : v);
  if (savedDisplayVal === undefined || savedDisplayVal === null) {
    return applyRedact(curVal);
  }
  if (typeof curVal === "string" && typeof savedDisplayVal === "string") {
    const curRed = String(applyRedact(curVal));
    const savedRed = String(applyRedact(savedDisplayVal));
    return countRedactedMarkers(savedRed) >= countRedactedMarkers(curRed) ? savedRed : curRed;
  }
  if (Array.isArray(curVal) && Array.isArray(savedDisplayVal)) {
    return curVal.map((item, idx) =>
      idx < savedDisplayVal.length ? preferMoreRedactedValue(vault, item, savedDisplayVal[idx]) : applyRedact(item),
    );
  }
  if (isPlainObject(curVal) && isPlainObject(savedDisplayVal)) {
    const out = {};
    for (const [k, v] of Object.entries(curVal)) {
      if (FORBIDDEN_PROTO_KEYS.has(k)) continue;
      out[k] = Object.hasOwn(savedDisplayVal, k)
        ? preferMoreRedactedValue(vault, v, savedDisplayVal[k])
        : applyRedact(v);
    }
    return out;
  }
  return applyRedact(curVal);
}

export function containsRedactedMarker(val) {
  if (typeof val === "string") return REDACTED_MARKER_RE.test(val);
  if (Array.isArray(val)) return val.some((item) => containsRedactedMarker(item));
  if (val && typeof val === "object") return Object.values(val).some((v) => containsRedactedMarker(v));
  return false;
}

function isValidMaskedCand(vault, prefixChunk, cand, expectedMarker) {
  if (!cand) return false;
  if (expectedMarker === "[REDACTED_TOKEN]") {
    const m = String(prefixChunk || "").match(/(Bearer\s+)$/i);
    return Boolean(m && String(vault.redactOutput(m[1] + cand)) === `${m[1]}[REDACTED_TOKEN]`);
  }
  if (expectedMarker === "[REDACTED_BASIC]") {
    const m = String(prefixChunk || "").match(/(Basic\s+)$/i);
    return Boolean(m && String(vault.redactOutput(m[1] + cand)) === `${m[1]}[REDACTED_BASIC]`);
  }
  return String(vault.redactOutput(cand)) === expectedMarker;
}

function attemptMaskedStringRestore(vault, origVal, incomingVal, templateOrigRedacted, requireVaultMatch) {
  if (!templateOrigRedacted || templateOrigRedacted === origVal) return null;
  if (incomingVal === templateOrigRedacted) return origVal;
  if (!REDACTED_MARKER_RE.test(incomingVal)) return incomingVal;

  const origMarkers = templateOrigRedacted.match(REDACTED_MARKER_G_RE) || [];
  const incMarkers = incomingVal.match(REDACTED_MARKER_G_RE) || [];
  const k = origMarkers.length;
  if (k === 0 || k > 16 || incMarkers.length !== k) return null;
  for (let i = 0; i < k; i++) {
    if (origMarkers[i] !== incMarkers[i]) return null;
  }

  const parts = templateOrigRedacted.split(REDACTED_MARKER_G_RE);
  const incParts = incomingVal.split(REDACTED_MARKER_G_RE);
  if (parts.length !== k + 1 || incParts.length !== k + 1) return null;
  if (REDACTED_MARKER_RE.test(incParts.join(""))) return null;
  if (!origVal.startsWith(parts[0]) || !origVal.endsWith(parts[k])) return null;
  if (!parts.every((p, idx) => idx === 0 || idx === parts.length - 1 || p.length > 0)) return null;

  const limitEnd = origVal.length - parts[k].length;
  if (parts[0].length > limitEnd) return null;

  const isValidCand = (prefixChunk, cand, expectedMarker) => {
    if (!cand || REDACTED_MARKER_RE.test(cand)) return false;
    if (requireVaultMatch) {
      return isValidMaskedCand(vault, prefixChunk, cand, expectedMarker);
    }
    if (expectedMarker === "[REDACTED_TOKEN]" && !/(Bearer\s+)$/i.test(String(prefixChunk || ""))) return false;
    if (expectedMarker === "[REDACTED_BASIC]" && !/(Basic\s+)$/i.test(String(prefixChunk || ""))) return false;
    const redCand = String(vault.redactOutput(cand));
    if (redCand !== cand) {
      return isValidMaskedCand(vault, prefixChunk, cand, expectedMarker);
    }
    return true;
  };

  const solutions = [];
  const search = (pos, idx, acc) => {
    if (solutions.length > 1) return;
    if (idx === k - 1) {
      if (pos >= limitEnd) return;
      const cand = origVal.slice(pos, limitEnd);
      if (isValidCand(parts[idx], cand, origMarkers[idx])) {
        solutions.push([...acc, cand]);
      }
      return;
    }
    const delim = parts[idx + 1];
    let from = pos + 1;
    while (from <= limitEnd) {
      const pIdx = origVal.indexOf(delim, from);
      if (pIdx === -1 || pIdx + delim.length > limitEnd) break;
      const cand = origVal.slice(pos, pIdx);
      if (isValidCand(parts[idx], cand, origMarkers[idx])) {
        search(pIdx + delim.length, idx + 1, [...acc, cand]);
        if (solutions.length > 1) break;
      }
      from = pIdx + 1;
    }
  };
  search(parts[0].length, 0, []);
  if (solutions.length !== 1) return null;

  const sol = solutions[0];
  const byMarker = new Map();
  for (let i = 0; i < k; i++) {
    const m = origMarkers[i];
    if (byMarker.has(m) && byMarker.get(m) !== sol[i]) return null;
    byMarker.set(m, sol[i]);
  }
  let out = incParts[0];
  for (let i = 0; i < k; i++) {
    if (!requireVaultMatch) {
      if (origMarkers[i] === "[REDACTED_TOKEN]" && !/(Bearer\s+)$/i.test(incParts[i])) return null;
      if (origMarkers[i] === "[REDACTED_BASIC]" && !/(Basic\s+)$/i.test(incParts[i])) return null;
    }
    out += sol[i] + incParts[i + 1];
  }
  if (requireVaultMatch) {
    if (String(vault.redactOutput(out)) !== incomingVal) return null;
  } else {
    for (const seg of incParts) {
      if (String(vault.redactOutput(seg)) !== seg) return null;
    }
  }
  return out;
}

function restoreSingleMaskedString(vault, origVal, incomingVal, displayOrig = null) {
  if (typeof origVal !== "string" || typeof incomingVal !== "string") return null;
  if (incomingVal.includes("[REDACTED_LEGACY_UNVERIFIED]")) return null;
  const origRedacted = String(vault.redactOutput(origVal));
  if (origRedacted !== origVal) {
    if (incomingVal === origRedacted) return origVal;
    const warmRestored = attemptMaskedStringRestore(vault, origVal, incomingVal, origRedacted, true);
    if (warmRestored !== null) return warmRestored;
  }
  if (typeof displayOrig === "string" && displayOrig !== origVal && REDACTED_MARKER_RE.test(displayOrig)) {
    const dispRed = String(vault.redactOutput(displayOrig));
    if (incomingVal === dispRed || incomingVal === displayOrig) return origVal;
    const snapRestored = attemptMaskedStringRestore(vault, origVal, incomingVal, dispRed, false);
    if (snapRestored !== null) return snapRestored;
  }
  if (origRedacted !== origVal && !REDACTED_MARKER_RE.test(incomingVal)) {
    return incomingVal;
  }
  return null;
}

function assertArrayElementContextMatches(vault, origEl, incEl, dispEl, forceCheck = false) {
  if (!incEl || typeof incEl !== "object") return;
  if (!forceCheck && !containsRedactedMarker(incEl)) return;
  if (Array.isArray(incEl)) {
    if (!Array.isArray(origEl) || origEl.length !== incEl.length) {
      throw httpError(
        400,
        "비밀 마스킹이 포함된 중첩 배열의 구조를 임의로 변경할 수 없습니다. 전체 값을 새로 입력해 주세요.",
      );
    }
    for (let i = 0; i < incEl.length; i++) {
      const d = Array.isArray(dispEl) ? dispEl[i] : undefined;
      if (incEl[i] && typeof incEl[i] === "object") {
        assertArrayElementContextMatches(vault, origEl[i], incEl[i], d, true);
      } else if (typeof incEl[i] === "string" && REDACTED_MARKER_RE.test(incEl[i])) {
        continue;
      } else if (!SECRET_FIELD_KEY_RE.test(String(i)) && JSON.stringify(origEl[i]) !== JSON.stringify(incEl[i])) {
        const isSecretSlot =
          typeof origEl[i] === "string" &&
          (String(vault.redactOutput(origEl[i])) !== origEl[i] || (typeof d === "string" && REDACTED_MARKER_RE.test(d)));
        if (!isSecretSlot) {
          throw httpError(400, "비밀 마스킹이 유지된 배열 항목의 다른 필드는 동시에 변경할 수 없습니다.");
        }
      }
    }
    return;
  }
  if (!isPlainObject(origEl) || !isPlainObject(incEl)) {
    throw httpError(400, "비밀 마스킹이 포함된 객체 항목의 타입을 변경할 수 없습니다.");
  }
  const origKeys = Object.keys(origEl).sort();
  const incKeys = Object.keys(incEl).sort();
  if (origKeys.length !== incKeys.length || origKeys.some((k, idx) => k !== incKeys[idx])) {
    throw httpError(
      400,
      "비밀 마스킹이 유지된 객체 항목의 필드를 추가·삭제할 수 없습니다. 전체 값을 새로 입력해 주세요.",
    );
  }
  const dispObj = isPlainObject(dispEl) ? dispEl : null;
  for (const k of origKeys) {
    const ov = origEl[k];
    const iv = incEl[k];
    const dv = dispObj && Object.hasOwn(dispObj, k) ? dispObj[k] : undefined;
    if (iv && typeof iv === "object") {
      if (SECRET_FIELD_KEY_RE.test(k)) {
        if (containsRedactedMarker(iv)) {
          assertArrayElementContextMatches(vault, ov, iv, dv, false);
        }
      } else {
        assertArrayElementContextMatches(vault, ov, iv, dv, true);
      }
      continue;
    }
    if (typeof iv === "string" && REDACTED_MARKER_RE.test(iv)) continue;
    const isSecretSlot =
      SECRET_FIELD_KEY_RE.test(k) ||
      (typeof ov === "string" && (String(vault.redactOutput(ov)) !== ov || (typeof dv === "string" && REDACTED_MARKER_RE.test(dv))));
    if (!isSecretSlot && JSON.stringify(ov) !== JSON.stringify(iv)) {
      throw httpError(
        400,
        "비밀 마스킹이 유지된 객체 항목의 식별/대상 속성을 변경할 수 없습니다. 전체 값을 새로 입력해 주세요.",
      );
    }
  }
}

/**
 * Safely preserve unredacted secrets during partial string/array/nested-object edits, or reject ambiguous marker edits with HTTP 400.
 * Shared by both L2 approval merging and GMA memory editing.
 *
 * @param {BlindVault | null} vault
 * @param {unknown} origVal
 * @param {unknown} incomingVal
 * @param {unknown} [displaySnap]
 * @returns {unknown}
 */
export function restoreOrRejectMaskedValue(vault, origVal, incomingVal, displaySnap = undefined) {
  if (!vault) return incomingVal;
  assertNoForbiddenKeysDeep(incomingVal);

  if (isPlainObject(origVal) && isPlainObject(incomingVal)) {
    const out = {};
    for (const [k, v] of Object.entries(incomingVal)) {
      if (v === undefined) continue;
      if (Object.hasOwn(origVal, k)) {
        const snapChild = isPlainObject(displaySnap) && Object.hasOwn(displaySnap, k) ? displaySnap[k] : undefined;
        if (SECRET_FIELD_KEY_RE.test(k) && v === "[REDACTED]") {
          out[k] = origVal[k];
        } else {
          out[k] = restoreOrRejectMaskedValue(vault, origVal[k], v, snapChild);
        }
      } else {
        if (containsRedactedMarker(v)) {
          throw httpError(
            400,
            "평문 또는 신규 필드에는 마스킹 표기([REDACTED_*])를 입력할 수 없습니다.",
          );
        }
        out[k] = v;
      }
    }
    return out;
  }

  if (Array.isArray(origVal) && Array.isArray(incomingVal)) {
    if (JSON.stringify(vault.redactOutput(origVal)) === JSON.stringify(incomingVal)) {
      return origVal;
    }
    if (
      Array.isArray(displaySnap) &&
      JSON.stringify(preferMoreRedactedValue(vault, origVal, displaySnap)) === JSON.stringify(incomingVal)
    ) {
      return origVal;
    }
    const hasCompositeRedacted = incomingVal.some((item) => item && typeof item === "object" && containsRedactedMarker(item));
    if (hasCompositeRedacted) {
      if (incomingVal.length !== origVal.length) {
        throw httpError(
          400,
          "비밀 마스킹이 포함된 객체 배열의 항목 수를 변경할 수 없습니다. 전체 값을 새로 입력해 주세요.",
        );
      }
      for (let idx = 0; idx < incomingVal.length; idx++) {
        const incItem = incomingVal[idx];
        if (incItem && typeof incItem === "object" && containsRedactedMarker(incItem)) {
          const dispItem = Array.isArray(displaySnap) ? displaySnap[idx] : undefined;
          assertArrayElementContextMatches(vault, origVal[idx], incItem, dispItem);
        }
      }
    }
    const origSecretItems = origVal
      .map((o, idx) => ({ o, disp: Array.isArray(displaySnap) ? displaySnap[idx] : undefined }))
      .filter(({ o, disp }) => typeof o === "string" && (String(vault.redactOutput(o)) !== o || (typeof disp === "string" && disp !== o && REDACTED_MARKER_RE.test(disp))));
    const allSecretSlotsPreservedAtSameIndex =
      incomingVal.length === origVal.length &&
      origVal.every((o, j) => {
        if (typeof o !== "string") return true;
        const disp = Array.isArray(displaySnap) ? displaySnap[j] : undefined;
        const r = disp !== undefined ? String(preferMoreRedactedValue(vault, o, disp)) : String(vault.redactOutput(o));
        return r === o || incomingVal[j] === r;
      });
    const out = [];
    for (let i = 0; i < incomingVal.length; i++) {
      const item = incomingVal[i];
      const snapItem = Array.isArray(displaySnap) && i < displaySnap.length ? displaySnap[i] : undefined;
      if (i < origVal.length && ((Array.isArray(origVal[i]) && Array.isArray(item)) || (isPlainObject(origVal[i]) && isPlainObject(item)))) {
        out.push(restoreOrRejectMaskedValue(vault, origVal[i], item, snapItem));
      } else if (typeof item === "string" && REDACTED_MARKER_RE.test(item)) {
        const uniq = new Set();
        for (const { o: candOrig, disp: candDisp } of origSecretItems) {
          const restored = restoreSingleMaskedString(vault, candOrig, item, candDisp);
          if (restored !== null) uniq.add(restored);
        }
        if (uniq.size === 1) {
          out.push([...uniq][0]);
        } else if (uniq.size > 1 && allSecretSlotsPreservedAtSameIndex) {
          out.push(origVal[i]);
        } else {
          throw httpError(
            400,
            "마스킹된 비밀([REDACTED_SECRET]) 구간을 안전하게 보존할 수 없는 부분 편집입니다. 값을 바꾸려면 전체를 새로 입력하고, 유지하려면 마스킹 표기를 그대로 두세요.",
          );
        }
      } else if (containsRedactedMarker(item)) {
        throw httpError(
          400,
          "마스킹된 비밀([REDACTED_SECRET]) 구간을 안전하게 보존할 수 없는 부분 편집입니다.",
        );
      } else {
        out.push(item);
      }
    }
    return out;
  }

  if (typeof origVal !== "string" || typeof incomingVal !== "string") {
    if (containsRedactedMarker(incomingVal)) {
      throw httpError(
        400,
        "마스킹된 비밀([REDACTED_SECRET]) 구간을 안전하게 보존할 수 없는 구조 변경입니다.",
      );
    }
    return incomingVal;
  }

  const origRedacted = String(vault.redactOutput(origVal));
  const hasSnapRedaction =
    typeof displaySnap === "string" && displaySnap !== origVal && REDACTED_MARKER_RE.test(displaySnap);
  if (origRedacted === origVal && !hasSnapRedaction) {
    if (REDACTED_MARKER_RE.test(incomingVal) && !REDACTED_MARKER_RE.test(origVal)) {
      throw httpError(
        400,
        "평문 필드에는 마스킹 표기([REDACTED_SECRET])를 직접 입력할 수 없습니다.",
      );
    }
    return incomingVal;
  }
  if (incomingVal === origRedacted || (hasSnapRedaction && (incomingVal === displaySnap || incomingVal === String(vault.redactOutput(displaySnap))))) {
    return origVal;
  }
  if (!REDACTED_MARKER_RE.test(incomingVal)) return incomingVal;

  const restored = restoreSingleMaskedString(vault, origVal, incomingVal, hasSnapRedaction ? displaySnap : null);
  if (restored !== null) return restored;

  throw httpError(
    400,
    "마스킹된 비밀([REDACTED_SECRET]) 구간을 안전하게 보존할 수 없는 부분 편집입니다. 값을 바꾸려면 전체를 새로 입력하고, 유지하려면 마스킹 표기를 그대로 두세요.",
  );
}

function assertValidKey(key) {
  if (!SECRET_KEY_RE.test(key || "")) {
    throw new Error(`Invalid secret key format: ${key}`);
  }
}
