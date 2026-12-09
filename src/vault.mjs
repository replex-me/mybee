import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const SECRET_KEY_RE = /^[A-Za-z0-9._:/-]{1,120}$/;

/**
 * Resolve `age` or `age-keygen` across Apple Silicon Homebrew, Intel Homebrew, and standard Linux paths.
 * @param {"age"|"age-keygen"} [name]
 * @returns {string | null}
 */
export function resolveAgeBinary(name = "age") {
  const pathDirs = (process.env.PATH || "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    .split(":")
    .filter(Boolean)
    .map((d) => path.join(d, name));
  for (const cand of [`/opt/homebrew/bin/${name}`, `/usr/local/bin/${name}`, `/usr/bin/${name}`, ...pathDirs]) {
    try {
      if (cand && fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        fs.accessSync(cand, fs.constants.X_OK);
        return cand;
      }
    } catch {
      // continue scanning candidates
    }
  }
  return null;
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
    if (value.length < 6) return;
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
   * Scrub any loaded secret strings or common token patterns from broker tool output before returning to CLI.
   * @param {unknown} value
   * @returns {unknown}
   */
  redactOutput(value) {
    if (typeof value === "string") {
      let out = value;
      for (const secret of this._recentSecrets) {
        if (secret && out.includes(secret)) {
          out = out.split(secret).join("[REDACTED_SECRET]");
        }
      }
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

function assertValidKey(key) {
  if (!SECRET_KEY_RE.test(key || "")) {
    throw new Error(`Invalid secret key format: ${key}`);
  }
}
