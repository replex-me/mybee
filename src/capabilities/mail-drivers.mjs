import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";
import { CTRL_BIDI_HEADER_RE, resolveBinary, safeParseJson } from "../shared.mjs";

const DRIVER_CACHE_TTL_MS = 30_000;
const _driverDetectCache = new Map();
export const MML_DIRECTIVE_RE = /<#\/?(?:part|multipart)\b/i;

/**
 * Reject MML part/multipart directives in mail bodies so Himalaya never compiles arbitrary local file attachments.
 * @param {unknown} body
 */
export function assertNoMmlDirective(body) {
  if (typeof body === "string" && MML_DIRECTIVE_RE.test(body)) {
    throw new Error("Mail body contains forbidden MML attachment directive (<#part / <#multipart).");
  }
}

function encodeRfc2047IfNeeded(text) {
  const s = String(text || "");
  if (!/[^\x20-\x7e]/.test(s)) return s;
  const chunks = [];
  let cur = "";
  let curBytes = 0;
  for (const ch of s) {
    const b = Buffer.byteLength(ch, "utf8");
    if (curBytes + b > 36 && cur) {
      chunks.push(`=?UTF-8?B?${Buffer.from(cur, "utf8").toString("base64")}?=`);
      cur = ch;
      curBytes = b;
    } else {
      cur += ch;
      curBytes += b;
    }
  }
  if (cur) chunks.push(`=?UTF-8?B?${Buffer.from(cur, "utf8").toString("base64")}?=`);
  return chunks.join("\r\n ");
}

/**
 * Format a clean RFC 5322 UTF-8 plain-text message using CRLF headers so neither gws nor himalaya exposes bodies in CLI argv or MML templates.
 */
export function formatRfc5322PlainTextMessage({ from = "", to, subject, body }) {
  const headers = [];
  if (from) headers.push(`From: ${from}`);
  headers.push(`To: ${to}`);
  headers.push(`Subject: ${encodeRfc2047IfNeeded(subject)}`);
  headers.push("MIME-Version: 1.0");
  headers.push("Content-Type: text/plain; charset=utf-8");
  const normalizedBody = String(body || "").replace(/\r?\n/g, "\r\n");
  return `${headers.join("\r\n")}\r\n\r\n${normalizedBody}\r\n`;
}

/**
 * Clear cached mail/calendar CLI detection entries (primarily for tests).
 */
export function clearDriverDetectCache() {
  _driverDetectCache.clear();
}

/**
 * Enforce single-line header/argument safety (rejects CR/LF/control/bidi characters to prevent RFC5322 injection).
 * @param {unknown} raw
 * @param {string} [label]
 * @returns {string}
 */
export function sanitizeHeaderSingleLine(raw, label = "value") {
  if (typeof raw !== "string") {
    throw new Error(`${label} must be a string.`);
  }
  if (CTRL_BIDI_HEADER_RE.test(raw)) {
    throw new Error(`${label} contains forbidden newline, control, or bidi characters.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`${label} must not be empty.`);
  }
  return trimmed;
}

/**
 * Resolve executable path for a named CLI driver (`gws`, `himalaya`).
 * @param {string} name
 * @param {string} [configuredPath]
 * @returns {string | null}
 */
export function resolveDriverBin(name, configuredPath = "") {
  const extra = [
    ...(configuredPath ? [String(configuredPath).trim()] : []),
    `/opt/homebrew/bin/${name}`,
    `/usr/local/bin/${name}`,
    path.join(os.homedir(), ".local", "bin", name),
  ];
  return resolveBinary(name, extra);
}

function buildDriverStatus(id, binPath, version, configured) {
  const cleanVer = version ? String(version).trim() : "";
  return {
    id,
    available: Boolean(binPath),
    binPath,
    version: binPath ? cleanVer || "installed" : null,
    configured: Boolean(configured),
    hint: binPath
      ? (cleanVer && cleanVer.toLowerCase().startsWith(id) ? cleanVer : `${id} ${cleanVer || "installed"}`)
      : `${id} CLI 미설치`,
  };
}

function cacheKeyForDrivers(cfg) {
  return [
    cfg?.mail?.driver || "local",
    cfg?.calendar?.driver || "local",
    cfg?.mail?.gwsBin || cfg?.calendar?.gwsBin || "",
    cfg?.mail?.himalayaBin || "",
  ].join("|");
}

/**
 * Synchronously detect installed `gws` and `himalaya` CLIs (cached 30s) for `runDoctor`.
 * @param {object} [cfg]
 */
export function detectMailCalendarDrivers(cfg = {}) {
  const key = cacheKeyForDrivers(cfg);
  const cached = _driverDetectCache.get(key);
  if (cached && Date.now() - cached.ts < DRIVER_CACHE_TTL_MS) {
    return cached.value;
  }
  const gwsBin = resolveDriverBin("gws", cfg?.mail?.gwsBin || cfg?.calendar?.gwsBin);
  const himalayaBin = resolveDriverBin("himalaya", cfg?.mail?.himalayaBin);

  const probeSync = (bin) => {
    if (!bin) return null;
    try {
      return execFileSync(bin, ["--version"], {
        encoding: "utf8",
        timeout: 2000,
        env: buildSanitizedCliEnv(cfg),
      })
        .trim()
        .split("\n")[0];
    } catch {
      return "installed";
    }
  };

  const value = {
    mailDriver: cfg?.mail?.driver || "local",
    calendarDriver: cfg?.calendar?.driver || "local",
    drivers: [
      buildDriverStatus("gws", gwsBin, probeSync(gwsBin), ["gws", "auto"].includes(cfg?.mail?.driver) || ["gws", "auto"].includes(cfg?.calendar?.driver)),
      buildDriverStatus("himalaya", himalayaBin, probeSync(himalayaBin), ["himalaya", "auto"].includes(cfg?.mail?.driver)),
    ],
  };
  _driverDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

/**
 * Asynchronously detect installed `gws` and `himalaya` CLIs (cached 30s).
 * @param {object} [cfg]
 */
export async function detectMailCalendarDriversAsync(cfg = {}) {
  const key = cacheKeyForDrivers(cfg);
  const cached = _driverDetectCache.get(key);
  if (cached && Date.now() - cached.ts < DRIVER_CACHE_TTL_MS) {
    return cached.value;
  }
  const gwsBin = resolveDriverBin("gws", cfg?.mail?.gwsBin || cfg?.calendar?.gwsBin);
  const himalayaBin = resolveDriverBin("himalaya", cfg?.mail?.himalayaBin);

  const probeAsync = (bin) =>
    !bin
      ? Promise.resolve(null)
      : new Promise((resolve) => {
          execFile(
            bin,
            ["--version"],
            { encoding: "utf8", timeout: 2000, env: buildSanitizedCliEnv(cfg) },
            (err, stdout) => {
              resolve(err ? "installed" : String(stdout || "").trim().split("\n")[0]);
            },
          );
        });

  const [gwsVer, himVer] = await Promise.all([probeAsync(gwsBin), probeAsync(himalayaBin)]);
  const value = {
    mailDriver: cfg?.mail?.driver || "local",
    calendarDriver: cfg?.calendar?.driver || "local",
    drivers: [
      buildDriverStatus("gws", gwsBin, gwsVer, ["gws", "auto"].includes(cfg?.mail?.driver) || ["gws", "auto"].includes(cfg?.calendar?.driver)),
      buildDriverStatus("himalaya", himalayaBin, himVer, ["himalaya", "auto"].includes(cfg?.mail?.driver)),
    ],
  };
  _driverDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

/**
 * Select active mail backend (`gws` | `himalaya` | `local`).
 * Under `auto`, checks `gws` first, then `himalaya`, then `local`.
 * @param {object} [cfg]
 * @param {{ resolveBinFn?: Function }} [opts]
 * @returns {'gws'|'himalaya'|'local'}
 */
export function selectMailDriver(cfg = {}, opts = {}) {
  const mode = String(cfg?.mail?.driver || "local").trim().toLowerCase();
  const findBin = opts.resolveBinFn || resolveDriverBin;
  if (mode === "gws" || mode === "himalaya" || mode === "local") return mode;
  if (mode === "auto") {
    if (findBin("gws", cfg?.mail?.gwsBin)) return "gws";
    if (findBin("himalaya", cfg?.mail?.himalayaBin)) return "himalaya";
    return "local";
  }
  throw new Error(`Unsupported mail driver mode: ${mode}`);
}

/**
 * Select active calendar backend (`gws` | `local`).
 * @param {object} [cfg]
 * @param {{ resolveBinFn?: Function }} [opts]
 * @returns {'gws'|'local'}
 */
export function selectCalendarDriver(cfg = {}, opts = {}) {
  const mode = String(cfg?.calendar?.driver || "local").trim().toLowerCase();
  const findBin = opts.resolveBinFn || resolveDriverBin;
  if (mode === "gws" || mode === "local") return mode;
  if (mode === "auto") {
    return findBin("gws", cfg?.calendar?.gwsBin) ? "gws" : "local";
  }
  throw new Error(`Unsupported calendar driver mode: ${mode}`);
}

/**
 * Execute CLI driver strictly without a shell (`shell: false`), optionally piping stdin safely.
 */
export function runCliNoShell(bin, args, { env, timeoutMs = 15000, stdin = "" } = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(
      bin,
      args,
      { shell: false, env, timeout: timeoutMs, maxBuffer: 1024 * 1024, encoding: "utf8" },
      (err, stdout, stderr) => {
        if (err) {
          reject(new Error(`Driver '${path.basename(bin)}' failed: ${String(stderr || err.message || err).slice(0, 300)}`));
          return;
        }
        resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
      },
    );
    if (stdin && child?.stdin) {
      child.stdin.write(stdin);
      child.stdin.end();
    } else if (child?.stdin) {
      child.stdin.end();
    }
  });
}

function getBinOrThrow(name, configured, opts = {}) {
  const findBin = opts.resolveBinFn || resolveDriverBin;
  const resolved = findBin(name, configured) || (opts.execFileFn ? name : null);
  if (!resolved) {
    throw new Error(`Configured driver '${name}' CLI is not installed on this machine.`);
  }
  return resolved;
}

function parseJsonSafe(raw) {
  const txt = String(raw || "").trim();
  if (!txt) return null;
  return safeParseJson(txt, { rawText: txt });
}

export async function listUnreadViaGws({ cfg = {}, limit = 10, execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("gws", cfg?.mail?.gwsBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  const max = Math.max(1, Math.min(25, Number(limit || 10)));
  const { stdout } = await runFn(bin, ["gmail", "+triage", `--max=${max}`, "--format=json", "--labels"], {
    env: buildSanitizedCliEnv(cfg),
    timeoutMs: 15000,
  });
  const parsed = parseJsonSafe(stdout);
  const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.messages) ? parsed.messages : [];
  return arr.slice(0, max).map((m) => ({
    id: String(m?.id || m?.messageId || ""),
    from: String(m?.from || m?.sender || ""),
    subject: String(m?.subject || ""),
    date: String(m?.date || m?.internalDate || ""),
    snippet: String(m?.snippet || m?.body || ""),
    labels: Array.isArray(m?.labels) ? m.labels.map(String) : [],
  }));
}

export async function sendMailViaGws({ cfg = {}, to, subject, body, execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("gws", cfg?.mail?.gwsBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  const safeTo = sanitizeHeaderSingleLine(to, "to");
  const safeSubject = sanitizeHeaderSingleLine(subject, "subject");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ak-gws-mail-"));
  try {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // ignore on non-POSIX filesystems
    }
    const emlPath = path.join(tmpDir, "message.eml");
    const rfc5322 = formatRfc5322PlainTextMessage({
      to: safeTo,
      subject: safeSubject,
      body: String(body || ""),
    });
    fs.writeFileSync(emlPath, rfc5322, { mode: 0o600 });
    try {
      fs.chmodSync(emlPath, 0o600);
    } catch {
      // ignore on non-POSIX filesystems
    }

    const { stdout } = await runFn(
      bin,
      [
        "gmail",
        "users",
        "messages",
        "send",
        '--params={"userId":"me"}',
        "--json={}",
        `--upload=${emlPath}`,
        "--upload-content-type=message/rfc822",
        "--format=json",
      ],
      {
        env: buildSanitizedCliEnv(cfg),
        timeoutMs: 15000,
      },
    );
    const parsed = parseJsonSafe(stdout);
    return {
      remoteId: parsed?.id || parsed?.messageId || "gws-sent",
      raw: parsed,
    };
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
}

export async function listUnreadViaHimalaya({ cfg = {}, limit = 10, execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("himalaya", cfg?.mail?.himalayaBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  const max = Math.max(1, Math.min(25, Number(limit || 10)));
  const folder = sanitizeHeaderSingleLine(cfg?.mail?.himalayaFolder || "INBOX", "folder");
  const unread = [];
  const seenIds = new Set();

  for (let page = 1; page <= 5 && unread.length < max; page++) {
    const args = ["envelope", "list", `--folder=${folder}`, `--page=${page}`, `--page-size=${max}`, "--output=json"];
    if (cfg?.mail?.himalayaAccount) {
      args.push(`--account=${sanitizeHeaderSingleLine(cfg.mail.himalayaAccount, "account")}`);
    }
    const { stdout } = await runFn(bin, args, {
      env: buildSanitizedCliEnv(cfg),
      timeoutMs: 15000,
    });
    const parsed = parseJsonSafe(stdout);
    const arr = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.envelopes) ? parsed.envelopes : [];
    let addedOnPage = 0;
    for (const m of arr) {
      const msg = {
        id: String(m?.id || ""),
        from: typeof m?.from === "object" && m.from ? String(m.from.addr || m.from.name || "") : String(m?.from || ""),
        subject: String(m?.subject || ""),
        date: String(m?.date || ""),
        flags: Array.isArray(m?.flags) ? m.flags.map(String) : [],
      };
      if (msg.id && seenIds.has(msg.id)) continue;
      if (msg.id) seenIds.add(msg.id);
      addedOnPage += 1;
      if (!msg.flags.some((f) => f.toLowerCase() === "seen")) {
        unread.push(msg);
        if (unread.length >= max) break;
      }
    }
    if (arr.length < max || addedOnPage === 0) break;
  }
  return unread.slice(0, max);
}

export async function sendMailViaHimalaya({ cfg = {}, from, to, subject, body, execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("himalaya", cfg?.mail?.himalayaBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  const safeFrom = sanitizeHeaderSingleLine(from || "noreply@localhost.invalid", "from");
  const safeTo = sanitizeHeaderSingleLine(to, "to");
  const safeSubject = sanitizeHeaderSingleLine(subject, "subject");
  assertNoMmlDirective(body);
  const args = ["message", "send"];
  if (cfg?.mail?.himalayaAccount) {
    args.push(`--account=${sanitizeHeaderSingleLine(cfg.mail.himalayaAccount, "account")}`);
  }
  const rfc5322Stdin = formatRfc5322PlainTextMessage({
    from: safeFrom,
    to: safeTo,
    subject: safeSubject,
    body: String(body || ""),
  });
  const { stdout } = await runFn(bin, args, {
    env: buildSanitizedCliEnv(cfg),
    timeoutMs: 15000,
    stdin: rfc5322Stdin,
  });
  const parsed = parseJsonSafe(stdout);
  return {
    remoteId: parsed?.id || "himalaya-sent",
    raw: parsed,
  };
}

export async function listCalendarViaGws({ cfg = {}, date = "", days = 7, execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("gws", cfg?.calendar?.gwsBin || cfg?.mail?.gwsBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  let effectiveDays = Number(days) || 7;
  if (date && /^\d{4}-\d{2}-\d{2}/.test(String(date).trim())) {
    const targetMs = Date.parse(`${String(date).trim().slice(0, 10)}T23:59:59Z`);
    if (Number.isFinite(targetMs)) {
      const deltaDays = Math.ceil((targetMs - Date.now()) / 86_400_000) + 1;
      if (deltaDays > effectiveDays) effectiveDays = deltaDays;
    }
  }
  const args = ["calendar", "+agenda", `--days=${Math.max(1, Math.min(365, effectiveDays))}`, "--format=json"];
  const calId = cfg?.calendar?.calendarId || "";
  if (calId && calId !== "primary") {
    args.push(`--calendar=${sanitizeHeaderSingleLine(calId, "calendarId")}`);
  }
  const { stdout } = await runFn(bin, args, {
    env: buildSanitizedCliEnv(cfg),
    timeoutMs: 15000,
  });
  const parsed = parseJsonSafe(stdout);
  const rawList = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.events) ? parsed.events : [];
  const normalized = rawList.map((e) => ({
    id: String(e?.id || ""),
    title: String(e?.summary || e?.title || ""),
    start: String(e?.start?.dateTime || e?.start?.date || e?.start || ""),
    end: String(e?.end?.dateTime || e?.end?.date || e?.end || ""),
    attendees: Array.isArray(e?.attendees) ? e.attendees.map((a) => (typeof a === "string" ? a : String(a?.email || ""))).filter(Boolean) : [],
  }));
  return date ? normalized.filter((e) => e.start.startsWith(String(date))) : normalized;
}

export async function insertCalendarViaGws({ cfg = {}, title, start, end, attendees = [], execFileFn, resolveBinFn } = {}) {
  const bin = getBinOrThrow("gws", cfg?.calendar?.gwsBin || cfg?.mail?.gwsBin, { execFileFn, resolveBinFn });
  const runFn = execFileFn || runCliNoShell;
  const calId = sanitizeHeaderSingleLine(cfg?.calendar?.calendarId || "primary", "calendarId");
  const safeTitle = sanitizeHeaderSingleLine(title, "title");
  const safeStart = sanitizeHeaderSingleLine(start, "start");
  const safeEnd = sanitizeHeaderSingleLine(end, "end");
  const args = [
    "calendar",
    "+insert",
    `--calendar=${calId}`,
    `--summary=${safeTitle}`,
    `--start=${safeStart}`,
    `--end=${safeEnd}`,
    "--format=json",
  ];
  for (const att of Array.isArray(attendees) ? attendees : []) {
    args.push(`--attendee=${String(att)}`);
  }
  const { stdout } = await runFn(bin, args, {
    env: buildSanitizedCliEnv(cfg),
    timeoutMs: 15000,
  });
  const parsed = parseJsonSafe(stdout);
  return {
    remoteId: parsed?.id || "gws-cal-created",
    raw: parsed,
  };
}
