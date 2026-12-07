import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * Load configuration from environment variables and defaults with strict loopback, auth, and token isolation invariants.
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {object}
 */
export function loadConfig(env = process.env) {
  const host = (env.AGENT_KERNEL_HOST || "127.0.0.1").trim();
  const portRawStr = env.AGENT_KERNEL_PORT !== undefined ? String(env.AGENT_KERNEL_PORT).trim() : "4380";
  const portNum = Number(portRawStr);
  if (!portRawStr || !Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
    throw new Error(`Invalid AGENT_KERNEL_PORT: ${portRawStr}`);
  }
  const port = portNum;
  const requireAuth = parseBool(env.AGENT_KERNEL_REQUIRE_AUTH, true);

  if (!requireAuth && !LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Refusing unauthenticated bind on non-loopback host: ${host}`);
  }

  const allowRemoteHttp = parseBool(env.AGENT_KERNEL_ALLOW_REMOTE_HTTP, false);
  if (!LOOPBACK_HOSTS.has(host) && !allowRemoteHttp) {
    throw new Error(
      `Refusing plain HTTP bind on non-loopback host '${host}' without TLS termination flag AGENT_KERNEL_ALLOW_REMOTE_HTTP=1`,
    );
  }

  const dataDir = path.resolve(
    env.AGENT_KERNEL_DATA_DIR || path.join(os.homedir(), ".local-agent-kernel"),
  );
  const botsDir = path.resolve(env.AGENT_KERNEL_BOTS_DIR || path.join(dataDir, "bots"));
  const workspaceRoot = path.resolve(
    env.AGENT_KERNEL_WORKSPACE_ROOT || path.join(dataDir, "workspace"),
  );
  const logRoots = parseList(env.AGENT_KERNEL_LOG_ROOTS).map((p) => path.resolve(p));
  const dbPath = path.resolve(env.AGENT_KERNEL_DB_PATH || path.join(dataDir, "kernel.sqlite"));
  const vaultAgeFile = path.resolve(env.AGENT_KERNEL_VAULT_AGE_FILE || path.join(dataDir, "vault.age"));
  const ageIdentityFile = env.AGENT_KERNEL_AGE_KEY_FILE
    ? path.resolve(env.AGENT_KERNEL_AGE_KEY_FILE)
    : path.join(dataDir, "kernel.agekey");

  const uiUser = (env.AGENT_KERNEL_USER || "replex").trim();
  const uiPassword = (env.AGENT_KERNEL_PASSWORD || "").trim();
  const apiToken = (env.AGENT_KERNEL_API_TOKEN || "").trim();
  const mcpToken = (env.AGENT_KERNEL_MCP_TOKEN || "").trim();

  if (requireAuth && !uiPassword && !apiToken) {
    throw new Error(
      "Missing credentials: set AGENT_KERNEL_PASSWORD or AGENT_KERNEL_API_TOKEN (or set AGENT_KERNEL_REQUIRE_AUTH=0 strictly on loopback).",
    );
  }
  if (mcpToken && ((apiToken && mcpToken === apiToken) || (uiPassword && mcpToken === uiPassword))) {
    throw new Error(
      "Security invariant violated: AGENT_KERNEL_MCP_TOKEN must be distinct from AGENT_KERNEL_API_TOKEN and AGENT_KERNEL_PASSWORD.",
    );
  }

  const defaultOrigins = [
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `http://[::1]:${port}`,
  ];
  const allowedOrigins = new Set(defaultOrigins);
  for (const rawOrigin of parseList(env.AGENT_KERNEL_ALLOWED_ORIGINS)) {
    if (rawOrigin === "*" || rawOrigin.toLowerCase() === "null") {
      throw new Error(`Forbidden wildcard or null entry in AGENT_KERNEL_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    let parsed;
    try {
      parsed = new URL(rawOrigin);
    } catch {
      throw new Error(`Invalid origin URL in AGENT_KERNEL_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported origin scheme in AGENT_KERNEL_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    allowedOrigins.add(parsed.origin);
  }

  const allowedHosts = new Set(
    parseList(env.AGENT_KERNEL_ALLOWED_HOSTS).map((h) => h.toLowerCase()),
  );

  const gmaUrl = validateOptionalServiceUrl((env.AGENT_KERNEL_GMA_MCP_URL || "").trim(), (env.AGENT_KERNEL_GMA_MCP_TOKEN || "").trim(), "AGENT_KERNEL_GMA_MCP_URL");
  const gmaToken = (env.AGENT_KERNEL_GMA_MCP_TOKEN || "").trim();
  const ntfyUrl = validateOptionalServiceUrl((env.AGENT_KERNEL_NTFY_URL || "").trim(), (env.AGENT_KERNEL_NTFY_TOKEN || "").trim(), "AGENT_KERNEL_NTFY_URL");
  const ntfyToken = (env.AGENT_KERNEL_NTFY_TOKEN || "").trim();
  const ntfyFormat = (env.AGENT_KERNEL_NTFY_FORMAT || "auto").trim().toLowerCase();

  let countdownMs = 5000;
  if (env.AGENT_KERNEL_COUNTDOWN_MS !== undefined && String(env.AGENT_KERNEL_COUNTDOWN_MS).trim() !== "") {
    const parsedCd = Number(String(env.AGENT_KERNEL_COUNTDOWN_MS).trim());
    if (!Number.isInteger(parsedCd) || parsedCd < 0 || parsedCd > 60000) {
      throw new Error(`Invalid AGENT_KERNEL_COUNTDOWN_MS (must be integer 0..60000): ${env.AGENT_KERNEL_COUNTDOWN_MS}`);
    }
    countdownMs = parsedCd;
  }

  const digestSchedule = {
    morning: (env.AGENT_KERNEL_DIGEST_MORNING || "08:00").trim(),
    evening: (env.AGENT_KERNEL_DIGEST_EVENING || "21:00").trim(),
  };

  return {
    host,
    port,
    requireAuth,
    dataDir,
    botsDir,
    workspaceRoot,
    logRoots,
    dbPath,
    vaultAgeFile,
    ageIdentityFile,
    uiUser,
    uiPassword,
    apiToken,
    mcpToken,
    allowedOrigins,
    allowedHosts,
    allowedFeedUrls: parseList(env.AGENT_KERNEL_ALLOWED_FEED_URLS),
    allowedFeedDomains: parseList(env.AGENT_KERNEL_ALLOWED_FEED_DOMAINS).map((d) => d.toLowerCase()),
    gmaUrl,
    gmaToken,
    ntfyUrl,
    ntfyToken,
    ntfyFormat,
    countdownMs,
    digestSchedule,
    cliHomeAllowlist: {
      claudeDir: env.AGENT_KERNEL_CLAUDE_HOME || "",
      codexDir: env.AGENT_KERNEL_CODEX_HOME || "",
    },
    claudeOauthToken: (env.CLAUDE_CODE_OAUTH_TOKEN || "").trim(),
    allowedRestartServices: parseList(env.AGENT_KERNEL_ALLOWED_SERVICES),
  };
}

/**
 * Ensure kernel data directories exist with strict 0700 permissions on root data directory.
 * @param {object} cfg
 */
export function ensureDataDirs(cfg) {
  fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(cfg.dataDir, 0o700);
  } catch {
    // ignore on platforms without POSIX mode support
  }
  fs.mkdirSync(cfg.botsDir, { recursive: true });
  fs.mkdirSync(cfg.workspaceRoot, { recursive: true });
  fs.mkdirSync(path.join(cfg.workspaceRoot, "notes"), { recursive: true });
  fs.mkdirSync(path.join(cfg.workspaceRoot, "inbox"), { recursive: true });
  fs.mkdirSync(path.join(cfg.workspaceRoot, "archive"), { recursive: true });
  fs.mkdirSync(path.join(cfg.workspaceRoot, "outbox"), { recursive: true });
}

/**
 * Constant-time equality check over SHA-256 digests so lengths never leak timing signals.
 * @param {string} actual
 * @param {string} expected
 * @returns {boolean}
 */
export function timingSafeEqualStr(actual, expected) {
  if (typeof actual !== "string" || typeof expected !== "string" || !expected) {
    return false;
  }
  const a = crypto.createHash("sha256").update(actual, "utf8").digest();
  const b = crypto.createHash("sha256").update(expected, "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

function parseBool(val, defaultVal) {
  if (val === undefined || val === null || val === "") return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(s)) return true;
  if (["0", "false", "no", "off"].includes(s)) return false;
  throw new Error(`Invalid boolean flag: ${val}`);
}

function parseList(val) {
  if (!val) return [];
  return String(val)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * Compute local YYYY-MM-DD day key matching cron local timezone semantics.
 * @param {Date} [date]
 * @returns {string}
 */
export function localDayKey(date = new Date()) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, "0");
  const d = String(date.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

/**
 * Deterministic canonical JSON string (sorted keys) for payload integrity hashing.
 * @param {unknown} val
 * @returns {string}
 */
export function canonicalJson(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map((x) => canonicalJson(x)).join(",")}]`;
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(",")}}`;
}

/**
 * Return SHA-256 hex digest of a UTF-8 string.
 * @param {string} val
 * @returns {string}
 */
export function sha256Hex(val) {
  return crypto.createHash("sha256").update(String(val), "utf8").digest("hex");
}

function validateOptionalServiceUrl(raw, token, label) {
  if (!raw) return "";
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`Invalid URL in ${label}: ${raw}`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`Unsupported protocol in ${label}: ${u.protocol}`);
  }
  const bare = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (token && u.protocol !== "https:" && !LOOPBACK_HOSTS.has(bare)) {
    throw new Error(`Remote authenticated ${label} must use https:// (got ${raw})`);
  }
  return u.toString();
}
