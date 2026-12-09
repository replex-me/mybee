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
  const host = (envPick(env, "HOST") || "127.0.0.1").trim();
  const portRaw = envPick(env, "PORT");
  const portRawStr = portRaw !== undefined ? String(portRaw).trim() : "4380";
  const portNum = Number(portRawStr);
  if (!portRawStr || !Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
    throw new Error(`Invalid MYBEE_PORT: ${portRawStr}`);
  }
  const port = portNum;
  const requireAuth = parseBool(envPick(env, "REQUIRE_AUTH"), true);

  if (!requireAuth && !LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Refusing unauthenticated bind on non-loopback host: ${host}`);
  }

  const allowRemoteHttp = parseBool(envPick(env, "ALLOW_REMOTE_HTTP"), false);
  if (!LOOPBACK_HOSTS.has(host) && !allowRemoteHttp) {
    throw new Error(
      `Refusing plain HTTP bind on non-loopback host '${host}' without TLS termination flag MYBEE_ALLOW_REMOTE_HTTP=1`,
    );
  }

  const explicitDataDir = envPick(env, "DATA_DIR");
  const defaultMyBeeDir = path.join(os.homedir(), ".mybee");
  const legacyKernelDir = path.join(os.homedir(), ".local-agent-kernel");
  const dataDir = path.resolve(
    explicitDataDir ||
      (!fs.existsSync(defaultMyBeeDir) && fs.existsSync(legacyKernelDir) ? legacyKernelDir : defaultMyBeeDir),
  );
  const botsDir = path.resolve(envPick(env, "BOTS_DIR") || path.join(dataDir, "bots"));
  const workspaceRoot = path.resolve(
    envPick(env, "WORKSPACE_ROOT") || path.join(dataDir, "workspace"),
  );
  const logRoots = parseList(envPick(env, "LOG_ROOTS")).map((p) => path.resolve(p));
  const dbPath = path.resolve(envPick(env, "DB_PATH") || path.join(dataDir, "kernel.sqlite"));
  const vaultAgeFile = path.resolve(envPick(env, "VAULT_AGE_FILE") || path.join(dataDir, "vault.age"));
  const rawAgeKeyFile = envPick(env, "AGE_KEY_FILE");
  const ageIdentityFile = rawAgeKeyFile
    ? path.resolve(rawAgeKeyFile)
    : path.join(dataDir, "kernel.agekey");

  const uiUser = (envPick(env, "USER") || "admin").trim();
  const uiPassword = (envPick(env, "PASSWORD") || "").trim();
  const apiToken = (envPick(env, "API_TOKEN") || "").trim();
  const mcpToken = (envPick(env, "MCP_TOKEN") || "").trim();

  if (requireAuth && !uiPassword && !apiToken) {
    throw new Error(
      "Missing credentials: set MYBEE_PASSWORD or MYBEE_API_TOKEN (or set MYBEE_REQUIRE_AUTH=0 strictly on loopback).",
    );
  }
  if (mcpToken && ((apiToken && mcpToken === apiToken) || (uiPassword && mcpToken === uiPassword))) {
    throw new Error(
      "Security invariant violated: MYBEE_MCP_TOKEN must be distinct from MYBEE_API_TOKEN and MYBEE_PASSWORD.",
    );
  }

  const defaultOrigins = [
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `http://[::1]:${port}`,
  ];
  const allowedOrigins = new Set(defaultOrigins);
  for (const rawOrigin of parseList(envPick(env, "ALLOWED_ORIGINS"))) {
    if (rawOrigin === "*" || rawOrigin.toLowerCase() === "null") {
      throw new Error(`Forbidden wildcard or null entry in MYBEE_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    let parsed;
    try {
      parsed = new URL(rawOrigin);
    } catch {
      throw new Error(`Invalid origin URL in MYBEE_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported origin scheme in MYBEE_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    allowedOrigins.add(parsed.origin);
  }

  const allowedHosts = new Set(
    parseList(envPick(env, "ALLOWED_HOSTS")).map((h) => h.toLowerCase()),
  );

  const gmaUrl = validateOptionalServiceUrl((envPick(env, "GMA_MCP_URL") || "").trim(), (envPick(env, "GMA_MCP_TOKEN") || "").trim(), "MYBEE_GMA_MCP_URL");
  const gmaToken = (envPick(env, "GMA_MCP_TOKEN") || "").trim();
  const ntfyUrl = validateOptionalServiceUrl((envPick(env, "NTFY_URL") || "").trim(), (envPick(env, "NTFY_TOKEN") || "").trim(), "MYBEE_NTFY_URL");
  const ntfyToken = (envPick(env, "NTFY_TOKEN") || "").trim();
  const ntfyFormat = (envPick(env, "NTFY_FORMAT") || "auto").trim().toLowerCase();

  const mailDriver = (envPick(env, "MAIL_DRIVER") || "local").trim().toLowerCase();
  if (!["local", "gws", "himalaya", "auto"].includes(mailDriver)) {
    throw new Error(`Invalid MYBEE_MAIL_DRIVER: ${mailDriver}`);
  }
  const calendarDriver = (envPick(env, "CALENDAR_DRIVER") || "local").trim().toLowerCase();
  if (!["local", "gws", "auto"].includes(calendarDriver)) {
    throw new Error(`Invalid MYBEE_CALENDAR_DRIVER: ${calendarDriver}`);
  }
  const gwsBin = (envPick(env, "GWS_BIN") || "").trim();
  const himalayaBin = (envPick(env, "HIMALAYA_BIN") || "").trim();
  const himalayaAccount = (envPick(env, "HIMALAYA_ACCOUNT") || "").trim();
  const himalayaFolder = (envPick(env, "HIMALAYA_FOLDER") || "INBOX").trim();
  const gwsCalendarId = (envPick(env, "GWS_CALENDAR_ID") || "primary").trim();

  const runtimeDefault = (envPick(env, "RUNTIME_DEFAULT") || "native").trim().toLowerCase();
  if (!["native", "paseo", "hermes", "auto"].includes(runtimeDefault)) {
    throw new Error(`Invalid MYBEE_RUNTIME_DEFAULT: ${runtimeDefault}`);
  }

  const hermesAllowApiBilling = parseBool(envPick(env, "HERMES_ALLOW_API"), false);
  const hermesLocalEndpoint = validateOptionalServiceUrl(
    (envPick(env, "HERMES_LOCAL_ENDPOINT") || "").trim(),
    "",
    "MYBEE_HERMES_LOCAL_ENDPOINT",
  );
  if (hermesLocalEndpoint && !hermesAllowApiBilling) {
    const epHost = new URL(hermesLocalEndpoint).hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (!LOOPBACK_HOSTS.has(epHost)) {
      throw new Error(
        `Refusing non-loopback MYBEE_HERMES_LOCAL_ENDPOINT (${hermesLocalEndpoint}) when MYBEE_HERMES_ALLOW_API is disabled.`,
      );
    }
  }

  const gatewayToken = (envPick(env, "GATEWAY_WEBHOOK_TOKEN") || "").trim();
  if (
    gatewayToken &&
    ((apiToken && gatewayToken === apiToken) ||
      (uiPassword && gatewayToken === uiPassword) ||
      (mcpToken && gatewayToken === mcpToken))
  ) {
    throw new Error(
      "Security invariant violated: MYBEE_GATEWAY_WEBHOOK_TOKEN must be distinct from API, UI, and MCP tokens.",
    );
  }
  if (requireAuth) {
    for (const [label, secretVal] of [
      ["MYBEE_PASSWORD", uiPassword],
      ["MYBEE_API_TOKEN", apiToken],
      ["MYBEE_MCP_TOKEN", mcpToken],
      ["MYBEE_GATEWAY_WEBHOOK_TOKEN", gatewayToken],
    ]) {
      if (secretVal && secretVal.length < 8) {
        throw new Error(`Security invariant violated: ${label} must be at least 8 characters.`);
      }
    }
  }

  let countdownMs = 5000;
  const countdownRaw = envPick(env, "COUNTDOWN_MS");
  if (countdownRaw !== undefined && String(countdownRaw).trim() !== "") {
    const parsedCd = Number(String(countdownRaw).trim());
    if (!Number.isInteger(parsedCd) || parsedCd < 0 || parsedCd > 60000) {
      throw new Error(`Invalid MYBEE_COUNTDOWN_MS (must be integer 0..60000): ${countdownRaw}`);
    }
    countdownMs = parsedCd;
  }

  const digestSchedule = {
    morning: (envPick(env, "DIGEST_MORNING") || "08:00").trim(),
    evening: (envPick(env, "DIGEST_EVENING") || "21:00").trim(),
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
    allowedFeedUrls: parseList(envPick(env, "ALLOWED_FEED_URLS")),
    allowedFeedDomains: parseList(envPick(env, "ALLOWED_FEED_DOMAINS")).map((d) => d.toLowerCase()),
    gmaUrl,
    gmaToken,
    ntfyUrl,
    ntfyToken,
    ntfyFormat,
    countdownMs,
    digestSchedule,
    cliHomeAllowlist: {
      claudeDir: envPick(env, "CLAUDE_HOME") || "",
      codexDir: envPick(env, "CODEX_HOME") || "",
    },
    claudeOauthToken: (env.CLAUDE_CODE_OAUTH_TOKEN || "").trim(),
    allowedRestartServices: parseList(envPick(env, "ALLOWED_SERVICES")),
    runtimeDefault,
    gatewayToken,
    paseo: {
      binPath: (envPick(env, "PASEO_BIN") || "").trim(),
      host: (envPick(env, "PASEO_HOST") || "").trim(),
      home: (envPick(env, "PASEO_HOME") || "").trim(),
      workspaceId: (envPick(env, "PASEO_WORKSPACE") || "").trim(),
    },
    hermes: {
      binPath: (envPick(env, "HERMES_BIN") || "").trim(),
      profile: (envPick(env, "HERMES_PROFILE") || "").trim(),
      localEndpoint: hermesLocalEndpoint,
      allowApiBilling: hermesAllowApiBilling,
    },
    mail: {
      driver: mailDriver,
      gwsBin,
      himalayaBin,
      himalayaAccount,
      himalayaFolder,
    },
    calendar: {
      driver: calendarDriver,
      gwsBin,
      calendarId: gwsCalendarId,
    },
  };
}

function envPick(env, suffix) {
  const mybeeKey = `MYBEE_${suffix}`;
  if (env[mybeeKey] !== undefined) return env[mybeeKey];
  return env[`AGENT_KERNEL_${suffix}`];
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
 * Return UTC ISO timestamp for local midnight of the given date
 * (safe to compare against UTC ISO `created_at` columns across all timezones).
 * @param {Date} [date]
 * @returns {string}
 */
export function localDayStartIso(date = new Date()) {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate()).toISOString();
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
