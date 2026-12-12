import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isLoopbackHost, LOOPBACK_HOSTS } from "./shared.mjs";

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

  const extHubHost = (envPick(env, "EXT_HUB_HOST") || "127.0.0.1").trim();
  const extHubPortRaw = envPick(env, "EXT_HUB_PORT");
  const extHubPortStr = extHubPortRaw !== undefined ? String(extHubPortRaw).trim() : "0";
  const extHubPort = Number(extHubPortStr);
  if (!extHubPortStr || !Number.isInteger(extHubPort) || extHubPort < 0 || extHubPort > 65535) {
    throw new Error(`Invalid MYBEE_EXT_HUB_PORT: ${extHubPortStr}`);
  }
  if (extHubPort > 0 && port > 0 && extHubPort === port) {
    throw new Error(`Security invariant violated: MYBEE_EXT_HUB_PORT (${extHubPort}) must differ from MYBEE_PORT (${port}).`);
  }
  if (extHubPort > 0 && !LOOPBACK_HOSTS.has(extHubHost) && !allowRemoteHttp) {
    throw new Error(
      `Refusing plain HTTP bind on non-loopback MYBEE_EXT_HUB_HOST '${extHubHost}' without TLS termination flag MYBEE_ALLOW_REMOTE_HTTP=1`,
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
  const explicitIpcSocket = envPick(env, "IPC_SOCKET");
  const dataDirHash = sha256Hex(path.resolve(dataDir)).slice(0, 16);
  const winPipePath = `\\\\.\\pipe\\mybee-${dataDirHash}`;
  const defaultSockPath = path.join(dataDir, "daemon.sock");
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  const fallbackSockPath = path.join(
    os.tmpdir(),
    `mybee-${dataDirHash}-${uid}`,
    "d.sock",
  );
  const ipcSocketExplicit = Boolean(explicitIpcSocket);
  const ipcSocketPath = explicitIpcSocket
    ? (process.platform === "win32" && explicitIpcSocket.startsWith("\\\\.\\pipe\\")
        ? explicitIpcSocket
        : path.resolve(explicitIpcSocket))
    : process.platform === "win32"
      ? winPipePath
      : Buffer.byteLength(defaultSockPath, "utf8") <= 96
        ? defaultSockPath
        : fallbackSockPath;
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

  const publicUrl = normalizePublicBaseUrl(envPick(env, "PUBLIC_URL"), "MYBEE_PUBLIC_URL");
  if (publicUrl) {
    const pubParsed = new URL(publicUrl);
    if (!requireAuth && !isLoopbackHost(pubParsed.hostname)) {
      throw new Error("Refusing non-loopback MYBEE_PUBLIC_URL while MYBEE_REQUIRE_AUTH is disabled.");
    }
    if (pubParsed.protocol !== "https:" && !isLoopbackHost(pubParsed.hostname)) {
      throw new Error(`Remote MYBEE_PUBLIC_URL must use https:// (got ${publicUrl})`);
    }
    if (requireAuth) {
      allowedOrigins.add(pubParsed.origin);
      allowedHosts.add(pubParsed.host.toLowerCase());
    }
  }

  const extHubAllowedOrigins = new Set(
    extHubPort > 0
      ? [
          `http://127.0.0.1:${extHubPort}`,
          `http://localhost:${extHubPort}`,
          `http://[::1]:${extHubPort}`,
        ]
      : [],
  );
  for (const rawOrigin of parseList(envPick(env, "EXT_HUB_ALLOWED_ORIGINS"))) {
    if (rawOrigin === "*" || rawOrigin.toLowerCase() === "null") {
      throw new Error(`Forbidden wildcard or null entry in MYBEE_EXT_HUB_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    let parsed;
    try {
      parsed = new URL(rawOrigin);
    } catch {
      throw new Error(`Invalid origin URL in MYBEE_EXT_HUB_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`Unsupported origin scheme in MYBEE_EXT_HUB_ALLOWED_ORIGINS: ${rawOrigin}`);
    }
    extHubAllowedOrigins.add(parsed.origin);
  }
  const extHubAllowedHosts = new Set(
    parseList(envPick(env, "EXT_HUB_ALLOWED_HOSTS")).map((h) => h.toLowerCase()),
  );
  const extHubPublicUrl = normalizePublicBaseUrl(envPick(env, "EXT_HUB_PUBLIC_URL"), "MYBEE_EXT_HUB_PUBLIC_URL");
  if (extHubPublicUrl) {
    const extPubParsed = new URL(extHubPublicUrl);
    if (extPubParsed.protocol !== "https:" && !isLoopbackHost(extPubParsed.hostname)) {
      throw new Error(`Remote MYBEE_EXT_HUB_PUBLIC_URL must use https:// (got ${extHubPublicUrl})`);
    }
    extHubAllowedHosts.add(extPubParsed.host.toLowerCase());
    extHubAllowedOrigins.add(extPubParsed.origin);
  }

  const cliPriorityRaw = parseList(envPick(env, "CLI_PRIORITY")).map((s) => s.toLowerCase());
  const validClis = new Set(["claude", "codex", "gemini", "ollama"]);
  const cliPriority = (cliPriorityRaw.length ? cliPriorityRaw : ["claude", "codex", "gemini", "ollama"]).filter((c) =>
    validClis.has(c),
  );
  if (cliPriority.length === 0) cliPriority.push("claude", "codex", "gemini", "ollama");

  const connectorsFile = path.resolve(envPick(env, "CONNECTORS_FILE") || path.join(dataDir, "connectors.json"));
  let sessionCookieDays = 14;
  const cookieDaysRaw = envPick(env, "SESSION_COOKIE_DAYS");
  if (cookieDaysRaw !== undefined && String(cookieDaysRaw).trim() !== "") {
    const parsedDays = Number(String(cookieDaysRaw).trim());
    if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 30) {
      throw new Error(`Invalid MYBEE_SESSION_COOKIE_DAYS (must be integer 1..30): ${cookieDaysRaw}`);
    }
    sessionCookieDays = parsedDays;
  }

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
  if (hermesLocalEndpoint && !hermesAllowApiBilling && !isLoopbackHost(new URL(hermesLocalEndpoint).hostname)) {
    throw new Error(
      `Refusing non-loopback MYBEE_HERMES_LOCAL_ENDPOINT (${hermesLocalEndpoint}) when MYBEE_HERMES_ALLOW_API is disabled.`,
    );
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
    extHubHost,
    extHubPort,
    extHubAllowedOrigins,
    extHubAllowedHosts,
    extHubPublicUrl,
    publicUrl,
    cliPriority,
    connectorsFile,
    sessionCookieDays,
    dataDir,
    botsDir,
    workspaceRoot,
    logRoots,
    dbPath,
    ipcSocketPath,
    ipcSocketExplicit,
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
      geminiDir: envPick(env, "GEMINI_HOME") || "",
    },
    claudeOauthToken: (env.CLAUDE_CODE_OAUTH_TOKEN || "").trim(),
    geminiApiKey: (env.GEMINI_API_KEY || "").trim(),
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

function normalizePublicBaseUrl(rawVal, label) {
  const raw = String(rawVal || "").trim();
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
  if (u.username || u.password) {
    throw new Error(`Credentials are not allowed in ${label}`);
  }
  return u.toString().replace(/\/+$/, "");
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
  if (token && u.protocol !== "https:" && !isLoopbackHost(u.hostname)) {
    throw new Error(`Remote authenticated ${label} must use https:// (got ${raw})`);
  }
  return u.toString();
}
