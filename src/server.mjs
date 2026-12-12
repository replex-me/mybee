import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRuntimeAdapterRegistry } from "./adapters/registry.mjs";
import { buildHermesGatewayConfig } from "./adapters/hermes-adapter.mjs";
import { getBot, listBots, loadBotsFromDir } from "./bot-loader.mjs";
import { approveConnectorsFile, loadConnectorsFromFile } from "./connector-loader.mjs";
import { detectClisAsync } from "./cli-runner.mjs";
import { localDayStartIso, timingSafeEqualStr } from "./config.mjs";
import { openDatabase, runInTx, setAuditRedactor } from "./db.mjs";
import { runDoctorAsync } from "./doctor.mjs";
import {
  authenticateExternalBot,
  consumeExternalBotRateLimit,
  createExternalBot,
  handleExternalHubMcp,
  listExternalBots,
  listPermittedExternalCapabilities,
  revokeExternalBot,
  rotateExternalBotToken,
  updateExternalBot,
} from "./external-hub.mjs";
import { GmaBridge, preserveUnredactedMemoryFields } from "./gma-bridge.mjs";
import { sendL2PushNotification, sendTestNotification } from "./notify.mjs";
import { handleOperatorMcp } from "./operator-mcp.mjs";
import {
  buildFilteredSummary,
  buildMemoryCounts,
  buildOverview,
  buildUndoStats,
  enrichBotsForUi,
  listCapabilitiesSummary,
  redactRunRow,
} from "./overview.mjs";
import { listPolicyRules, promoteTrustRule, revokeAllPolicyRules, revokePolicyRule, updateBotCapabilityLevel } from "./policy.mjs";
import { BotScheduler } from "./scheduler.mjs";
import { SUPPORTED_MCP_VERSIONS, extractBearerToken, httpError, safeParseJson } from "./shared.mjs";
import { BlindVault } from "./vault.mjs";
import { CapabilityBroker } from "./broker.mjs";
import { pinWorkspaceRoot, warmupConfinedFsWorkerAsync } from "./capabilities/files.mjs";
import { buildCapabilityRegistry } from "./capabilities/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(__dirname, "..", "ui");
const UI_STATIC_ALLOWLIST = new Set([
  "/",
  "/index.html",
  "/tokens.css",
  "/styles.css",
  "/icons.js",
  "/state.js",
  "/views-workspace.js",
  "/views-manage.js",
  "/modals.js",
  "/app.js",
  "/manifest.webmanifest",
  "/sw.js",
  "/icon.svg",
  "/icon-192.png",
  "/icon-512.png",
  "/apple-touch-icon.png",
]);
const SESSION_COOKIE_NAME = "mybee_sess";
const MAX_BODY_BYTES = 512 * 1024;
const SESSION_TTL_MS = 12 * 3600 * 1000;
const MAX_SSE_CLIENTS = 32;

/**
 * Create the full MyBee runtime (DB, Vault, GMA, Registry, Broker, Scheduler, HTTP Server).
 * Supports `{ routes: "broker-only" }` so ephemeral `mybee run` processes never expose UI/API/operator MCP routes.
 *
 * @param {object} cfg
 * @param {{ routes?: 'full'|'broker-only', vaultOverrides?: Record<string, string>, capabilityOpts?: object, mockCliHandler?: Function, extraCtx?: object, allowKeychain?: boolean }} [opts]
 */
export function createKernelApp(cfg, opts = {}) {
  const routeMode = opts.routes || "full";
  const db = openDatabase(cfg.dbPath);
  const dbInstanceId = shaToken(
    fs.existsSync(cfg.dbPath) ? fs.realpathSync(cfg.dbPath) : path.resolve(cfg.dbPath),
  ).slice(0, 16);
  const vault = new BlindVault({
    ageFile: cfg.vaultAgeFile,
    ageKeyFile: cfg.ageIdentityFile,
    memoryOverrides: opts.vaultOverrides || {},
    allowKeychain: opts.allowKeychain !== false,
  });
  for (const [k, v] of [
    ["runtime.ui_password", cfg.uiPassword],
    ["runtime.api_token", cfg.apiToken],
    ["runtime.mcp_token", cfg.mcpToken],
    ["runtime.gateway_token", cfg.gatewayToken],
    ["runtime.gma_token", cfg.gmaToken],
    ["runtime.ntfy_token", cfg.ntfyToken],
    ["claude.oauth_token", cfg.claudeOauthToken],
    ["gemini.api_key", cfg.geminiApiKey],
  ]) {
    if (v) vault._trackSecretValue(k, v);
  }
  vault.warmupAgeSecrets();
  setAuditRedactor(db, (v) => vault.redactOutput(v));
  if (cfg.workspaceRoot && fs.existsSync(cfg.workspaceRoot)) {
    try {
      pinWorkspaceRoot(cfg.workspaceRoot);
    } catch {
      // let confined file operations surface invalid/symlinked roots cleanly
    }
  }
  const gma = new GmaBridge(db, { gmaUrl: cfg.gmaUrl, gmaToken: cfg.gmaToken, vault });
  let connectorState = loadConnectorsFromFile(cfg.connectorsFile, {
    db,
    fetchFn: opts.connectorFetchFn,
    execFileFn: opts.connectorExecFileFn,
    resolveHost: opts.connectorResolveHost,
  });
  let connectorLoadedNames = new Set(connectorState.capabilities.map((c) => c.name));
  const registry = buildCapabilityRegistry({
    ...(opts.capabilityOpts || {}),
    extraCapabilities: [
      ...connectorState.capabilities,
      ...(Array.isArray(opts.capabilityOpts?.extraCapabilities) ? opts.capabilityOpts.extraCapabilities : []),
    ],
  });
  loadBotsFromDir(db, cfg.botsDir, { workspaceRoot: cfg.workspaceRoot });

  const sessionTokens = new Map();
  const directLogoutEpoch = new Map();
  const familyLogoutEpoch = new Map();
  const runtimeRevokedFamilies = new Set();
  const runtimeRevokedHashes = new Set();
  const pendingDbRevocations = new Map();
  const MAX_LOGOUT_EPOCH_ENTRIES = 5000;
  const LOGOUT_EPOCH_TTL_MS = 5 * 60 * 1000;
  const MAX_RUNTIME_REVOKED_ENTRIES = 10000;
  const MAX_PENDING_DB_REVOCATIONS = 500;
  const PENDING_DB_REVOCATION_TTL_MS = 30 * 60 * 1000;
  const LOGOUT_RETRY_TTL_MS = 7 * 24 * 60 * 60 * 1000;
  const inFlightEpochKeys = new Map();
  const retainEpochKey = (key) => {
    if (!key) return;
    inFlightEpochKeys.set(key, (inFlightEpochKeys.get(key) || 0) + 1);
  };
  const releaseEpochKey = (key) => {
    if (!key) return;
    const next = (inFlightEpochKeys.get(key) || 0) - 1;
    if (next <= 0) inFlightEpochKeys.delete(key);
    else inFlightEpochKeys.set(key, next);
  };
  const loadOrCreateLogoutHmacKey = () => {
    if (routeMode !== "full" || opts.manageSessions === false || !cfg.dataDir) {
      return crypto.randomBytes(32);
    }
    try {
      const stateDir = path.join(cfg.dataDir, "state");
      fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
      const keyPath = path.join(stateDir, "logout-hmac.key");
      const st = fs.lstatSync(keyPath, { throwIfNoEntry: false });
      if (st && st.isSymbolicLink()) {
        throw new Error("Refusing symlinked logout-hmac.key");
      }
      if (st && st.isFile()) {
        const existingHex = fs.readFileSync(keyPath, "utf8").trim();
        if (/^[0-9a-f]{64}$/i.test(existingHex)) {
          return Buffer.from(existingHex, "hex");
        }
      }
      const generatedHex = crypto.randomBytes(32).toString("hex");
      const tmpPath = path.join(stateDir, `.tmp-logout-hmac-${process.pid}-${crypto.randomBytes(6).toString("hex")}`);
      const fd = fs.openSync(
        tmpPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0),
        0o600,
      );
      try {
        fs.writeSync(fd, `${generatedHex}\n`, null, "utf8");
        try {
          fs.fsyncSync(fd);
        } catch {
          // ignore unsupported fsync
        }
      } finally {
        fs.closeSync(fd);
      }
      try {
        fs.linkSync(tmpPath, keyPath);
        try { fs.unlinkSync(tmpPath); } catch {}
        return Buffer.from(generatedHex, "hex");
      } catch (linkErr) {
        if (linkErr?.code === "EEXIST") {
          try { fs.unlinkSync(tmpPath); } catch {}
          const winnerHex = fs.readFileSync(keyPath, "utf8").trim();
          if (/^[0-9a-f]{64}$/i.test(winnerHex)) {
            return Buffer.from(winnerHex, "hex");
          }
        }
        if (linkErr?.code === "EXDEV" || linkErr?.code === "ENOSYS" || linkErr?.code === "EPERM") {
          fs.renameSync(tmpPath, keyPath);
          return Buffer.from(generatedHex, "hex");
        }
        try { fs.unlinkSync(tmpPath); } catch {}
        throw linkErr;
      }
    } catch {
      return crypto.randomBytes(32);
    }
  };
  const logoutHmacKey = loadOrCreateLogoutHmacKey();
  const signLogoutRetryToken = (targets) => {
    if (!Array.isArray(targets) || targets.length === 0) return "";
    const compact = targets
      .slice(0, 8)
      .map((t) => [String(t?.familyId || ""), String(t?.seedHash || "")])
      .filter(([f, h]) => f || h);
    if (compact.length === 0) return "";
    const payloadObj = { v: 1, exp: Date.now() + LOGOUT_RETRY_TTL_MS, t: compact };
    const b64 = Buffer.from(JSON.stringify(payloadObj), "utf8").toString("base64url");
    const mac = crypto.createHmac("sha256", logoutHmacKey).update(`v1.${b64}`).digest("hex");
    return `v1.${b64}.${mac}`;
  };
  const verifyLogoutRetryToken = (tok) => {
    if (typeof tok !== "string" || !tok.startsWith("v1.") || tok.length > 4096) return null;
    const parts = tok.split(".");
    if (parts.length !== 3 || !parts[1] || !/^[0-9a-f]{64}$/i.test(parts[2])) return null;
    const expectedMac = crypto.createHmac("sha256", logoutHmacKey).update(`v1.${parts[1]}`).digest("hex");
    if (!timingSafeEqualStr(parts[2].toLowerCase(), expectedMac)) return null;
    try {
      const decoded = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
      if (!decoded || decoded.v !== 1 || !Number.isFinite(decoded.exp) || decoded.exp <= Date.now()) return null;
      if (!Array.isArray(decoded.t) || decoded.t.length === 0 || decoded.t.length > 8) return null;
      const out = [];
      for (const pair of decoded.t) {
        if (!Array.isArray(pair) || pair.length !== 2) return null;
        const fam = typeof pair[0] === "string" ? pair[0] : "";
        const h = typeof pair[1] === "string" ? pair[1] : "";
        if (!fam && !h) return null;
        out.push({ familyId: fam, seedHash: h });
      }
      return out;
    } catch {
      return null;
    }
  };
  const isNoSuchTableErr = (err) => /no such table/i.test(String(err?.message || err || ""));
  const trackRuntimeRevoked = (set, value) => {
    if (!value) return;
    set.delete(value);
    set.add(value);
    if (set.size > MAX_RUNTIME_REVOKED_ENTRIES) {
      const oldest = set.values().next().value;
      if (oldest) set.delete(oldest);
    }
  };
  const isSessionHashKnownInDb = (tokenHash) => {
    if (!tokenHash) return false;
    try {
      const row = db.prepare(`SELECT 1 FROM ui_sessions WHERE token_hash = ? LIMIT 1`).get(tokenHash);
      return Boolean(row);
    } catch {
      return false;
    }
  };
  const isKnownSessionHash = (tokenHash) =>
    Boolean(tokenHash && (sessionTokens.has(tokenHash) || runtimeRevokedHashes.has(tokenHash) || isSessionHashKnownInDb(tokenHash)));
  const isFamilyRevokedInDb = (familyId, tokenHash = "") => {
    if ((familyId && runtimeRevokedFamilies.has(familyId)) || (tokenHash && runtimeRevokedHashes.has(tokenHash))) {
      return true;
    }
    if (!familyId && !tokenHash) return false;
    try {
      const row = db
        .prepare(`SELECT 1 FROM ui_revoked_families WHERE family_id = ? OR family_id = ? LIMIT 1`)
        .get(familyId || "", tokenHash || "");
      return Boolean(row);
    } catch (err) {
      if (isNoSuchTableErr(err)) return false;
      return true;
    }
  };
  const isSessionHashActiveInDb = (tokenHash) => {
    if (!tokenHash) return false;
    if (runtimeRevokedHashes.has(tokenHash)) return false;
    try {
      const row = db.prepare(`SELECT expires_at, family_id FROM ui_sessions WHERE token_hash = ?`).get(tokenHash);
      if (!row || row.expires_at <= Date.now()) return false;
      if (isFamilyRevokedInDb(row.family_id || tokenHash, tokenHash)) return false;
      return true;
    } catch (err) {
      if (isNoSuchTableErr(err)) return sessionTokens.has(tokenHash);
      return false;
    }
  };
  const pruneEpochMap = (map, nowMs = Date.now()) => {
    for (const [k, rec] of map.entries()) {
      if ((inFlightEpochKeys.get(k) || 0) > 0) continue;
      if (!rec || typeof rec !== "object" || nowMs - Number(rec.updatedAt || 0) > LOGOUT_EPOCH_TTL_MS) {
        map.delete(k);
      }
    }
  };
  const getEpochValue = (map, key, nowMs = Date.now()) => {
    if (!key) return 0;
    const rec = map.get(key);
    if (!rec) return 0;
    if ((inFlightEpochKeys.get(key) || 0) === 0 && nowMs - Number(rec.updatedAt || 0) > LOGOUT_EPOCH_TTL_MS) {
      map.delete(key);
      return 0;
    }
    return Number(rec.epoch || 0);
  };
  const bumpEpochMap = (map, key) => {
    if (!key) return;
    const nowMs = Date.now();
    pruneEpochMap(map, nowMs);
    const prev = map.get(key);
    const next = (prev ? Number(prev.epoch || 0) : 0) + 1;
    map.delete(key);
    map.set(key, { epoch: next, updatedAt: nowMs });
    if (map.size > MAX_LOGOUT_EPOCH_ENTRIES) {
      for (const candKey of map.keys()) {
        if ((inFlightEpochKeys.get(candKey) || 0) === 0 && candKey !== key) {
          map.delete(candKey);
          break;
        }
      }
    }
  };
  const daemonChallengeSecret =
    routeMode === "full" && opts.manageSessions !== false ? crypto.randomBytes(32).toString("hex") : "";
  const loginFailures = new Map();
  const deleteUiSession = (tokenHash) => {
    try {
      db.prepare(`DELETE FROM ui_sessions WHERE token_hash = ?`).run(tokenHash);
    } catch {
      // ignore DB closed/missing
    }
  };
  const lookupSessionFamilyId = (tokenHash) => {
    if (!tokenHash) return "";
    try {
      const row = db.prepare(`SELECT family_id FROM ui_sessions WHERE token_hash = ?`).get(tokenHash);
      if (row?.family_id) return String(row.family_id);
    } catch {
      // ignore DB closed/missing
    }
    const memRec = sessionTokens.get(tokenHash);
    if (memRec?.familyId) return memRec.familyId;
    return "";
  };
  const persistUiSession = (tokenHash, user, expiresAt, familyId) => {
    try {
      db.prepare(
        `INSERT INTO ui_sessions (token_hash, user, expires_at, family_id, created_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(token_hash) DO UPDATE SET user = excluded.user, expires_at = excluded.expires_at, family_id = excluded.family_id`,
      ).run(tokenHash, user, expiresAt, familyId || tokenHash, new Date().toISOString());
    } catch {
      // ignore DB write issue
    }
  };
  const revokeSessionFamily = (familyId, seedHash = "", { throwOnDbError = false, revokedOut = null } = {}) => {
    const revoked = revokedOut || new Set();
    const nowIso = new Date().toISOString();
    if (seedHash) {
      trackRuntimeRevoked(runtimeRevokedHashes, seedHash);
      sessionTokens.delete(seedHash);
      revoked.add(seedHash);
    }
    if (familyId) {
      trackRuntimeRevoked(runtimeRevokedFamilies, familyId);
      bumpEpochMap(familyLogoutEpoch, familyId);
      for (const [h, rec] of [...sessionTokens.entries()]) {
        if (rec?.familyId === familyId) {
          trackRuntimeRevoked(runtimeRevokedHashes, h);
          sessionTokens.delete(h);
          revoked.add(h);
        }
      }
    }
    const persistRevokedFamilyMarkers = (propagate = false) => {
      try {
        if (familyId) {
          db.prepare(
            `INSERT INTO ui_revoked_families (family_id, revoked_at) VALUES (?, ?)
             ON CONFLICT(family_id) DO UPDATE SET revoked_at = excluded.revoked_at`,
          ).run(familyId, nowIso);
        } else if (seedHash) {
          db.prepare(
            `INSERT INTO ui_revoked_families (family_id, revoked_at) VALUES (?, ?)
             ON CONFLICT(family_id) DO UPDATE SET revoked_at = excluded.revoked_at`,
          ).run(seedHash, nowIso);
        }
      } catch (revErr) {
        if (propagate && !isNoSuchTableErr(revErr)) {
          throw revErr;
        }
      }
    };
    try {
      runInTx(db, () => {
        if (familyId && seedHash) {
          for (const r of db.prepare(`SELECT token_hash FROM ui_sessions WHERE family_id = ? OR token_hash = ?`).all(familyId, seedHash)) {
            if (r?.token_hash) revoked.add(r.token_hash);
          }
          db.prepare(`DELETE FROM ui_sessions WHERE family_id = ? OR token_hash = ?`).run(familyId, seedHash);
        } else if (familyId) {
          for (const r of db.prepare(`SELECT token_hash FROM ui_sessions WHERE family_id = ?`).all(familyId)) {
            if (r?.token_hash) revoked.add(r.token_hash);
          }
          db.prepare(`DELETE FROM ui_sessions WHERE family_id = ?`).run(familyId);
        } else if (seedHash) {
          db.prepare(`DELETE FROM ui_sessions WHERE token_hash = ?`).run(seedHash);
        }
        persistRevokedFamilyMarkers(throwOnDbError);
      });
    } catch (err) {
      if (!throwOnDbError || isNoSuchTableErr(err)) {
        persistRevokedFamilyMarkers(false);
      }
      if (throwOnDbError && !isNoSuchTableErr(err)) {
        throw err;
      }
      // ignore DB closed/missing
    }
    return revoked;
  };
  const redactClip = (raw, maxLen = 2000) => {
    const s = String(raw || "");
    const masked = vault
      ? vault.redactSearchQuery
        ? String(vault.redactSearchQuery(s))
        : String(vault.redactOutput(s))
      : s;
    return masked.slice(0, maxLen);
  };
  const authFingerprint = shaToken(
    JSON.stringify({
      requireAuth: Boolean(cfg.requireAuth),
      user: cfg.uiUser || "",
      passHash: cfg.uiPassword ? shaToken(cfg.uiPassword) : "",
      apiHash: cfg.apiToken ? shaToken(cfg.apiToken) : "",
    }),
  );
  if (routeMode === "full" && opts.manageSessions !== false) {
    const nowMs = Date.now();
    try {
      const fpRow = db.prepare(`SELECT value FROM kv_meta WHERE key = 'ui_auth_fingerprint'`).get();
      if (!cfg.requireAuth || !fpRow || fpRow.value !== authFingerprint) {
        db.prepare(`DELETE FROM ui_sessions`).run();
        db.prepare(
          `INSERT INTO kv_meta (key, value, updated_at) VALUES ('ui_auth_fingerprint', ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        ).run(authFingerprint, new Date().toISOString());
      } else {
        try {
          db.prepare(
            `DELETE FROM ui_sessions
             WHERE expires_at <= ?
                OR family_id IN (SELECT family_id FROM ui_revoked_families)
                OR token_hash IN (SELECT family_id FROM ui_revoked_families)`,
          ).run(nowMs);
        } catch {
          db.prepare(`DELETE FROM ui_sessions WHERE expires_at <= ?`).run(nowMs);
        }
        for (const sRow of db.prepare(`SELECT token_hash, user, expires_at, family_id FROM ui_sessions WHERE expires_at > ?`).all(nowMs)) {
          const fam = sRow.family_id || sRow.token_hash;
          if (isFamilyRevokedInDb(fam, sRow.token_hash)) continue;
          sessionTokens.set(sRow.token_hash, {
            expiresAt: sRow.expires_at,
            user: sRow.user,
            familyId: fam,
          });
        }
      }
    } catch {
      // ignore if partial test DB lacks ui_sessions
    }
  }
  const sseClients = new Set(); // Set<{ res, sessionHash: string }>
  const closeSseForHashes = (hashes) => {
    if (!hashes || hashes.size === 0) return;
    for (const client of [...sseClients]) {
      if (!client.sessionHash || !hashes.has(client.sessionHash)) continue;
      sseClients.delete(client);
      try {
        client.res.end();
      } catch {
        // ignore end errors
      }
      try {
        client.res.destroy();
      } catch {
        // ignore destroy errors
      }
    }
  };
  const emitEvent = (type, payload) => {
    const safePayload = vault
      ? type.startsWith("policy.")
        ? vault.redactCaseInsensitive(payload)
        : vault.redactOutput(payload)
      : payload;
    const line = `event: ${type}\ndata: ${JSON.stringify(safePayload)}\n\n`;
    for (const client of [...sseClients]) {
      const res = client.res;
      if (client.sessionHash && !isSessionHashActiveInDb(client.sessionHash)) {
        sessionTokens.delete(client.sessionHash);
        sseClients.delete(client);
        try { res.end(); } catch { /* ignore */ }
        try { res.destroy(); } catch { /* ignore */ }
        continue;
      }
      try {
        if (res.destroyed || res.writableEnded || res.writableLength > 256 * 1024) {
          sseClients.delete(client);
          try { res.destroy(); } catch { /* ignore */ }
          continue;
        }
        res.write(line);
      } catch {
        sseClients.delete(client);
      }
    }
  };
  const ssePingTimer = setInterval(() => {
    const now = Date.now();
    const expiredHashes = new Set();
    for (const [tok, exp] of sessionTokens) {
      if (!exp || exp.expiresAt <= now) {
        sessionTokens.delete(tok);
        expiredHashes.add(tok);
      }
    }
    if (expiredHashes.size > 0) {
      closeSseForHashes(expiredHashes);
      try {
        db.prepare(`DELETE FROM ui_sessions WHERE expires_at <= ?`).run(now);
      } catch {
        // ignore if DB closed
      }
    }
    for (const client of [...sseClients]) {
      const res = client.res;
      if (client.sessionHash && !isSessionHashActiveInDb(client.sessionHash)) {
        sessionTokens.delete(client.sessionHash);
        sseClients.delete(client);
        try { res.end(); } catch { /* ignore */ }
        try { res.destroy(); } catch { /* ignore */ }
        continue;
      }
      try {
        if (!res.destroyed && !res.writableEnded) res.write(": ping\n\n");
      } catch {
        sseClients.delete(client);
      }
    }
  }, 15000);
  if (typeof ssePingTimer.unref === "function") ssePingTimer.unref();

  let listenPort = cfg.port;
  let extHubListenPort = cfg.extHubPort || 0;
  const brokerBaseUrlProvider = () => `http://${cfg.host === "::1" ? "[::1]" : cfg.host}:${listenPort}`;

  const reloadConnectorsIntoRegistry = (preloadedState = null) => {
    const nextState =
      preloadedState ||
      loadConnectorsFromFile(cfg.connectorsFile, {
        db,
        fetchFn: opts.connectorFetchFn,
        execFileFn: opts.connectorExecFileFn,
        resolveHost: opts.connectorResolveHost,
      });
    const nextNames = new Set();
    for (const cap of nextState.capabilities) {
      if (registry.has(cap.name) && !connectorLoadedNames.has(cap.name)) {
        throw httpError(409, `Connector capability '${cap.name}' conflicts with existing non-file capability.`);
      }
      nextNames.add(cap.name);
    }
    for (const prevName of connectorLoadedNames) {
      registry.delete(prevName);
    }
    for (const cap of nextState.capabilities) {
      registry.set(cap.name, cap);
    }
    connectorLoadedNames = nextNames;
    connectorState = nextState;
    return connectorState;
  };

  const broker = new CapabilityBroker({
    db,
    cfg,
    vault,
    gma,
    registry,
    onEvent: emitEvent,
    onNotifyL2: (ticket) => sendL2PushNotification(cfg, ticket),
    extraCtx: opts.extraCtx || {},
  });

  const adapterRegistry = opts.adapterRegistry || createRuntimeAdapterRegistry({ cfg, ...(opts.adapterOpts || {}) });

  const scheduler = new BotScheduler({
    db,
    cfg,
    broker,
    gma,
    onEvent: emitEvent,
    brokerBaseUrlProvider,
    mockCliHandler: opts.mockCliHandler || null,
    adapterRegistry,
  });
  broker.onContinueRun = (runId, ticket, execOut) => scheduler.continueAfterApproval(runId, ticket, execOut);

  const server = http.createServer((req, res) => {
    handleHttp(req, res).catch((err) => {
      if (!res.headersSent) {
        const status = err?.statusCode && Number.isInteger(err.statusCode) ? err.statusCode : 500;
        const rawErr = err?.message || "Request error";
        const safeDetail = String(vault ? vault.redactOutput(String(rawErr)) : rawErr);
        const msg = status >= 500 ? "Internal server error" : safeDetail;
        if (status >= 500) {
          console.error(`[mybee] HTTP 500:`, safeDetail);
        }
        writeJson(res, status, { ok: false, error: msg });
      }
    });
  });

  server.requestTimeout = 150000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 5000;

  const ipcSocketEnabled =
    routeMode === "full" &&
    opts.manageSessions !== false &&
    opts.enableIpcSocket !== false &&
    Boolean(cfg.ipcSocketPath);
  let activeIpcSocketPath = "";
  const ipcServer = ipcSocketEnabled
    ? http.createServer((req, res) => {
        handleHttp(req, res).catch((err) => {
          if (!res.headersSent) {
            const status = err?.statusCode && Number.isInteger(err.statusCode) ? err.statusCode : 500;
            const rawErr = err?.message || "Request error";
            const safeDetail = String(vault ? vault.redactOutput(String(rawErr)) : rawErr);
            const msg = status >= 500 ? "Internal server error" : safeDetail;
            if (status >= 500) {
              console.error(`[mybee-ipc] HTTP 500:`, safeDetail);
            }
            writeJson(res, status, { ok: false, error: msg });
          }
        });
      })
    : null;
  if (ipcServer) {
    ipcServer.requestTimeout = 150000;
    ipcServer.headersTimeout = 10000;
    ipcServer.keepAliveTimeout = 5000;
  }
  const isLocalTrustedTransport = (req) =>
    Boolean(isLoopbackSocket(req.socket?.remoteAddress) || (ipcServer && req.socket?.server === ipcServer));

  async function readAuthedJson(req, optional = false) {
    const body = optional ? await readOptionalJsonObject(req) : await readJsonObject(req);
    if (cfg.requireAuth) {
      const stillAuthed = checkOperatorAuth(
        req,
        cfg,
        sessionTokens,
        (expiredHash) => {
          deleteUiSession(expiredHash);
          closeSseForHashes(new Set([expiredHash]));
        },
        db,
        runtimeRevokedHashes,
        runtimeRevokedFamilies,
      );
      if (!stillAuthed) {
        throw httpError(401, "Session or credentials revoked while receiving request.");
      }
    }
    return body;
  }

  async function handleHttp(req, res) {
    const rawUrl = req.url || "/";
    if (rawUrl.includes("\0") || rawUrl.includes("\\") || rawUrl.startsWith("//") || rawUrl.includes("/../") || rawUrl.endsWith("/..")) {
      return writeJson(res, 400, { ok: false, error: "Malformed URL path" });
    }
    const rawHost = String(req.headers.host || "").trim();
    if (!isHostAllowed(rawHost, cfg, listenPort)) {
      return writeJson(res, 421, { ok: false, error: "Misdirected Request: untrusted Host header" });
    }

    const url = new URL(rawUrl, `http://${rawHost || "127.0.0.1"}`);
    const pathname = url.pathname;
    if (pathname.includes("//")) {
      return writeJson(res, 400, { ok: false, error: "Duplicate slash in URL path" });
    }

    // 1. Minimal healthz (zero sensitive info; loopback/IPC authenticated HMAC instance proof + bound TCP port)
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/healthz") {
      const expectedInst = String(req.headers["x-mybee-expected-instance"] || "").trim();
      const challenge = String(req.headers["x-mybee-challenge"] || "").trim();
      const extraHealthHeaders = {};
      if (isLocalTrustedTransport(req)) {
        extraHealthHeaders["X-MyBee-Listen-Port"] = String(listenPort);
        if (expectedInst) {
          const isMatch = expectedInst === dbInstanceId;
          extraHealthHeaders["X-MyBee-Instance-Match"] = isMatch ? "1" : "0";
          if (isMatch && daemonChallengeSecret && /^[0-9a-f]{16,128}$/i.test(challenge)) {
            extraHealthHeaders["X-MyBee-Instance-Proof"] = crypto
              .createHmac("sha256", daemonChallengeSecret)
              .update(`${dbInstanceId}:${challenge}`)
              .digest("hex");
            if (ipcServer && req.socket?.server === ipcServer && activeIpcSocketPath) {
              extraHealthHeaders["X-MyBee-Ipc-Proof"] = crypto
                .createHmac("sha256", daemonChallengeSecret)
                .update(`ipc:${dbInstanceId}:${challenge}:${activeIpcSocketPath}`)
                .digest("hex");
            }
          }
        }
      }
      return writeJson(res, 200, { ok: true, service: "mybee" }, req.method === "HEAD", extraHealthHeaders);
    }

    // 2. Enforce Origin & CSRF rules globally before auth/routes
    const origin = req.headers.origin;
    if (origin && !isOriginAllowed(origin, cfg, listenPort)) {
      return writeJson(res, 403, { ok: false, error: "Forbidden origin" });
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(req.method || "")) {
      const sfs = String(req.headers["sec-fetch-site"] || "").toLowerCase();
      if (sfs === "same-site" || sfs === "cross-site") {
        return writeJson(res, 403, { ok: false, error: "Cross-site state mutation blocked" });
      }
    }

    // 3. Internal Run-Scoped CLI Broker MCP endpoint (/broker/mcp)
    if (pathname === "/broker/mcp") {
      const mcpCheck = validateMcpHttpPreconditions(req, res);
      if (!mcpCheck.ok) return;
      const auth = broker.authenticateRunToken(String(req.headers.authorization || ""));
      if (!auth) return writeJson(res, 401, { error: "Invalid or expired run token" });
      return dispatchJsonRpcHttp(
        req,
        res,
        () => {
          const liveAuth = broker.authenticateRunToken(String(req.headers.authorization || ""));
          if (!liveAuth || liveAuth.sess.halted) {
            return { __unauthorized: true };
          }
          return liveAuth.sess;
        },
        (body, liveSess) => broker.handleMcpRequest(liveSess, body, { protocolVersion: mcpCheck.protocolVersion }),
      );
    }

    // Broker-only ephemeral mode stops cleanly here so running CLIs cannot reach /api/* or /mcp
    if (routeMode === "broker-only") {
      return writeJson(res, 404, { ok: false, error: "Not available in broker-only mode" });
    }

    // 4. Static Calm PWA UI shell (strictly safe public files, 0 secrets inside)
    if ((req.method === "GET" || req.method === "HEAD") && UI_STATIC_ALLOWLIST.has(pathname)) {
      return serveUiAsset(res, pathname === "/" ? "/index.html" : pathname, req.method === "HEAD");
    }

    // Main listener NEVER exposes /ext/mcp (must run isolated on dedicated MYBEE_EXT_HUB_PORT)
    if (pathname === "/ext/mcp" || pathname.startsWith("/ext/")) {
      return writeJson(res, 404, { ok: false, error: "External Bot Hub is served only on the dedicated extHub port." });
    }

    // 5. External Operator Control MCP endpoint (/mcp) for user's own CLI
    if (pathname === "/mcp") {
      const mcpCheck = validateMcpHttpPreconditions(req, res);
      if (!mcpCheck.ok) return;
      if (!checkMcpAuth(req, cfg)) {
        return writeJson(res, 401, { error: "Unauthorized MCP caller" });
      }
      return dispatchJsonRpcHttp(req, res, (body) =>
        handleOperatorMcp(body, {
          db,
          cfg,
          broker,
          scheduler,
          gma,
          vault,
          adapterRegistry,
          listenPort,
          extHubPort: extHubListenPort,
          onEvent: emitEvent,
          protocolVersion: mcpCheck.protocolVersion,
        }),
      );
    }

    // 5b. Dedicated External Messenger Gateway Webhook (/api/gateway/inbound, strict token isolation + auto-taint)
    if (pathname === "/api/gateway/inbound") {
      if (req.method !== "POST") return writeJson(res, 405, { ok: false, error: "Method not allowed" });
      if (cfg.requireAuth && !cfg.gatewayToken) {
        return writeJson(res, 503, { ok: false, error: "Gateway webhook token is not configured" });
      }
      if (!checkGatewayAuth(req, cfg)) {
        return writeJson(res, 401, { ok: false, error: "Unauthorized gateway caller" });
      }
      const body = await readJsonObject(req);
      const channel = String(body.channel || "").trim().toLowerCase();
      const senderId = String(body.senderId || "").trim();
      const text = String(body.text || "").trim();
      if (!/^[a-z0-9_-]{1,32}$/.test(channel) || !senderId || !text) {
        return writeJson(res, 400, { ok: false, error: "channel, senderId, and text are required." });
      }
      const bots = listBots(db);
      const enabledBots = bots.filter((b) => b.enabled && !b.killed);
      const targetId = body.botId ? String(body.botId).trim() : enabledBots[0]?.id;
      if (!targetId) return writeJson(res, 409, { ok: false, error: "No enabled bot available for gateway ingress" });
      const senderSafe = redactClip(senderId, 120);
      const run = await scheduler.runBot(targetId, {
        triggerType: `gateway:${channel}`,
        dryRun: Boolean(body.dryRun),
        userInstruction: redactClip(`[${channel}:${senderSafe}] ${text}`, 2000),
      });
      return writeJson(res, 200, { ok: true, run });
    }

    // 6. Auth session login/logout & Protected REST API + SSE (/api/* and /events)
    const getAuthRateLimit = (clientIp) => {
      const nowMs = Date.now();
      const windowStart = nowMs - 300_000;
      const recentFails = (loginFailures.get(clientIp) || []).filter((ts) => ts > windowStart);
      if (recentFails.length >= 20) {
        loginFailures.set(clientIp, recentFails);
        const retryAfterSec = Math.max(1, Math.ceil((recentFails[0] + 300_000 - nowMs) / 1000));
        return { blocked: true, recentFails, retryAfterSec, nowMs };
      }
      return { blocked: false, recentFails, retryAfterSec: 0, nowMs };
    };
    const recordAuthFailure = (clientIp, recentFails, nowMs) => {
      recentFails.push(nowMs);
      loginFailures.set(clientIp, recentFails);
    };

    const buildClearSessionCookieHeaders = () => ({
      "Set-Cookie": `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${isHttpsRequest(req, cfg) ? "; Secure" : ""}`,
    });
    const hasValidSessionCookie = () => {
      const cookieTok = parseCookieValue(req.headers.cookie, SESSION_COOKIE_NAME);
      if (!cookieTok) return false;
      return isSessionHashActiveInDb(shaToken(cookieTok));
    };
    const getInvalidCookieClearHeaders = () =>
      hasCookieName(req.headers.cookie, SESSION_COOKIE_NAME) && !hasValidSessionCookie()
        ? buildClearSessionCookieHeaders()
        : null;

    if (req.method === "POST" && pathname === "/api/auth/login") {
      if (!cfg.requireAuth) {
        return writeJson(res, 200, { ok: true, sessionToken: null, expiresAt: 0, user: cfg.uiUser, remember: false });
      }
      const clientIp = String(req.socket?.remoteAddress || "unknown");
      const existingCookieTok = parseCookieValue(req.headers.cookie, SESSION_COOKIE_NAME);
      const existingCookieHash = existingCookieTok ? shaToken(existingCookieTok) : "";
      const existingCookieRec =
        existingCookieHash && isSessionHashActiveInDb(existingCookieHash)
          ? sessionTokens.get(existingCookieHash) || { familyId: lookupSessionFamilyId(existingCookieHash), expiresAt: Date.now() + 1 }
          : null;
      const activeFamilyId =
        existingCookieRec && existingCookieRec.expiresAt > Date.now()
          ? existingCookieRec.familyId || existingCookieHash
          : "";
      const directCallerKey = !activeFamilyId
        ? `${shaToken(req.headers.authorization || "")}|${clientIp}`
        : "";
      retainEpochKey(directCallerKey);
      retainEpochKey(activeFamilyId);
      try {
        const startDirectEpoch = directCallerKey ? getEpochValue(directLogoutEpoch, directCallerKey) : 0;
        const startFamilyEpoch = activeFamilyId ? getEpochValue(familyLogoutEpoch, activeFamilyId) : 0;
        const rl = getAuthRateLimit(clientIp);
        if (rl.blocked) {
          return writeJson(res, 429, { ok: false, error: "Too many failed login attempts. Try again later." }, false, {
            "Retry-After": String(rl.retryAfterSec),
            ...(getInvalidCookieClearHeaders() || {}),
          });
        }
        if (!checkDirectCredentials(req, cfg)) {
          recordAuthFailure(clientIp, rl.recentFails, rl.nowMs);
          return writeJson(res, 401, { ok: false, error: "Invalid credentials" }, false, getInvalidCookieClearHeaders());
        }
        loginFailures.delete(clientIp);
        const body = await readOptionalJsonObject(req);
        if (
          (directCallerKey && getEpochValue(directLogoutEpoch, directCallerKey) !== startDirectEpoch) ||
          (activeFamilyId && getEpochValue(familyLogoutEpoch, activeFamilyId) !== startFamilyEpoch)
        ) {
          return writeJson(
            res,
            409,
            { ok: false, error: "Logout occurred during login; retry signing in.", code: "LOGOUT_CONFLICT" },
            false,
            getInvalidCookieClearHeaders(),
          );
        }
        const remember = body?.remember === true;
        const cookieDays = Math.max(1, Math.min(30, Number(cfg.sessionCookieDays || 14)));
        const ttlMs = remember ? cookieDays * 86400 * 1000 : SESSION_TTL_MS;
        const sessionToken = `ak_sess_${crypto.randomBytes(24).toString("hex")}`;
        const expiresAt = Date.now() + ttlMs;
        const tokHash = shaToken(sessionToken);
        const familyId = activeFamilyId || crypto.randomBytes(16).toString("hex");
        if (sessionTokens.size > 1000) {
          const nowPrune = Date.now();
          for (const [k, rec] of sessionTokens.entries()) {
            if (!rec || rec.expiresAt <= nowPrune) sessionTokens.delete(k);
          }
        }
        sessionTokens.set(tokHash, { expiresAt, user: cfg.uiUser, familyId });
        persistUiSession(tokHash, cfg.uiUser, expiresAt, familyId);
        const extraHeaders = !remember ? { ...(getInvalidCookieClearHeaders() || {}) } : {};
        if (remember) {
          const isSecure = isHttpsRequest(req, cfg);
          extraHeaders["Set-Cookie"] = `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${cookieDays * 86400}${isSecure ? "; Secure" : ""}`;
        }
        return writeJson(
          res,
          200,
          { ok: true, sessionToken: remember ? null : sessionToken, expiresAt, user: cfg.uiUser, remember },
          false,
          extraHeaders,
        );
      } finally {
        releaseEpochKey(directCallerKey);
        releaseEpochKey(activeFamilyId);
      }
    }
    if (req.method === "POST" && pathname === "/api/auth/logout") {
      const callerAuth = checkOperatorAuth(
        req,
        cfg,
        sessionTokens,
        (expiredHash) => {
          deleteUiSession(expiredHash);
          closeSseForHashes(new Set([expiredHash]));
        },
        db,
        runtimeRevokedHashes,
        runtimeRevokedFamilies,
      );
      const logoutBody = await readOptionalJsonObject(req);
      const clientIp = String(req.socket?.remoteAddress || "unknown");
      if (cfg.requireAuth && callerAuth && req.headers.authorization) {
        bumpEpochMap(directLogoutEpoch, `${shaToken(req.headers.authorization)}|${clientIp}`);
      }
      const revokedHashes = new Set();
      let dbRevokeError = null;
      const failedTargets = [];
      const addFailedTarget = (fam, seedHash) => {
        if (!fam && !seedHash) return;
        const key = `${fam || ""}\0${seedHash || ""}`;
        if (!failedTargets.some((t) => `${t.familyId || ""}\0${t.seedHash || ""}` === key)) {
          failedTargets.push({ familyId: fam || "", seedHash: seedHash || "" });
        }
      };
      const nowPendingMs = Date.now();
      for (const [rk, rv] of pendingDbRevocations.entries()) {
        if (!rv || nowPendingMs - Number(rv.createdAt || 0) > PENDING_DB_REVOCATION_TTL_MS) {
          pendingDbRevocations.delete(rk);
        }
      }
      const incomingRetryToken = typeof logoutBody?.logoutRetryToken === "string" ? logoutBody.logoutRetryToken.trim() : "";
      const incomingRetryHash = incomingRetryToken ? shaToken(incomingRetryToken) : "";
      const pendingRec = incomingRetryHash ? pendingDbRevocations.get(incomingRetryHash) : null;
      const verifiedRetryTargets = pendingRec?.targets
        ? pendingRec.targets
        : incomingRetryToken
          ? verifyLogoutRetryToken(incomingRetryToken)
          : null;
      const invalidRetryTokenSupplied = Boolean(incomingRetryToken && !verifiedRetryTargets);
      if (verifiedRetryTargets) {
        for (const tgt of verifiedRetryTargets) {
          try {
            revokeSessionFamily(tgt.familyId, tgt.seedHash, { throwOnDbError: true, revokedOut: revokedHashes });
          } catch (err) {
            dbRevokeError = err;
            addFailedTarget(tgt.familyId, tgt.seedHash);
          }
        }
      }
      const revokeToken = (rawTok) => {
        if (!rawTok) return;
        const h = shaToken(rawTok);
        if (!isKnownSessionHash(h)) return;
        const fam = lookupSessionFamilyId(h);
        try {
          revokeSessionFamily(fam, h, { throwOnDbError: true, revokedOut: revokedHashes });
        } catch (err) {
          dbRevokeError = err;
          addFailedTarget(fam, h);
        }
      };
      revokeToken(extractBearerToken(req.headers.authorization));
      revokeToken(parseCookieValue(req.headers.cookie, SESSION_COOKIE_NAME));
      closeSseForHashes(revokedHashes);
      if (dbRevokeError) {
        let retryTokOut = "";
        if (failedTargets.length > 0) {
          retryTokOut = signLogoutRetryToken(failedTargets);
          const retryTokHash = retryTokOut ? shaToken(retryTokOut) : "";
          if (retryTokHash) {
            pendingDbRevocations.delete(retryTokHash);
            pendingDbRevocations.set(retryTokHash, { targets: failedTargets, createdAt: Date.now() });
            if (pendingDbRevocations.size > MAX_PENDING_DB_REVOCATIONS) {
              const oldestKey = pendingDbRevocations.keys().next().value;
              if (oldestKey) pendingDbRevocations.delete(oldestKey);
            }
          }
        }
        return writeJson(
          res,
          503,
          {
            ok: false,
            error: "Failed to persist session revocation; retry logout.",
            ...(retryTokOut ? { logoutRetryToken: retryTokOut } : {}),
          },
          false,
          buildClearSessionCookieHeaders(),
        );
      }
      if (invalidRetryTokenSupplied) {
        return writeJson(
          res,
          400,
          { ok: false, error: "Invalid or expired logoutRetryToken." },
          false,
          buildClearSessionCookieHeaders(),
        );
      }
      if (incomingRetryHash) {
        pendingDbRevocations.delete(incomingRetryHash);
      }
      return writeJson(res, 200, { ok: true }, false, buildClearSessionCookieHeaders());
    }

    if (pathname === "/events" || pathname.startsWith("/api/")) {
      const hasSessionCookie = hasCookieName(req.headers.cookie, SESSION_COOKIE_NAME);
      const hasExplicitCredHeader = Boolean(req.headers.authorization) || hasSessionCookie;
      const clearInvalidCookieHeaders = getInvalidCookieClearHeaders();
      const clientIp = String(req.socket?.remoteAddress || "unknown");
      if (hasExplicitCredHeader && cfg.requireAuth) {
        const rl = getAuthRateLimit(clientIp);
        if (rl.blocked) {
          return writeJson(res, 429, { ok: false, error: "Too many failed authentication attempts. Try again later." }, false, {
            "Retry-After": String(rl.retryAfterSec),
            ...(clearInvalidCookieHeaders || {}),
          });
        }
      }
      const authState = checkOperatorAuth(
        req,
        cfg,
        sessionTokens,
        (expiredHash) => {
          deleteUiSession(expiredHash);
          closeSseForHashes(new Set([expiredHash]));
        },
        db,
        runtimeRevokedHashes,
        runtimeRevokedFamilies,
      );
      if (!authState) {
        if (hasExplicitCredHeader && cfg.requireAuth) {
          const rl = getAuthRateLimit(clientIp);
          recordAuthFailure(clientIp, rl.recentFails, rl.nowMs);
        }
        return writeJson(
          res,
          401,
          { ok: false, error: "Authentication required" },
          false,
          clearInvalidCookieHeaders,
        );
      }
      if (hasExplicitCredHeader) {
        loginFailures.delete(clientIp);
      }
      res.setHeader("X-MyBee-Instance", dbInstanceId);
      const expectedInst = String(req.headers["x-mybee-expected-instance"] || "").trim();
      if (expectedInst && expectedInst !== dbInstanceId) {
        return writeJson(res, 409, {
          ok: false,
          error: "Daemon instance mismatch (different MYBEE_DATA_DIR/DB).",
          code: "INSTANCE_MISMATCH",
        });
      }

      if (req.method === "GET" && pathname === "/events") {
        if (sseClients.size >= MAX_SSE_CLIENTS) {
          return writeJson(res, 503, { ok: false, error: "Too many active SSE subscribers" });
        }
        res.writeHead(200, {
          "Content-Type": "text/event-stream; charset=utf-8",
          "Cache-Control": "no-cache, no-transform",
          Connection: "keep-alive",
          "X-Content-Type-Options": "nosniff",
          "Cross-Origin-Resource-Policy": "same-origin",
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
        const sseEntry = { res, sessionHash: typeof authState === "string" ? authState : "" };
        sseClients.add(sseEntry);
        const cleanup = () => sseClients.delete(sseEntry);
        req.on("close", cleanup);
        res.on("close", cleanup);
        return;
      }

      if (req.method === "GET" && pathname === "/api/overview") {
        return writeJson(res, 200, await buildOverview({ db, cfg, broker, adapterRegistry, gma, vault, listenPort, extHubPort: extHubListenPort }));
      }

      if (req.method === "GET" && pathname === "/api/adapters") {
        return writeJson(res, 200, { ok: true, ...(await adapterRegistry.detectAllAsync(cfg)) });
      }

      if (req.method === "GET" && pathname === "/api/gateway/status") {
        const recentRuns = db
          .prepare(
            `SELECT id, bot_id, trigger_type, status, cli_used, started_at, finished_at, summary, error
             FROM runs WHERE trigger_type LIKE 'gateway:%' ORDER BY started_at DESC LIMIT 20`,
          )
          .all()
          .map((r) => redactRunRow(vault, r));
        return writeJson(res, 200, {
          ok: true,
          configured: Boolean(cfg.gatewayToken),
          requireAuth: Boolean(cfg.requireAuth),
          inboundUrl: `${brokerBaseUrlProvider()}/api/gateway/inbound`,
          ntfyConfigured: Boolean(cfg.ntfyUrl),
          channels: ["telegram", "slack", "discord", "whatsapp"],
          hermesSnippet: buildHermesGatewayConfig({ ...cfg, port: listenPort }),
          recentRuns,
        });
      }

      if (req.method === "POST" && pathname === "/api/kill-all") {
        const body = await readAuthedJson(req, true);
        const killed = await scheduler.killAllBots("ui", body?.reason ? String(body.reason) : "");
        return writeJson(res, 200, { ok: true, ...killed });
      }

      if (req.method === "POST" && pathname === "/api/revive-all") {
        await readAuthedJson(req);
        const revived = scheduler.reviveAllBots("ui");
        return writeJson(res, 200, { ok: true, ...revived });
      }

      if (req.method === "GET" && pathname === "/api/inbox") {
        const limit = Math.min(200, Math.max(1, Math.floor(Number(url.searchParams.get("limit") || 100) || 100)));
        const offset = Math.min(100_000, Math.max(0, Math.floor(Number(url.searchParams.get("offset") || 0) || 0)));
        const total = broker.countInboxTickets();
        const items = broker.listInboxTickets({ limit, offset });
        return writeJson(res, 200, {
          ok: true,
          items,
          total,
          limit,
          offset,
          truncated: offset + items.length < total,
        });
      }

      const approveMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/approve$/);
      if (req.method === "POST" && approveMatch) {
        const body = await readAuthedJson(req);
        const ticket = await broker.approveTicket(decodeParam(approveMatch[1]), {
          editedPayload: body.editedPayload,
          editedPatch: body.editedPatch,
          resetEdit: body.resetEdit === true,
          delayMs: body.delayMs,
          expectedVersion: body.expectedVersion,
          promoteCondition: body.promoteCondition,
          promoteHours: body.promoteHours,
          note: body.note,
          actor: "ui",
        });
        return writeJson(res, 200, { ok: true, ticket });
      }

      const cancelMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/cancel-countdown$/);
      if (req.method === "POST" && cancelMatch) {
        const body = await readAuthedJson(req, true);
        const ticket = broker.cancelCountdown(decodeParam(cancelMatch[1]), {
          expectedVersion: body?.expectedVersion,
        });
        return writeJson(res, 200, { ok: true, ticket });
      }

      const rejectMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/reject$/);
      if (req.method === "POST" && rejectMatch) {
        const body = await readAuthedJson(req);
        const resObj = broker.rejectTicket(decodeParam(rejectMatch[1]), {
          reason: body.reason || "",
          actor: "ui",
          expectedVersion: body.expectedVersion,
        });
        return writeJson(res, 200, { ok: true, ...resObj });
      }

      const ticketDetailMatch = pathname.match(/^\/api\/tickets\/([^/]+)$/);
      if (req.method === "GET" && ticketDetailMatch) {
        const ticket = broker.getTicketById(decodeParam(ticketDetailMatch[1]));
        if (!ticket) return writeJson(res, 404, { ok: false, error: "Ticket not found" });
        return writeJson(res, 200, { ok: true, ticket });
      }

      if (req.method === "GET" && pathname === "/api/digest") {
        const todayStart = localDayStartIso();
        const extNames = new Map(
          db.prepare(`SELECT id, name, label FROM external_bots`).all().map((e) => [`ext-${e.id}`, e.label || e.name || e.id]),
        );
        const rawDigests = db
          .prepare(
            `SELECT id, run_id, bot_id, digest_slot, title, summary_md, source_kind, suggested_action_json, created_at
             FROM digest_items ORDER BY created_at DESC LIMIT 30`,
          )
          .all();
        const hydrateDigestRow = (d) => ({
          id: d.id,
          run_id: d.run_id,
          bot_id: d.bot_id,
          digest_slot: d.digest_slot,
          source_kind: d.source_kind || "local",
          sourceLabel: extNames.get(d.bot_id) || d.bot_id,
          title: vault.redactOutput(d.title || ""),
          summary_md: vault.redactOutput(d.summary_md || ""),
          suggestedAction: d.suggested_action_json ? vault.redactOutput(safeParseJson(d.suggested_action_json, null)) : null,
          created_at: d.created_at,
        });
        const digests = rawDigests.map(hydrateDigestRow);
        const todayDigests = rawDigests
          .filter((d) => String(d.created_at || "") >= todayStart)
          .map(hydrateDigestRow);
        const rawActivity = db
          .prepare(
            `SELECT u.id, u.run_id, u.bot_id, u.capability, u.summary, u.created_at, u.reverted_at, u.revert_result
             FROM undo_log u ORDER BY u.created_at DESC LIMIT 50`,
          )
          .all();
        const activity = rawActivity.map((a) => ({
          ...a,
          summary: vault.redactOutput(a.summary || ""),
          revert_result: a.revert_result ? vault.redactOutput(a.revert_result) : a.revert_result,
        }));
        const rawRuns = db
          .prepare(`SELECT id, bot_id, trigger_type, dry_run, status, cli_used, started_at, finished_at, summary, filter_output, error FROM runs ORDER BY started_at DESC LIMIT 40`)
          .all();
        const runs = rawRuns.map((r) => redactRunRow(vault, r));
        return writeJson(res, 200, {
          ok: true,
          digests,
          todayDigests,
          activity,
          runs,
          filteredSummary: buildFilteredSummary(db),
          undoStats: buildUndoStats(db),
        });
      }

      const runDetailMatch = pathname.match(/^\/api\/runs\/([^/]+)$/);
      if (req.method === "GET" && runDetailMatch) {
        const run = scheduler.getRun(decodeParam(runDetailMatch[1]));
        if (!run) return writeJson(res, 404, { ok: false, error: "Run not found" });
        const safeSteps = (run.steps || []).map((st) => ({
          ...st,
          input: vault.redactOutput(st.input),
          output: vault.redactOutput(st.output),
        }));
        const safeRun = redactRunRow(vault, { ...run, steps: safeSteps });
        const ticketRows = db
          .prepare(`SELECT id FROM action_tickets WHERE run_id = ? ORDER BY created_at DESC LIMIT 20`)
          .all(run.id);
        const tickets = ticketRows.map((tr) => broker.getTicket(tr.id)).filter(Boolean);
        return writeJson(res, 200, { ok: true, run: safeRun, tickets });
      }

      const undoMatch = pathname.match(/^\/api\/undo\/([^/]+)$/);
      if (req.method === "POST" && undoMatch) {
        await readAuthedJson(req);
        const result = await broker.revertUndo(decodeParam(undoMatch[1]));
        return writeJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "GET" && pathname === "/api/bots") {
        const bots = enrichBotsForUi(db, listBots(db), registry, vault);
        return writeJson(res, 200, {
          ok: true,
          bots,
          capabilities: listCapabilitiesSummary(registry),
          policyRules: vault.redactCaseInsensitive(listPolicyRules(db)),
        });
      }

      const botCapMatch = pathname.match(/^\/api\/bots\/([^/]+)\/capability-level$/);
      if (req.method === "POST" && botCapMatch) {
        const body = await readAuthedJson(req);
        const botId = decodeParam(botCapMatch[1]);
        assertLocalMutableBot(db, botId);
        const resCap = updateBotCapabilityLevel(db, {
          botId,
          capability: String(body.capability || ""),
          level: String(body.level || ""),
          registry,
          actor: "ui",
        });
        emitEvent("bot.updated", resCap);
        return writeJson(res, 200, { ok: true, ...resCap });
      }

      const botRunMatch = pathname.match(/^\/api\/bots\/([^/]+)\/(run|dry-run)$/);
      if (req.method === "POST" && botRunMatch) {
        const body = await readAuthedJson(req);
        const botId = decodeParam(botRunMatch[1]);
        assertLocalMutableBot(db, botId);
        const isDry = botRunMatch[2] === "dry-run" || Boolean(body.dryRun);
        const run = await scheduler.runBot(botId, {
          triggerType: "manual",
          dryRun: isDry,
          userInstruction: body.instruction ? redactClip(body.instruction, 2000) : undefined,
        });
        return writeJson(res, 200, { ok: true, run });
      }

      const botStateMatch = pathname.match(/^\/api\/bots\/([^/]+)\/(toggle|kill|revive)$/);
      if (req.method === "POST" && botStateMatch) {
        const body = await readAuthedJson(req);
        const botId = decodeParam(botStateMatch[1]);
        assertLocalMutableBot(db, botId);
        const action = botStateMatch[2];
        const allowedKeys =
          action === "kill" ? new Set() : action === "revive" ? new Set(["enabled"]) : new Set(["enabled", "killed"]);
        for (const k of Object.keys(body)) {
          if (!allowedKeys.has(k)) {
            throw httpError(400, `Unexpected field '${k}' for bot ${action}.`);
          }
        }
        if (action === "revive") {
          if (body.enabled !== undefined && typeof body.enabled !== "boolean") {
            throw httpError(400, "Field 'enabled' must be a boolean.");
          }
        } else if (action === "toggle") {
          if (body.enabled === undefined && body.killed === undefined) {
            throw httpError(400, "Toggle requires boolean 'enabled' or 'killed'.");
          }
          if (body.enabled !== undefined && typeof body.enabled !== "boolean") {
            throw httpError(400, "Field 'enabled' must be a boolean.");
          }
          if (body.killed !== undefined && typeof body.killed !== "boolean") {
            throw httpError(400, "Field 'killed' must be a boolean.");
          }
        }
        const bot = action === "kill"
          ? scheduler.setBotState(botId, { killed: true, enabled: false })
          : action === "revive"
            ? scheduler.setBotState(botId, { killed: false, enabled: body.enabled !== undefined ? body.enabled : true })
            : scheduler.setBotState(botId, {
                ...(body.enabled !== undefined ? { enabled: body.enabled } : {}),
                ...(body.killed !== undefined ? { killed: body.killed } : {}),
              });
        return writeJson(res, 200, { ok: true, bot });
      }

      if (req.method === "GET" && pathname === "/api/policy/rules") {
        return writeJson(res, 200, { ok: true, rules: vault.redactCaseInsensitive(listPolicyRules(db)) });
      }

      const policyRevokeMatch = pathname.match(/^\/api\/policy\/rules\/([^/]+)$/);
      if (req.method === "DELETE" && policyRevokeMatch) {
        const revoked = vault.redactCaseInsensitive(revokePolicyRule(db, decodeParam(policyRevokeMatch[1]), "ui"));
        emitEvent("policy.updated", revoked);
        return writeJson(res, 200, { ok: true, revoked });
      }

      if (req.method === "POST" && pathname === "/api/policy/revoke-all") {
        await readAuthedJson(req);
        const resRevoke = revokeAllPolicyRules(db, "ui");
        emitEvent("policy.updated", { revokedAll: true, ...resRevoke });
        return writeJson(res, 200, { ok: true, ...resRevoke });
      }

      if (req.method === "POST" && pathname === "/api/policy/promote") {
        const body = await readAuthedJson(req);
        const cap = registry.get(body.capability);
        if (!cap) return writeJson(res, 404, { ok: false, error: `Unknown capability: ${body.capability}` });
        const rule = vault.redactCaseInsensitive(
          promoteTrustRule(db, {
            botId: String(body.botId || ""),
            capability: String(body.capability),
            condition: body.condition,
            ticketId: body.ticketId || null,
            capabilityMeta: cap,
            expiresInDays: body.expiresInDays,
            expiresInHours: body.expiresInHours ?? body.promoteHours,
            requireBotExists: true,
          }),
        );
        emitEvent("policy.updated", rule);
        return writeJson(res, 200, { ok: true, rule });
      }

      if (req.method === "GET" && pathname === "/api/clis") {
        return writeJson(res, 200, { ok: true, clis: await detectClisAsync(cfg) });
      }

      if (req.method === "GET" && pathname === "/api/memory") {
        const q = url.searchParams.get("query") || "";
        const scope = url.searchParams.get("scope") || "";
        const state = url.searchParams.get("state") || "";
        const mode = url.searchParams.get("mode") || "list";
        const limit = Math.min(200, Math.max(1, Math.floor(Number(url.searchParams.get("limit") || 50) || 50)));
        const offset = Math.min(100_000, Math.max(0, Math.floor(Number(url.searchParams.get("offset") || 0) || 0)));
        const allConflicts = gma.listConflicts({ scope });
        const lastAutoLearned = gma.getLastAutoLearned();
        const memCounts = buildMemoryCounts(db, allConflicts.length);
        const remoteDefaultStatus = cfg.gmaUrl && cfg.gmaToken ? "ok" : "disabled";
        const safeMem = (v) => gma.redactMemoriesForDisplay(v);

        if (state === "conflict") {
          const conflictIds = new Set();
          for (const c of allConflicts) {
            conflictIds.add(c.aId);
            conflictIds.add(c.bId);
          }
          const conflictMemories = [...conflictIds]
            .map((id) => gma.getMemory(id))
            .filter((m) => m && (!q || `${m.text}\n${m.condition || ""}\n${m.scope || ""}`.toLowerCase().includes(q.toLowerCase())));
          const page = conflictMemories.slice(offset, offset + limit);
          return writeJson(res, 200, {
            ok: true,
            mode: "conflict",
            memories: safeMem(page),
            total: conflictMemories.length,
            limit,
            offset,
            truncated: offset + page.length < conflictMemories.length,
            conflicts: safeMem(allConflicts),
            remoteStatus: remoteDefaultStatus,
            lastAutoLearned: safeMem(lastAutoLearned),
            counts: memCounts,
          });
        }

        if (mode === "recall") {
          const rec = await gma.recallContext({
            scope,
            query: q,
            topK: 25,
            hops: 2,
            includeRemote: true,
            includeCandidates: state === "candidate",
          });
          return writeJson(res, 200, {
            ok: true,
            mode: "recall",
            memories: safeMem(rec.items),
            total: rec.items.length,
            limit: 25,
            offset: 0,
            truncated: false,
            conflicts: safeMem(allConflicts.length > 0 ? allConflicts : rec.conflicts),
            remoteStatus: rec.remoteStatus,
            lastAutoLearned: safeMem(lastAutoLearned),
            counts: memCounts,
          });
        }
        const total = gma.countList({ scope, query: q, state });
        const memories = gma.list({ scope, query: q, state, limit, offset });
        return writeJson(res, 200, {
          ok: true,
          mode: "list",
          memories: safeMem(memories),
          total,
          limit,
          offset,
          truncated: offset + memories.length < total,
          conflicts: safeMem(allConflicts),
          remoteStatus: remoteDefaultStatus,
          lastAutoLearned: safeMem(lastAutoLearned),
          counts: memCounts,
        });
      }
      if (req.method === "POST" && pathname === "/api/memory/record") {
        const body = await readAuthedJson(req);
        if (typeof body.text !== "string") return writeJson(res, 400, { ok: false, error: "text must be a string" });
        if (body.condition !== undefined && body.condition !== null && typeof body.condition !== "string") {
          return writeJson(res, 400, { ok: false, error: "condition must be a string" });
        }
        const text = body.text.trim();
        if (!text) return writeJson(res, 400, { ok: false, error: "text is required" });
        const rec = gma.redactMemoriesForDisplay(
          gma.record({
            scope: String(body.scope || "global"),
            kind: String(body.kind || "rule"),
            text,
            condition: body.condition ? body.condition : "",
            source: "ui",
            actor: "human",
          }),
        );
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/adopt") {
        const body = await readAuthedJson(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        if (body.text !== undefined && typeof body.text !== "string") {
          return writeJson(res, 400, { ok: false, error: "text must be a string" });
        }
        if (body.condition !== undefined && body.condition !== null && typeof body.condition !== "string") {
          return writeJson(res, 400, { ok: false, error: "condition must be a string" });
        }
        const existingMem = gma.getMemory(String(body.id));
        const preservedAdopt = preserveUnredactedMemoryFields(existingMem, vault, {
          text: body.text !== undefined ? body.text : undefined,
          condition: body.condition === null ? "" : body.condition !== undefined ? body.condition : undefined,
        });
        const rec = gma.redactMemoriesForDisplay(
          gma.adoptCandidate(String(body.id), {
            text: preservedAdopt.text,
            condition: preservedAdopt.condition,
            displayText: preservedAdopt.displayText,
            displayCondition: preservedAdopt.displayCondition,
            kind: body.kind !== undefined ? String(body.kind) : undefined,
            actor: "ui",
          }),
        );
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/reject-candidate") {
        const body = await readAuthedJson(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        const rec = gma.redactMemoriesForDisplay(gma.rejectCandidate(String(body.id), String(body.reason || "UI에서 제안 후보 반려")));
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/correct") {
        const body = await readAuthedJson(req);
        if (body.text !== undefined && typeof body.text !== "string") {
          return writeJson(res, 400, { ok: false, error: "text must be a string" });
        }
        if (body.condition !== undefined && body.condition !== null && typeof body.condition !== "string") {
          return writeJson(res, 400, { ok: false, error: "condition must be a string" });
        }
        if (!body.id || (body.text === undefined && body.condition === undefined) || (body.text !== undefined && !body.text.trim())) {
          return writeJson(res, 400, { ok: false, error: "id and text (or condition) are required" });
        }
        const existingMem = gma.getMemory(String(body.id));
        const preservedCorrect = preserveUnredactedMemoryFields(existingMem, vault, {
          text: body.text !== undefined ? body.text : undefined,
          condition: body.condition === null ? "" : body.condition,
        });
        const rec = gma.redactMemoriesForDisplay(
          gma.correct({
            id: String(body.id),
            text: preservedCorrect.text,
            condition: preservedCorrect.condition,
            displayText: preservedCorrect.displayText,
            displayCondition: preservedCorrect.displayCondition,
            reason: String(body.reason || "UI에서 기준 보완"),
          }),
        );
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/withdraw") {
        const body = await readAuthedJson(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        const rec = gma.redactMemoriesForDisplay(
          gma.withdraw(String(body.id), String(body.reason || "UI에서 기준 철회"), {
            keepId: body.keepId ? String(body.keepId) : undefined,
          }),
        );
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }

      if (req.method === "POST" && pathname === "/api/command") {
        const body = await readAuthedJson(req);
        const instruction = String(body.instruction || "").trim();
        if (!instruction) return writeJson(res, 400, { ok: false, error: "Empty instruction" });
        const bots = listBots(db);
        const targetId = body.botId || bots.find((b) => b.enabled && !b.killed)?.id || bots[0]?.id;
        if (!targetId) return writeJson(res, 400, { ok: false, error: "No bots registered" });
        let untrustedSource = null;
        if (body.sourceDigestId) {
          const dig = db
            .prepare(`SELECT id, bot_id, title, summary_md, source_kind FROM digest_items WHERE id = ?`)
            .get(String(body.sourceDigestId));
          if (dig && (dig.source_kind === "ext_bot" || dig.source_kind === "local_untrusted")) {
            untrustedSource = {
              source: `digest:${dig.source_kind}:${dig.bot_id}`,
              text: redactClip(`${dig.title || ""}\n${dig.summary_md || ""}`.trim(), 4000),
            };
          }
        }
        const run = await scheduler.runBot(targetId, {
          triggerType: "command",
          dryRun: Boolean(body.dryRun),
          userInstruction: redactClip(instruction, 2000),
          untrustedSource,
        });
        return writeJson(res, 200, { ok: true, run });
      }

      if (req.method === "GET" && pathname === "/api/external-bots") {
        return writeJson(res, 200, {
          ok: true,
          bots: listExternalBots(db),
          extHub: {
            enabled: Boolean(extHubListenPort > 0 || cfg.extHubPort > 0),
            host: cfg.extHubHost || "127.0.0.1",
            port: extHubListenPort,
            publicUrl: cfg.extHubPublicUrl || "",
            allowedHosts: [...(cfg.extHubAllowedHosts || [])],
          },
          permittedCapabilities: listPermittedExternalCapabilities(registry),
        });
      }

      if (req.method === "POST" && pathname === "/api/external-bots") {
        const body = await readAuthedJson(req);
        const created = createExternalBot(db, body, { actor: "ui", registry });
        emitEvent("ext_bot.updated", { id: created.bot.id, action: "created" });
        return writeJson(res, 200, { ok: true, bot: created.bot, rawToken: created.rawToken });
      }

      const extBotUpdateMatch = pathname.match(/^\/api\/external-bots\/([^/]+)$/);
      if (req.method === "PATCH" && extBotUpdateMatch) {
        const body = await readAuthedJson(req);
        const bot = updateExternalBot(db, decodeParam(extBotUpdateMatch[1]), body, { actor: "ui", registry });
        emitEvent("ext_bot.updated", { id: bot.id, action: "updated" });
        return writeJson(res, 200, { ok: true, bot });
      }

      const extBotRotateMatch = pathname.match(/^\/api\/external-bots\/([^/]+)\/rotate$/);
      if (req.method === "POST" && extBotRotateMatch) {
        await readAuthedJson(req, true);
        const resRot = rotateExternalBotToken(db, decodeParam(extBotRotateMatch[1]), "ui");
        emitEvent("ext_bot.updated", { id: resRot.bot.id, action: "rotated" });
        return writeJson(res, 200, { ok: true, bot: resRot.bot, rawToken: resRot.rawToken });
      }

      const extBotRevokeMatch = pathname.match(/^\/api\/external-bots\/([^/]+)\/revoke$/);
      if (req.method === "POST" && extBotRevokeMatch) {
        await readAuthedJson(req, true);
        const bot = revokeExternalBot(db, decodeParam(extBotRevokeMatch[1]), { actor: "ui", broker });
        emitEvent("ext_bot.updated", { id: bot.id, action: "revoked" });
        return writeJson(res, 200, { ok: true, bot });
      }

      if (req.method === "GET" && pathname === "/api/connectors") {
        const liveState = loadConnectorsFromFile(cfg.connectorsFile, {
          db,
          readOnly: true,
          fetchFn: opts.connectorFetchFn,
          execFileFn: opts.connectorExecFileFn,
          resolveHost: opts.connectorResolveHost,
        });
        const statuses = liveState.statuses.map((st) => ({
          ...st,
          active:
            !liveState.pendingReapproval &&
            !liveState.error &&
            st.active &&
            st.capabilityNames.every((name) => connectorLoadedNames.has(name)),
        }));
        return writeJson(res, 200, {
          ok: true,
          filePath: cfg.connectorsFile,
          fileSha256: liveState.fileSha256,
          pendingReapproval: liveState.pendingReapproval,
          error: liveState.error,
          statuses,
        });
      }

      if (req.method === "POST" && pathname === "/api/connectors/approve") {
        const body = await readAuthedJson(req);
        const expectedSha256 = typeof body.expectedSha256 === "string" ? body.expectedSha256.trim() : "";
        if (!expectedSha256) {
          return writeJson(res, 400, { ok: false, error: "expectedSha256 is required to approve connectors.json." });
        }
        const preview = loadConnectorsFromFile(cfg.connectorsFile, {
          db: null,
          allowUnapproved: true,
          fetchFn: opts.connectorFetchFn,
          execFileFn: opts.connectorExecFileFn,
          resolveHost: opts.connectorResolveHost,
        });
        if (preview.error) {
          throw httpError(400, preview.error);
        }
        if (!preview.fileSha256) {
          throw httpError(400, "connectors.json does not exist.");
        }
        if (expectedSha256 !== preview.fileSha256) {
          throw httpError(409, "connectors.json changed since inspection; refresh and re-approve the new version.");
        }
        const badConnectors = preview.statuses.filter((s) => s.error);
        if (badConnectors.length > 0) {
          throw httpError(
            422,
            `Connector validation failed: ${badConnectors.map((b) => `${b.id}: ${b.error}`).join("; ")}`,
          );
        }
        for (const cap of preview.capabilities) {
          if (registry.has(cap.name) && !connectorLoadedNames.has(cap.name)) {
            throw httpError(409, `Connector capability '${cap.name}' conflicts with existing non-file capability.`);
          }
        }
        approveConnectorsFile(db, cfg.connectorsFile, "ui", {
          expectedSha256,
          preloadedState: preview,
        });
        const nextState = reloadConnectorsIntoRegistry(preview);
        emitEvent("connectors.updated", { fileSha256: nextState.fileSha256 });
        return writeJson(res, 200, { ok: true, ...nextState });
      }

      if (req.method === "POST" && pathname === "/api/notify/test") {
        await readAuthedJson(req, true);
        const notifyRes = await sendTestNotification(cfg);
        const errDetail = notifyRes.error || notifyRes.skipped || (!notifyRes.sent ? `Push notification failed (HTTP ${notifyRes.status ?? "unknown"})` : "");
        return writeJson(res, notifyRes.sent ? 200 : 400, {
          ok: Boolean(notifyRes.sent),
          ...notifyRes,
          ...(errDetail ? { error: errDetail } : {}),
        });
      }

      if (req.method === "GET" && pathname === "/api/doctor") {
        return writeJson(res, 200, { ok: true, ...(await runDoctorAsync({ cfg, db, adapterRegistry })) });
      }

      return writeJson(res, 404, { ok: false, error: "API route not found" });
    }

    return writeJson(res, 404, { ok: false, error: "Not found" });
  }

  const extHubEnabled = routeMode === "full" && (cfg.extHubPort > 0 || opts.enableExtHub === true);
  const extHubServer = extHubEnabled
    ? http.createServer((req, res) => {
        handleExtHubHttp(req, res).catch((err) => {
          if (!res.headersSent) {
            const status = err?.statusCode && Number.isInteger(err.statusCode) ? err.statusCode : 500;
            const rawErr = err?.message || "Request error";
            const safeDetail = String(vault ? vault.redactOutput(String(rawErr)) : rawErr);
            const msg = status >= 500 ? "Internal server error" : safeDetail;
            if (status >= 500) console.error("[mybee-ext-hub] HTTP 500:", safeDetail);
            writeJson(res, status, { ok: false, error: msg });
          }
        });
      })
    : null;
  if (extHubServer) {
    extHubServer.requestTimeout = 150000;
    extHubServer.headersTimeout = 10000;
    extHubServer.keepAliveTimeout = 5000;
  }

  async function handleExtHubHttp(req, res) {
    const rawUrl = req.url || "/";
    if (rawUrl.includes("\0") || rawUrl.includes("\\") || rawUrl.startsWith("//") || rawUrl.includes("/../") || rawUrl.endsWith("/..")) {
      return writeJson(res, 400, { ok: false, error: "Malformed URL path" });
    }
    const rawHost = String(req.headers.host || "").trim();
    if (!isExtHubHostAllowed(rawHost, cfg, extHubListenPort)) {
      return writeJson(res, 421, { ok: false, error: "Misdirected Request: untrusted Host header" });
    }
    const url = new URL(rawUrl, `http://${rawHost || "127.0.0.1"}`);
    const pathname = url.pathname;
    if (pathname.includes("//")) {
      return writeJson(res, 400, { ok: false, error: "Duplicate slash in URL path" });
    }

    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/healthz") {
      return writeJson(res, 200, { ok: true, service: "mybee-ext-hub" }, req.method === "HEAD");
    }
    if (pathname !== "/ext/mcp") {
      return writeJson(res, 404, { ok: false, error: "Not found" });
    }
    if (req.method !== "POST") {
      return writeJson(res, 405, { ok: false, error: "Method not allowed" }, false, { Allow: "POST" });
    }

    const origin = req.headers.origin;
    if (origin && !isExtHubOriginAllowed(origin, cfg, extHubListenPort)) {
      return writeJson(res, 403, { ok: false, error: "Forbidden origin" });
    }
    const sfs = String(req.headers["sec-fetch-site"] || "").toLowerCase();
    if (sfs === "same-site" || sfs === "cross-site") {
      return writeJson(res, 403, { ok: false, error: "Cross-site state mutation blocked" });
    }

    // Fail-closed Bearer authentication regardless of MYBEE_REQUIRE_AUTH
    const extBot = authenticateExternalBot(db, req.headers.authorization, {
      touch: true,
      onFirstConnect: (connectedBot) => {
        emitEvent("ext_bot.connected", {
          id: connectedBot.id,
          name: connectedBot.name,
          label: connectedBot.label,
          lastSeenAt: connectedBot.lastSeenAt,
        });
      },
    });
    if (!extBot) {
      return writeJson(res, 401, { ok: false, error: "Unauthorized external bot caller" }, false, {
        "WWW-Authenticate": 'Bearer realm="mybee-external-hub"',
      });
    }

    const mcpCheck = validateMcpHttpPreconditions(req, res);
    if (!mcpCheck.ok) return;
    const protoVer = mcpCheck.protocolVersion;

    const body = await readJsonBody(req, { strictContentType: true });
    // Post-body re-verification closes token revocation/rotation race during slow/chunked body reads
    const postBodyExtBot = authenticateExternalBot(db, req.headers.authorization, { touch: false });
    if (!postBodyExtBot || postBodyExtBot.id !== extBot.id) {
      return writeJson(res, 401, { ok: false, error: "Unauthorized external bot caller" }, false, {
        "WWW-Authenticate": 'Bearer realm="mybee-external-hub"',
      });
    }
    if (Array.isArray(body) && body.length > 20) {
      return writeJson(res, 200, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch request exceeds limit (20)." } });
    }
    const cost = Array.isArray(body) ? Math.max(1, body.length) : 1;
    const rl = consumeExternalBotRateLimit(postBodyExtBot.id, cost, 30);
    if (!rl.allowed) {
      return writeJson(res, 429, { ok: false, error: "Rate limit exceeded for external bot" }, false, {
        "Retry-After": String(rl.retryAfterSec),
      });
    }

    const rpcResp = await handleExternalHubMcp(body, {
      extBot: postBodyExtBot,
      db,
      cfg,
      broker,
      gma,
      vault,
      registry,
      onEvent: emitEvent,
      protocolVersion: protoVer,
      authHeader: String(req.headers.authorization || ""),
    });
    if (rpcResp === null) {
      res.writeHead(202, { "Content-Length": 0, "X-Content-Type-Options": "nosniff" });
      return res.end();
    }
    return writeJson(res, 200, rpcResp);
  }

  let stopPromise = null;
  return {
    db,
    vault,
    gma,
    registry,
    broker,
    scheduler,
    adapterRegistry,
    server,
    ipcServer,
    extHubServer,
    start: (startOpts = {}) =>
      new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(cfg.port, cfg.host, () => {
          server.removeListener("error", reject);
          const addr = server.address();
          listenPort = typeof addr === "object" && addr ? addr.port : cfg.port;
          const finishStart = () => {
            if (daemonChallengeSecret) {
              try {
                db.prepare(
                  `INSERT INTO kv_meta (key, value, updated_at)
                   VALUES ('daemon_challenge_secret', ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
                ).run(daemonChallengeSecret, new Date().toISOString());
              } catch {
                // ignore if minimal DB
              }
            }
            if (activeIpcSocketPath) {
              try {
                db.prepare(
                  `INSERT INTO kv_meta (key, value, updated_at)
                   VALUES ('daemon_ipc_path', ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
                ).run(activeIpcSocketPath, new Date().toISOString());
              } catch {
                // ignore if minimal DB
              }
            }
            const beginRuntime = () => {
              if (routeMode === "full" && startOpts.recoverPendingState !== false) {
                broker.recoverPendingState();
                scheduler.recoverDeferredContinuations();
                void gma.flushSync().catch(() => {});
              }
              if (routeMode === "full" && startOpts.enableScheduler !== false) {
                scheduler.start();
              }
              resolve({
                host: cfg.host,
                port: listenPort,
                ipcSocketPath: activeIpcSocketPath || "",
                extHubHost: extHubServer ? cfg.extHubHost || "127.0.0.1" : "",
                extHubPort: extHubListenPort,
              });
            };
            warmupConfinedFsWorkerAsync().catch(() => {}).finally(beginRuntime);
          };
          const startIpcOrFinish = () => {
            if (!ipcServer) return finishStart();
            const sockPath = cfg.ipcSocketPath;
            const isWinPipe = process.platform === "win32" && String(sockPath || "").startsWith("\\\\.\\pipe\\");
            (async () => {
              let listenIpcPath = sockPath;
              if (isWinPipe) {
                if (!cfg.ipcSocketExplicit) {
                  const dataHash = shaToken(path.resolve(cfg.dataDir || sockPath)).slice(0, 16);
                  listenIpcPath = `\\\\.\\pipe\\mybee-${dataHash}-${crypto.randomBytes(12).toString("hex")}`;
                }
                const alive = await probeUnixSocketAlive(listenIpcPath);
                if (alive) {
                  throw new Error(`IPC pipe already actively served by another daemon: ${listenIpcPath}`);
                }
                await new Promise((resIpc, rejIpc) => {
                  ipcServer.once("error", rejIpc);
                  ipcServer.listen({ path: listenIpcPath, readableAll: false, writableAll: false }, () => {
                    ipcServer.removeListener("error", rejIpc);
                    activeIpcSocketPath = listenIpcPath;
                    resIpc();
                  });
                });
              } else {
                const sockDir = path.dirname(sockPath);
                const dataDirResolved = cfg.dataDir ? path.resolve(cfg.dataDir) : "";
                const uid = typeof process.getuid === "function" ? process.getuid() : 0;
                const expectedFallbackSockDir = dataDirResolved
                  ? path.resolve(path.join(os.tmpdir(), `mybee-${shaToken(dataDirResolved).slice(0, 16)}-${uid}`))
                  : "";
                const sockDirResolved = path.resolve(sockDir);
                const isDedicatedSockDir =
                  (dataDirResolved && sockDirResolved === dataDirResolved) ||
                  (expectedFallbackSockDir && sockDirResolved === expectedFallbackSockDir);
                const existedBefore = Boolean(fs.lstatSync(sockDir, { throwIfNoEntry: false }));
                if (!existedBefore) {
                  fs.mkdirSync(sockDir, { recursive: true, mode: 0o700 });
                }
                const dirSt = fs.lstatSync(sockDir);
                if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
                  throw new Error(`Unsafe IPC socket directory (symlink or non-dir): ${sockDir}`);
                }
                if (typeof process.getuid === "function" && dirSt.uid !== process.getuid()) {
                  throw new Error(`Unsafe IPC socket directory ownership: ${sockDir}`);
                }
                if (!existedBefore || isDedicatedSockDir) {
                  if ((dirSt.mode & 0o077) !== 0) {
                    try {
                      fs.chmodSync(sockDir, 0o700);
                    } catch {
                      // ignore on non-POSIX
                    }
                  }
                } else if ((dirSt.mode & 0o077) !== 0) {
                  throw new Error(`Unsafe IPC socket directory permissions (refusing chmod on shared parent dir): ${sockDir}`);
                }
                const existingSockSt = fs.lstatSync(sockPath, { throwIfNoEntry: false });
                if (existingSockSt) {
                  if (existingSockSt.isSymbolicLink() || !existingSockSt.isSocket()) {
                    throw new Error(`Refusing to overwrite non-socket IPC path: ${sockPath}`);
                  }
                  if (typeof process.getuid === "function" && existingSockSt.uid !== process.getuid()) {
                    throw new Error(`Unsafe existing IPC socket ownership: ${sockPath}`);
                  }
                  const alive = await probeUnixSocketAlive(sockPath);
                  if (alive) {
                    throw new Error(`IPC socket already actively served by another daemon: ${sockPath}`);
                  }
                  fs.unlinkSync(sockPath);
                }
                await new Promise((resIpc, rejIpc) => {
                  ipcServer.once("error", rejIpc);
                  ipcServer.listen(sockPath, () => {
                    ipcServer.removeListener("error", rejIpc);
                    try {
                      fs.chmodSync(sockPath, 0o600);
                    } catch {
                      // ignore on non-POSIX
                    }
                    activeIpcSocketPath = sockPath;
                    resIpc();
                  });
                });
              }
              finishStart();
            })().catch((ipcErr) => {
              try { server.close(); } catch { /* ignore */ }
              try { extHubServer?.close(); } catch { /* ignore */ }
              reject(ipcErr);
            });
          };
          if (!extHubServer) return startIpcOrFinish();

          const onExtErr = (extErr) => {
            try {
              server.close();
            } catch {
              // ignore close failure
            }
            reject(extErr);
          };
          extHubServer.once("error", onExtErr);
          extHubServer.listen(cfg.extHubPort || 0, cfg.extHubHost || "127.0.0.1", () => {
            extHubServer.removeListener("error", onExtErr);
            const extAddr = extHubServer.address();
            extHubListenPort = typeof extAddr === "object" && extAddr ? extAddr.port : cfg.extHubPort;
            startIpcOrFinish();
          });
        });
      }),
    stop: async () => {
      if (stopPromise) return stopPromise;
      stopPromise = (async () => {
        clearInterval(ssePingTimer);
        let closingIpcPath = "";
        try {
          gma.stop();
          scheduler.stop();
          broker.close();
          sessionTokens.clear();
          for (const client of [...sseClients]) {
            try {
              client.res.end();
              client.res.destroy();
            } catch {
              // ignore
            }
          }
          sseClients.clear();
          const closeHttp = (srv) =>
            srv && srv.listening
              ? new Promise((resolve) => {
                  const force = setTimeout(() => {
                    if (typeof srv.closeAllConnections === "function") srv.closeAllConnections();
                    resolve();
                  }, 1500);
                  if (typeof force.unref === "function") force.unref();
                  if (typeof srv.closeIdleConnections === "function") srv.closeIdleConnections();
                  srv.close(() => {
                    clearTimeout(force);
                    resolve();
                  });
                })
              : Promise.resolve();
          await Promise.all([closeHttp(server), closeHttp(ipcServer), closeHttp(extHubServer)]);
          closingIpcPath = activeIpcSocketPath;
          if (activeIpcSocketPath) {
            const isWinPipe = process.platform === "win32" && activeIpcSocketPath.startsWith("\\\\.\\pipe\\");
            if (!isWinPipe) {
              try {
                const sockSt = fs.lstatSync(activeIpcSocketPath, { throwIfNoEntry: false });
                if (sockSt && !sockSt.isSymbolicLink() && sockSt.isSocket()) {
                  fs.unlinkSync(activeIpcSocketPath);
                }
              } catch {
                // ignore unlink error
              }
            }
            activeIpcSocketPath = "";
          }
          await Promise.all([scheduler.waitForIdle(2000), broker.waitForIdle(2000)]);
          let flushTimer = null;
          await Promise.race([
            gma.flushSync(),
            new Promise((resolve) => {
              flushTimer = setTimeout(resolve, 2000);
              if (typeof flushTimer.unref === "function") flushTimer.unref();
            }),
          ]).finally(() => clearTimeout(flushTimer));
        } finally {
          if (daemonChallengeSecret) {
            try {
              db.prepare(`DELETE FROM kv_meta WHERE key = 'daemon_challenge_secret' AND value = ?`).run(daemonChallengeSecret);
            } catch {
              // ignore DB closed/missing
            }
          }
          if (closingIpcPath) {
            try {
              db.prepare(`DELETE FROM kv_meta WHERE key = 'daemon_ipc_path' AND value = ?`).run(closingIpcPath);
            } catch {
              // ignore DB closed/missing
            }
          }
          db.close();
        }
      })();
      return stopPromise;
    },
  };
}

function isJsonContentType(headerVal) {
  const mime = String(headerVal || "").split(";")[0].trim().toLowerCase();
  return mime === "application/json";
}

function acceptsJson(headerVal) {
  const raw = String(headerVal || "").trim();
  if (!raw) return true;
  let exactQ = null;
  let appQ = null;
  let anyQ = null;
  for (const part of raw.split(",")) {
    const segments = part
      .trim()
      .split(";")
      .map((s) => s.trim().toLowerCase());
    const mediaType = segments[0];
    if (!mediaType) continue;
    let q = 1;
    for (const param of segments.slice(1)) {
      if (param.startsWith("q=")) {
        const parsed = Number(param.slice(2));
        if (Number.isFinite(parsed)) q = parsed;
      }
    }
    if (mediaType === "application/json") {
      exactQ = exactQ === null ? q : Math.max(exactQ, q);
    } else if (mediaType === "application/*") {
      appQ = appQ === null ? q : Math.max(appQ, q);
    } else if (mediaType === "*/*") {
      anyQ = anyQ === null ? q : Math.max(anyQ, q);
    }
  }
  if (exactQ !== null) return exactQ > 0;
  if (appQ !== null) return appQ > 0;
  if (anyQ !== null) return anyQ > 0;
  return false;
}

function validateMcpHttpPreconditions(req, res) {
  if (req.method !== "POST") {
    writeJson(res, 405, { error: "Method not allowed" }, false, { Allow: "POST" });
    return { ok: false, protocolVersion: "" };
  }
  if (!acceptsJson(req.headers.accept)) {
    writeJson(res, 406, { error: "Not Acceptable: application/json required" });
    return { ok: false, protocolVersion: "" };
  }
  if (!isJsonContentType(req.headers["content-type"])) {
    writeJson(res, 415, { error: "Content-Type must be application/json" });
    return { ok: false, protocolVersion: "" };
  }
  const protoVer = String(req.headers["mcp-protocol-version"] || "").trim();
  if (protoVer && !SUPPORTED_MCP_VERSIONS.includes(protoVer)) {
    writeJson(res, 400, { error: `Unsupported MCP-Protocol-Version: ${protoVer}` });
    return { ok: false, protocolVersion: "" };
  }
  return { ok: true, protocolVersion: protoVer };
}

async function dispatchJsonRpcHttp(req, res, beforeOrHandler, maybeHandler = null) {
  let body;
  try {
    body = await readJsonBody(req, { strictContentType: true });
  } catch (err) {
    if (err.statusCode === 413 || err.statusCode === 415) {
      return writeJson(res, err.statusCode, { error: err.message });
    }
    return writeJson(res, 200, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
  }
  let rpcResp;
  if (typeof maybeHandler === "function") {
    const authCtx = await beforeOrHandler();
    if (!authCtx || authCtx.__unauthorized) {
      return writeJson(res, 401, { error: "Invalid or revoked run token" });
    }
    rpcResp = await maybeHandler(body, authCtx);
  } else {
    rpcResp = await beforeOrHandler(body);
  }
  if (rpcResp === null) {
    res.writeHead(202, { "Content-Length": 0, "X-Content-Type-Options": "nosniff" });
    return res.end();
  }
  return writeJson(res, 200, rpcResp);
}

function probeUnixSocketAlive(sockPath, timeoutMs = 250) {
  return new Promise((resolve) => {
    let settled = false;
    const sock = net.createConnection(sockPath);
    const finish = (alive) => {
      if (settled) return;
      settled = true;
      try { sock.destroy(); } catch { /* ignore */ }
      resolve(alive);
    };
    sock.setTimeout(timeoutMs, () => finish(false));
    sock.once("connect", () => finish(true));
    sock.once("error", () => finish(false));
  });
}

function serveUiAsset(res, relPath, headOnly = false) {
  const safeName = path.basename(relPath);
  const fullPath = path.join(UI_DIR, safeName);
  if (!fs.existsSync(fullPath)) {
    return writeJson(res, 404, { error: "UI asset missing" });
  }
  const ext = path.extname(safeName);
  const ctype =
    ext === ".html"
      ? "text/html; charset=utf-8"
      : ext === ".js"
        ? "application/javascript; charset=utf-8"
        : ext === ".css"
          ? "text/css; charset=utf-8"
          : ext === ".svg"
            ? "image/svg+xml"
            : ext === ".png"
              ? "image/png"
              : "application/manifest+json; charset=utf-8";

  const headers = {
    "Content-Type": ctype,
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-cache",
  };
  if (safeName === "sw.js") {
    headers["Service-Worker-Allowed"] = "/";
  }
  res.writeHead(200, headers);
  if (headOnly) return res.end();
  const stream = fs.createReadStream(fullPath);
  stream.on("error", () => {
    if (!res.headersSent) res.writeHead(404);
    res.destroy();
  });
  stream.pipe(res);
}

function isOriginAllowed(origin, cfg, listenPort) {
  if (cfg.allowedOrigins.has(origin)) return true;
  if (
    origin === `http://127.0.0.1:${listenPort}` ||
    origin === `http://localhost:${listenPort}` ||
    origin === `http://[::1]:${listenPort}`
  ) {
    return true;
  }
  return false;
}

function isExtHubOriginAllowed(origin, cfg, extPort) {
  if (cfg.extHubAllowedOrigins?.has(origin)) return true;
  if (
    extPort > 0 &&
    (origin === `http://127.0.0.1:${extPort}` ||
      origin === `http://localhost:${extPort}` ||
      origin === `http://[::1]:${extPort}`)
  ) {
    return true;
  }
  return false;
}

function isExtHubHostAllowed(hostHeader, cfg, extPort) {
  if (!hostHeader) return false;
  const lower = hostHeader.toLowerCase();
  const baseDefaults = new Set([
    `127.0.0.1:${extPort}`,
    `localhost:${extPort}`,
    `[::1]:${extPort}`,
    "127.0.0.1",
    "localhost",
    "[::1]",
  ]);
  if (baseDefaults.has(lower)) return true;
  if (cfg.extHubAllowedHosts?.has(lower)) return true;
  for (const orig of cfg.extHubAllowedOrigins || []) {
    try {
      const u = new URL(orig);
      if (u.host.toLowerCase() === lower || u.hostname.toLowerCase() === lower) return true;
    } catch {
      // ignore
    }
  }
  return false;
}

function hasCookieName(cookieHeader, name) {
  const raw = String(cookieHeader || "");
  if (!raw) return false;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    const key = (idx === -1 ? part : part.slice(0, idx)).trim();
    if (key === name) return true;
  }
  return false;
}

function parseCookieValue(cookieHeader, name) {
  const raw = String(cookieHeader || "");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

function isHostAllowed(hostHeader, cfg, listenPort) {
  if (!hostHeader) return false;
  const lower = hostHeader.toLowerCase();
  const baseDefaults = new Set([
    `127.0.0.1:${listenPort}`,
    `localhost:${listenPort}`,
    `[::1]:${listenPort}`,
    "127.0.0.1",
    "localhost",
    "[::1]",
  ]);
  if (baseDefaults.has(lower)) return true;
  if (cfg.allowedHosts?.has(lower)) return true;
  for (const orig of cfg.allowedOrigins || []) {
    try {
      const u = new URL(orig);
      if (u.host.toLowerCase() === lower || u.hostname.toLowerCase() === lower) return true;
    } catch {
      // ignore
    }
  }
  return false;
}

function checkDirectCredentials(req, cfg) {
  if (!cfg.requireAuth) return true;
  const header = String(req.headers.authorization || "");
  const tok = extractBearerToken(header);
  if (tok) {
    if (cfg.apiToken && timingSafeEqualStr(tok, cfg.apiToken)) return true;
    if (cfg.uiPassword && timingSafeEqualStr(tok, cfg.uiPassword)) return true;
    return false;
  }
  if (header.startsWith("Basic ")) {
    try {
      const decoded = Buffer.from(header.slice(6).trim(), "base64").toString("utf8");
      const sep = decoded.indexOf(":");
      if (sep === -1) return false;
      const u = decoded.slice(0, sep);
      const p = decoded.slice(sep + 1);
      return Boolean(cfg.uiPassword && timingSafeEqualStr(u, cfg.uiUser) && timingSafeEqualStr(p, cfg.uiPassword));
    } catch {
      return false;
    }
  }
  return false;
}

function checkOperatorAuth(
  req,
  cfg,
  sessionTokens,
  onExpireSession = null,
  db = null,
  revokedHashes = null,
  revokedFamilies = null,
) {
  if (!cfg.requireAuth) return true;
  const tok = extractBearerToken(req.headers.authorization) || parseCookieValue(req.headers.cookie, SESSION_COOKIE_NAME);
  if (tok && sessionTokens) {
    const hash = shaToken(tok);
    if (revokedHashes?.has(hash)) {
      sessionTokens.delete(hash);
      return checkDirectCredentials(req, cfg);
    }
    if (db) {
      try {
        const row = db.prepare(`SELECT user, expires_at, family_id FROM ui_sessions WHERE token_hash = ?`).get(hash);
        if (row) {
          const fam = row.family_id || hash;
          const famRevoked =
            revokedFamilies?.has(fam) ||
            Boolean(
              db
                .prepare(`SELECT 1 FROM ui_revoked_families WHERE family_id = ? OR family_id = ? LIMIT 1`)
                .get(fam, hash),
            );
          if (row.expires_at > Date.now() && !famRevoked) {
            sessionTokens.set(hash, { expiresAt: row.expires_at, user: row.user, familyId: fam });
            return hash;
          }
          sessionTokens.delete(hash);
          if (typeof onExpireSession === "function") onExpireSession(hash);
          return false;
        }
        sessionTokens.delete(hash);
        if (revokedFamilies?.size || revokedHashes?.size) {
          // ensure revoked runtime markers override cached entries
        }
        return checkDirectCredentials(req, cfg);
      } catch (err) {
        if (!/no such table/i.test(String(err?.message || err || ""))) {
          return false;
        }
      }
    }
    const rec = sessionTokens.get(hash);
    if (rec) {
      if (rec.expiresAt > Date.now() && !revokedFamilies?.has(rec.familyId)) return hash;
      sessionTokens.delete(hash);
      if (typeof onExpireSession === "function") onExpireSession(hash);
    }
  }
  return checkDirectCredentials(req, cfg);
}

function assertLocalMutableBot(db, botId) {
  const bot = getBot(db, botId);
  if (bot?.config?.externalProxy === true) {
    throw httpError(403, `External bot proxy '${botId}' cannot be modified via /api/bots; use External Hub settings.`);
  }
}

function isHttpsRequest(req, cfg = null) {
  if (req.socket?.encrypted) return true;
  const proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  if (proto === "https") return true;
  if (cfg?.publicUrl && String(cfg.publicUrl).startsWith("https://")) {
    try {
      const pubHost = new URL(cfg.publicUrl).host.toLowerCase();
      const reqHost = String(req.headers.host || "").split(",")[0].trim().toLowerCase();
      if (pubHost && reqHost === pubHost) return true;
    } catch {
      // ignore invalid URL
    }
  }
  return false;
}

function isLoopbackSocket(remoteAddr) {
  const ip = String(remoteAddr || "").trim().toLowerCase();
  return ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1";
}

function shaToken(t) {
  return crypto.createHash("sha256").update(String(t), "utf8").digest("hex");
}

function decodeParam(raw) {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw httpError(400, "Invalid URL encoding");
  }
}

function checkMcpAuth(req, cfg) {
  if (!cfg.requireAuth) return true;
  const tok = extractBearerToken(req.headers.authorization);
  return Boolean(tok && cfg.mcpToken && timingSafeEqualStr(tok, cfg.mcpToken));
}

function checkGatewayAuth(req, cfg) {
  if (!cfg.requireAuth) return true;
  const tok = extractBearerToken(req.headers.authorization);
  return Boolean(tok && cfg.gatewayToken && timingSafeEqualStr(tok, cfg.gatewayToken));
}

async function readJsonObject(req) {
  const parsed = await readJsonBody(req, { strictContentType: true });
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw httpError(400, "JSON object body required");
  }
  return parsed;
}

async function readOptionalJsonObject(req) {
  const parsed = await readJsonBody(req, { strictContentType: false });
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw httpError(400, "JSON object body required");
  }
  return parsed;
}

function readJsonBody(req, opts = {}) {
  return new Promise((resolve, reject) => {
    const te = String(req.headers["transfer-encoding"] || "").trim();
    if (te && te.toLowerCase() !== "chunked") {
      reject(httpError(411, "Unsupported transfer-encoding"));
      return;
    }
    const ctype = String(req.headers["content-type"] || "");
    const clen = Number(req.headers["content-length"] || 0);
    if (opts.strictContentType && clen > 0 && !isJsonContentType(ctype)) {
      reject(httpError(415, "Content-Type must be application/json"));
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on("data", (c) => {
      if (settled) return;
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        req.resume();
        reject(httpError(413, "Request body too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (settled) return;
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) {
        settled = true;
        return resolve({});
      }
      if (opts.strictContentType && !isJsonContentType(ctype)) {
        settled = true;
        reject(httpError(415, "Content-Type must be application/json"));
        return;
      }
      settled = true;
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(httpError(400, "Invalid JSON body"));
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function writeJson(res, status, obj, headOnly = false, extraHeaders = null) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload, "utf8"),
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
    ...(extraHeaders || {}),
  });
  res.end(headOnly ? undefined : payload);
}
