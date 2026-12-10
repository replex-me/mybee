import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRuntimeAdapterRegistry } from "./adapters/registry.mjs";
import { buildHermesGatewayConfig } from "./adapters/hermes-adapter.mjs";
import { listBots, loadBotsFromDir } from "./bot-loader.mjs";
import { detectClisAsync } from "./cli-runner.mjs";
import { timingSafeEqualStr } from "./config.mjs";
import { openDatabase, setAuditRedactor } from "./db.mjs";
import { runDoctorAsync } from "./doctor.mjs";
import { GmaBridge } from "./gma-bridge.mjs";
import { sendL2PushNotification } from "./notify.mjs";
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
import { extractBearerToken, httpError } from "./shared.mjs";
import { BlindVault } from "./vault.mjs";
import { CapabilityBroker } from "./broker.mjs";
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
]);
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
  ]) {
    if (v) vault._trackSecretValue(k, v);
  }
  setAuditRedactor(db, (v) => vault.redactOutput(v));
  const gma = new GmaBridge(db, { gmaUrl: cfg.gmaUrl, gmaToken: cfg.gmaToken });
  const registry = buildCapabilityRegistry(opts.capabilityOpts || {});
  loadBotsFromDir(db, cfg.botsDir, { workspaceRoot: cfg.workspaceRoot });

  const sessionTokens = new Map();
  const sseClients = new Set();
  const emitEvent = (type, payload) => {
    const line = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const res of sseClients) {
      try {
        if (res.destroyed || res.writableEnded || res.writableLength > 256 * 1024) {
          sseClients.delete(res);
          try { res.destroy(); } catch { /* ignore */ }
          continue;
        }
        res.write(line);
      } catch {
        sseClients.delete(res);
      }
    }
  };
  const ssePingTimer = setInterval(() => {
    const now = Date.now();
    for (const [tok, exp] of sessionTokens) {
      if (exp <= now) sessionTokens.delete(tok);
    }
    for (const res of sseClients) {
      try {
        if (!res.destroyed && !res.writableEnded) res.write(": ping\n\n");
      } catch {
        sseClients.delete(res);
      }
    }
  }, 15000);
  if (typeof ssePingTimer.unref === "function") ssePingTimer.unref();

  let listenPort = cfg.port;
  const brokerBaseUrlProvider = () => `http://${cfg.host === "::1" ? "[::1]" : cfg.host}:${listenPort}`;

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

    // 1. Minimal healthz (zero sensitive info)
    if ((req.method === "GET" || req.method === "HEAD") && pathname === "/healthz") {
      return writeJson(res, 200, { ok: true, service: "mybee" }, req.method === "HEAD");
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
      if (req.method !== "POST") return writeJson(res, 405, { error: "Method not allowed" });
      const auth = broker.authenticateRunToken(String(req.headers.authorization || ""));
      if (!auth) return writeJson(res, 401, { error: "Invalid or expired run token" });
      return dispatchJsonRpcHttp(req, res, (body) => broker.handleMcpRequest(auth.sess, body));
    }

    // Broker-only ephemeral mode stops cleanly here so running CLIs cannot reach /api/* or /mcp
    if (routeMode === "broker-only") {
      return writeJson(res, 404, { ok: false, error: "Not available in broker-only mode" });
    }

    // 4. Static Calm PWA UI shell (strictly safe public files, 0 secrets inside)
    if ((req.method === "GET" || req.method === "HEAD") && UI_STATIC_ALLOWLIST.has(pathname)) {
      return serveUiAsset(res, pathname === "/" ? "/index.html" : pathname, req.method === "HEAD");
    }

    // 5. External Operator Control MCP endpoint (/mcp) for user's own CLI
    if (pathname === "/mcp") {
      if (req.method !== "POST") return writeJson(res, 405, { error: "Method not allowed" });
      if (!checkMcpAuth(req, cfg)) {
        return writeJson(res, 401, { error: "Unauthorized MCP caller" });
      }
      return dispatchJsonRpcHttp(req, res, (body) =>
        handleOperatorMcp(body, { db, cfg, broker, scheduler, gma, vault, adapterRegistry, listenPort }),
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
      const run = await scheduler.runBot(targetId, {
        triggerType: `gateway:${channel}`,
        dryRun: Boolean(body.dryRun),
        userInstruction: `[${channel}:${senderId}] ${text.slice(0, 2000)}`,
      });
      return writeJson(res, 200, { ok: true, run });
    }

    // 6. Auth session login/logout & Protected REST API + SSE (/api/* and /events)
    if (req.method === "POST" && pathname === "/api/auth/login") {
      if (!checkDirectCredentials(req, cfg)) {
        return writeJson(res, 401, { ok: false, error: "Invalid credentials" });
      }
      const sessionToken = `ak_sess_${crypto.randomBytes(24).toString("hex")}`;
      const expiresAt = Date.now() + SESSION_TTL_MS;
      sessionTokens.set(shaToken(sessionToken), { expiresAt, user: cfg.uiUser });
      return writeJson(res, 200, { ok: true, sessionToken, expiresAt, user: cfg.uiUser });
    }
    if (req.method === "POST" && pathname === "/api/auth/logout") {
      const tok = extractBearerToken(req.headers.authorization);
      if (tok) {
        sessionTokens.delete(shaToken(tok));
      }
      return writeJson(res, 200, { ok: true });
    }

    if (pathname === "/events" || pathname.startsWith("/api/")) {
      if (!checkOperatorAuth(req, cfg, sessionTokens)) {
        return writeJson(res, 401, { ok: false, error: "Authentication required" });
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
        sseClients.add(res);
        const cleanup = () => sseClients.delete(res);
        req.on("close", cleanup);
        res.on("close", cleanup);
        return;
      }

      if (req.method === "GET" && pathname === "/api/overview") {
        return writeJson(res, 200, await buildOverview({ db, cfg, broker, adapterRegistry, gma, listenPort }));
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
        await readJsonObject(req);
        const killed = await scheduler.killAllBots("ui");
        return writeJson(res, 200, { ok: true, ...killed });
      }

      if (req.method === "POST" && pathname === "/api/revive-all") {
        await readJsonObject(req);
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
        const body = await readJsonObject(req);
        const ticket = await broker.approveTicket(decodeParam(approveMatch[1]), {
          editedPayload: body.editedPayload,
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
        await readJsonObject(req);
        const ticket = broker.cancelCountdown(decodeParam(cancelMatch[1]));
        return writeJson(res, 200, { ok: true, ticket });
      }

      const rejectMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/reject$/);
      if (req.method === "POST" && rejectMatch) {
        const body = await readJsonObject(req);
        const resObj = broker.rejectTicket(decodeParam(rejectMatch[1]), {
          reason: body.reason || "",
          actor: "ui",
        });
        return writeJson(res, 200, { ok: true, ...resObj });
      }

      if (req.method === "GET" && pathname === "/api/digest") {
        const rawDigests = db
          .prepare(`SELECT id, run_id, bot_id, digest_slot, title, summary_md, created_at FROM digest_items ORDER BY created_at DESC LIMIT 30`)
          .all();
        const digests = rawDigests.map((d) => ({
          ...d,
          title: vault.redactOutput(d.title || ""),
          summary_md: vault.redactOutput(d.summary_md || ""),
        }));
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
        await readJsonObject(req);
        const result = await broker.revertUndo(decodeParam(undoMatch[1]));
        return writeJson(res, 200, { ok: true, ...result });
      }

      if (req.method === "GET" && pathname === "/api/bots") {
        const bots = enrichBotsForUi(db, listBots(db), registry, vault);
        return writeJson(res, 200, { ok: true, bots, capabilities: listCapabilitiesSummary(registry), policyRules: listPolicyRules(db) });
      }

      const botCapMatch = pathname.match(/^\/api\/bots\/([^/]+)\/capability-level$/);
      if (req.method === "POST" && botCapMatch) {
        const body = await readJsonObject(req);
        const resCap = updateBotCapabilityLevel(db, {
          botId: decodeParam(botCapMatch[1]),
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
        const body = await readJsonObject(req);
        const botId = decodeParam(botRunMatch[1]);
        const isDry = botRunMatch[2] === "dry-run" || Boolean(body.dryRun);
        const run = await scheduler.runBot(botId, {
          triggerType: "manual",
          dryRun: isDry,
          userInstruction: body.instruction ? String(body.instruction).slice(0, 2000) : undefined,
        });
        return writeJson(res, 200, { ok: true, run });
      }

      const botStateMatch = pathname.match(/^\/api\/bots\/([^/]+)\/(toggle|kill|revive)$/);
      if (req.method === "POST" && botStateMatch) {
        const body = await readJsonObject(req);
        const botId = decodeParam(botStateMatch[1]);
        const action = botStateMatch[2];
        const bot = action === "kill"
          ? scheduler.setBotState(botId, { killed: true, enabled: false })
          : action === "revive"
            ? scheduler.setBotState(botId, { killed: false, enabled: body.enabled !== undefined ? Boolean(body.enabled) : true })
            : scheduler.setBotState(botId, { enabled: Boolean(body.enabled), killed: body.killed });
        return writeJson(res, 200, { ok: true, bot });
      }

      if (req.method === "GET" && pathname === "/api/policy/rules") {
        return writeJson(res, 200, { ok: true, rules: listPolicyRules(db) });
      }

      const policyRevokeMatch = pathname.match(/^\/api\/policy\/rules\/([^/]+)$/);
      if (req.method === "DELETE" && policyRevokeMatch) {
        const revoked = revokePolicyRule(db, decodeParam(policyRevokeMatch[1]), "ui");
        emitEvent("policy.updated", revoked);
        return writeJson(res, 200, { ok: true, revoked });
      }

      if (req.method === "POST" && pathname === "/api/policy/revoke-all") {
        await readJsonObject(req);
        const resRevoke = revokeAllPolicyRules(db, "ui");
        emitEvent("policy.updated", { revokedAll: true, ...resRevoke });
        return writeJson(res, 200, { ok: true, ...resRevoke });
      }

      if (req.method === "POST" && pathname === "/api/policy/promote") {
        const body = await readJsonObject(req);
        const cap = registry.get(body.capability);
        if (!cap) return writeJson(res, 404, { ok: false, error: `Unknown capability: ${body.capability}` });
        const rule = promoteTrustRule(db, {
          botId: String(body.botId || ""),
          capability: String(body.capability),
          condition: body.condition,
          ticketId: body.ticketId || null,
          capabilityMeta: cap,
          expiresInDays: body.expiresInDays,
          expiresInHours: body.expiresInHours ?? body.promoteHours,
        });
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

        if (state === "conflict") {
          const conflictIds = new Set();
          for (const c of allConflicts) {
            conflictIds.add(c.aId);
            conflictIds.add(c.bId);
          }
          const conflictMemories = [...conflictIds]
            .map((id) => gma.getMemory(id))
            .filter((m) => m && (!q || `${m.text}\n${m.condition || ""}`.toLowerCase().includes(q.toLowerCase())));
          const page = conflictMemories.slice(offset, offset + limit);
          return writeJson(res, 200, {
            ok: true,
            mode: "conflict",
            memories: page,
            total: conflictMemories.length,
            limit,
            offset,
            truncated: offset + page.length < conflictMemories.length,
            conflicts: allConflicts,
            lastAutoLearned,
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
            memories: rec.items,
            total: rec.items.length,
            limit: 25,
            offset: 0,
            truncated: false,
            conflicts: allConflicts.length > 0 ? allConflicts : rec.conflicts,
            remoteStatus: rec.remoteStatus,
            lastAutoLearned,
            counts: memCounts,
          });
        }
        const total = gma.countList({ scope, query: q, state });
        const memories = gma.list({ scope, query: q, state, limit, offset });
        return writeJson(res, 200, {
          ok: true,
          mode: "list",
          memories,
          total,
          limit,
          offset,
          truncated: offset + memories.length < total,
          conflicts: allConflicts,
          lastAutoLearned,
          counts: memCounts,
        });
      }
      if (req.method === "POST" && pathname === "/api/memory/record") {
        const body = await readJsonObject(req);
        const text = String(body.text || "").trim();
        if (!text) return writeJson(res, 400, { ok: false, error: "text is required" });
        const rec = gma.record({
          scope: String(body.scope || "global"),
          kind: String(body.kind || "rule"),
          text,
          condition: String(body.condition || ""),
          source: "ui",
          actor: "human",
        });
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/adopt") {
        const body = await readJsonObject(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        const rec = gma.adoptCandidate(String(body.id), {
          text: body.text !== undefined ? String(body.text) : undefined,
          condition: body.condition !== undefined ? String(body.condition) : undefined,
          kind: body.kind !== undefined ? String(body.kind) : undefined,
          actor: "ui",
        });
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/reject-candidate") {
        const body = await readJsonObject(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        const rec = gma.rejectCandidate(String(body.id), String(body.reason || "UI에서 제안 후보 반려"));
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/correct") {
        const body = await readJsonObject(req);
        if (!body.id || !body.text) return writeJson(res, 400, { ok: false, error: "id and text are required" });
        const rec = gma.correct({
          id: String(body.id),
          text: String(body.text),
          condition: body.condition,
          reason: String(body.reason || "UI에서 기준 보완"),
        });
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }
      if (req.method === "POST" && pathname === "/api/memory/withdraw") {
        const body = await readJsonObject(req);
        if (!body.id) return writeJson(res, 400, { ok: false, error: "id is required" });
        const rec = gma.withdraw(String(body.id), String(body.reason || "UI에서 기준 철회"));
        emitEvent("memory.updated", rec);
        return writeJson(res, 200, { ok: true, record: rec });
      }

      if (req.method === "POST" && pathname === "/api/command") {
        const body = await readJsonObject(req);
        const instruction = String(body.instruction || "").trim();
        if (!instruction) return writeJson(res, 400, { ok: false, error: "Empty instruction" });
        const bots = listBots(db);
        const targetId = body.botId || bots.find((b) => b.enabled && !b.killed)?.id || bots[0]?.id;
        if (!targetId) return writeJson(res, 400, { ok: false, error: "No bots registered" });
        const run = await scheduler.runBot(targetId, {
          triggerType: "command",
          dryRun: Boolean(body.dryRun),
          userInstruction: instruction.slice(0, 2000),
        });
        return writeJson(res, 200, { ok: true, run });
      }

      if (req.method === "GET" && pathname === "/api/doctor") {
        return writeJson(res, 200, { ok: true, ...(await runDoctorAsync({ cfg, db, adapterRegistry })) });
      }

      return writeJson(res, 404, { ok: false, error: "API route not found" });
    }

    return writeJson(res, 404, { ok: false, error: "Not found" });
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
    start: (startOpts = {}) =>
      new Promise((resolve, reject) => {
        if (routeMode === "full" && startOpts.recoverPendingState !== false) {
          broker.recoverPendingState();
        }
        server.once("error", reject);
        server.listen(cfg.port, cfg.host, () => {
          server.removeListener("error", reject);
          const addr = server.address();
          listenPort = typeof addr === "object" && addr ? addr.port : cfg.port;
          if (routeMode === "full" && startOpts.enableScheduler !== false) {
            scheduler.start();
          }
          resolve({ host: cfg.host, port: listenPort });
        });
      }),
    stop: async () => {
      if (stopPromise) return stopPromise;
      stopPromise = (async () => {
        clearInterval(ssePingTimer);
        try {
          scheduler.stop();
          broker.close();
          sessionTokens.clear();
          for (const res of sseClients) {
            try {
              res.end();
            } catch {
              // ignore
            }
          }
          sseClients.clear();
          if (server.listening) {
            await new Promise((resolve) => {
              const force = setTimeout(() => {
                if (typeof server.closeAllConnections === "function") server.closeAllConnections();
                resolve();
              }, 1500);
              if (typeof force.unref === "function") force.unref();
              if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
              server.close(() => {
                clearTimeout(force);
                resolve();
              });
            });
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
          db.close();
        }
      })();
      return stopPromise;
    },
  };
}

async function dispatchJsonRpcHttp(req, res, handler) {
  let body;
  try {
    body = await readJsonBody(req, { strictContentType: true });
  } catch (err) {
    return writeJson(
      res,
      err.statusCode === 415 ? 415 : 200,
      err.statusCode === 415 ? { error: err.message } : { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
    );
  }
  const rpcResp = await handler(body);
  if (rpcResp === null) {
    res.writeHead(202, { "Content-Length": 0, "X-Content-Type-Options": "nosniff" });
    return res.end();
  }
  return writeJson(res, 200, rpcResp);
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
          : "application/manifest+json; charset=utf-8";

  res.writeHead(200, {
    "Content-Type": ctype,
    "Content-Security-Policy":
      "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-cache",
  });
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

function checkOperatorAuth(req, cfg, sessionTokens) {
  if (!cfg.requireAuth) return true;
  const tok = extractBearerToken(req.headers.authorization);
  if (tok && sessionTokens) {
    const rec = sessionTokens.get(shaToken(tok));
    if (rec) {
      if (rec.expiresAt > Date.now()) return true;
      sessionTokens.delete(shaToken(tok));
    }
  }
  return checkDirectCredentials(req, cfg);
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

function readJsonBody(req, opts = {}) {
  return new Promise((resolve, reject) => {
    const te = String(req.headers["transfer-encoding"] || "").trim();
    if (te && te.toLowerCase() !== "chunked") {
      reject(httpError(411, "Unsupported transfer-encoding"));
      return;
    }
    const ctype = String(req.headers["content-type"] || "").trim().toLowerCase();
    const clen = Number(req.headers["content-length"] || 0);
    if (opts.strictContentType && clen > 0 && ctype && !ctype.startsWith("application/json")) {
      reject(httpError(415, "Content-Type must be application/json"));
      return;
    }
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        reject(httpError(413, "Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      if (opts.strictContentType && ctype && !ctype.startsWith("application/json")) {
        reject(httpError(415, "Content-Type must be application/json"));
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(httpError(400, "Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function writeJson(res, status, obj, headOnly = false) {
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload, "utf8"),
    "X-Content-Type-Options": "nosniff",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cache-Control": "no-store",
  });
  res.end(headOnly ? undefined : payload);
}
