import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRuntimeAdapterRegistry } from "./adapters/registry.mjs";
import { buildHermesGatewayConfig } from "./adapters/hermes-adapter.mjs";
import { listBots, loadBotsFromDir } from "./bot-loader.mjs";
import { detectClisAsync } from "./cli-runner.mjs";
import { localDayKey, localDayStartIso, timingSafeEqualStr } from "./config.mjs";
import { openDatabase, setAuditRedactor } from "./db.mjs";
import { runDoctorAsync } from "./doctor.mjs";
import { GmaBridge } from "./gma-bridge.mjs";
import { sendL2PushNotification } from "./notify.mjs";
import { listPolicyRules, promoteTrustRule, revokeAllPolicyRules, revokePolicyRule, updateBotCapabilityLevel } from "./policy.mjs";
import { BotScheduler } from "./scheduler.mjs";
import { BlindVault } from "./vault.mjs";
import { CapabilityBroker } from "./broker.mjs";
import { buildCapabilityRegistry } from "./capabilities/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(__dirname, "..", "ui");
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
      let body;
      try {
        body = await readJsonBody(req, { strictContentType: true });
      } catch (err) {
        return writeJson(res, err.statusCode === 415 ? 415 : 200, err.statusCode === 415
          ? { error: err.message }
          : { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
      const rpcResp = await broker.handleMcpRequest(auth.sess, body);
      if (rpcResp === null) {
        res.writeHead(202, { "Content-Length": 0, "X-Content-Type-Options": "nosniff" });
        return res.end();
      }
      return writeJson(res, 200, rpcResp);
    }

    // Broker-only ephemeral mode stops cleanly here so running CLIs cannot reach /api/* or /mcp
    if (routeMode === "broker-only") {
      return writeJson(res, 404, { ok: false, error: "Not available in broker-only mode" });
    }

    // 4. Static Calm PWA UI shell (strictly safe public files, 0 secrets inside)
    if (
      (req.method === "GET" || req.method === "HEAD") &&
      (pathname === "/" ||
        pathname === "/index.html" ||
        pathname === "/app.js" ||
        pathname === "/icons.js" ||
        pathname === "/styles.css" ||
        pathname === "/tokens.css" ||
        pathname === "/manifest.webmanifest")
    ) {
      return serveUiAsset(res, pathname === "/" ? "/index.html" : pathname, req.method === "HEAD");
    }

    // 5. External Operator Control MCP endpoint (/mcp) for user's own CLI
    if (pathname === "/mcp") {
      if (req.method !== "POST") return writeJson(res, 405, { error: "Method not allowed" });
      if (!checkMcpAuth(req, cfg)) {
        return writeJson(res, 401, { error: "Unauthorized MCP caller" });
      }
      let body;
      try {
        body = await readJsonBody(req, { strictContentType: true });
      } catch (err) {
        return writeJson(res, err.statusCode === 415 ? 415 : 200, err.statusCode === 415
          ? { error: err.message }
          : { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      }
      const rpcResp = await handleOperatorMcp(body, { db, cfg, broker, scheduler, gma, vault, adapterRegistry, listenPort });
      if (rpcResp === null) {
        res.writeHead(202, { "Content-Length": 0, "X-Content-Type-Options": "nosniff" });
        return res.end();
      }
      return writeJson(res, 200, rpcResp);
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
      const hdr = String(req.headers.authorization || "");
      if (hdr.startsWith("Bearer ")) {
        const tok = hdr.slice(7).trim();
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
        return writeJson(res, 200, { ok: true, items: broker.listInboxTickets() });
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
          return writeJson(res, 200, {
            ok: true,
            mode: "conflict",
            memories: conflictMemories,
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
            conflicts: allConflicts.length > 0 ? allConflicts : rec.conflicts,
            remoteStatus: rec.remoteStatus,
            lastAutoLearned,
            counts: memCounts,
          });
        }
        return writeJson(res, 200, {
          ok: true,
          mode: "list",
          memories: gma.list({ scope, query: q, state }),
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

  let closed = false;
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
        broker.recoverPendingState();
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
      if (closed) return;
      closed = true;
      clearInterval(ssePingTimer);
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
          if (typeof server.closeIdleConnections === "function") server.closeIdleConnections();
          server.close(() => {
            clearTimeout(force);
            resolve();
          });
        });
      }
      db.close();
    },
  };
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
  fs.createReadStream(fullPath).pipe(res);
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
  if (header.startsWith("Bearer ")) {
    const tok = header.slice(7).trim();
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
  const header = String(req.headers.authorization || "");
  if (header.startsWith("Bearer ")) {
    const tok = header.slice(7).trim();
    if (sessionTokens) {
      const rec = sessionTokens.get(shaToken(tok));
      if (rec) {
        if (rec.expiresAt > Date.now()) return true;
        sessionTokens.delete(shaToken(tok));
      }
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
  const header = String(req.headers.authorization || "");
  if (!header.startsWith("Bearer ")) return false;
  const tok = header.slice(7).trim();
  return Boolean(cfg.mcpToken && timingSafeEqualStr(tok, cfg.mcpToken));
}

function checkGatewayAuth(req, cfg) {
  if (!cfg.requireAuth) return true;
  const header = String(req.headers.authorization || "");
  if (!header.startsWith("Bearer ")) return false;
  const tok = header.slice(7).trim();
  return Boolean(cfg.gatewayToken && timingSafeEqualStr(tok, cfg.gatewayToken));
}

async function buildOverview({ db, cfg, broker, adapterRegistry, gma = null, listenPort = null }) {
  const inbox = broker.listInboxTickets();
  const bots = listBots(db);
  const day = localDayKey();
  const todayStart = localDayStartIso();
  const nowIso = new Date().toISOString();
  const budgetSum = db
    .prepare(`SELECT COALESCE(SUM(cli_runs),0) AS cliRuns, COALESCE(SUM(tool_calls),0) AS toolCalls FROM budget_ledger WHERE day = ?`)
    .get(day);
  const digestCount = db.prepare(`SELECT COUNT(*) AS cnt FROM digest_items WHERE created_at >= ?`).get(todayStart);
  const filteredNoopCount = db.prepare(`SELECT COUNT(*) AS cnt FROM runs WHERE status = 'filtered_noop' AND started_at >= ?`).get(todayStart);
  const completedCount = db.prepare(`SELECT COUNT(*) AS cnt FROM runs WHERE status = 'completed' AND dry_run = 0 AND started_at >= ?`).get(todayStart);
  const undoAvailable = db.prepare(`SELECT COUNT(*) AS cnt FROM undo_log WHERE reverted_at IS NULL`).get();
  const memoryActive = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'active' AND provenance = 'human'`).get();
  const memoryCand = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'candidate'`).get();
  const activeRules = db
    .prepare(`SELECT COUNT(*) AS cnt FROM policy_rules WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?)`)
    .get(nowIso);
  const conflictCount = gma ? gma.listConflicts().length : 0;
  const [clis, adapters] = await Promise.all([
    detectClisAsync(cfg),
    adapterRegistry ? adapterRegistry.detectAllAsync(cfg) : Promise.resolve(null),
  ]);

  const hasGlobalKill = Boolean(
    db.prepare(`SELECT COUNT(*) AS cnt FROM bots WHERE killed = 1 AND killed_by = 'global'`).get()?.cnt > 0,
  );

  return {
    ok: true,
    quiet: inbox.length === 0,
    globalKilled: hasGlobalKill,
    node: { host: cfg.host, port: listenPort ?? cfg.port },
    counts: {
      inboxPending: inbox.length,
      botsEnabled: bots.filter((b) => b.enabled && !b.killed).length,
      botsKilled: bots.filter((b) => b.killed).length,
      botsTotal: bots.length,
      todayCliRuns: budgetSum?.cliRuns || 0,
      todayFilteredNoop: filteredNoopCount?.cnt || 0,
      todayCompleted: completedCount?.cnt || 0,
      todayDigests: digestCount?.cnt || 0,
      undoAvailable: undoAvailable?.cnt || 0,
      memoriesActive: memoryActive?.cnt || 0,
      memoriesCandidate: memoryCand?.cnt || 0,
      memoriesConflict: conflictCount,
      activePolicyRules: activeRules?.cnt || 0,
    },
    clis,
    adapters,
  };
}

function redactRunRow(vault, row) {
  if (!row || typeof row !== "object") return row;
  const out = { ...row };
  for (const field of ["summary", "filter_output", "filterOutput", "error"]) {
    if (typeof out[field] === "string") {
      out[field] = vault.redactOutput(out[field]);
    }
  }
  if (out.taintedSources !== undefined) {
    out.taintedSources = vault.redactOutput(out.taintedSources);
  }
  return out;
}

function enrichBotsForUi(db, bots, registry, vault) {
  const recentStmt = db.prepare(
    `SELECT id, status, trigger_type, dry_run, cli_used, started_at, finished_at, summary
     FROM runs WHERE bot_id = ? ORDER BY started_at DESC LIMIT 7`,
  );
  const levelOrder = { L0: 0, L1: 1, L2: 2, L3: 3 };
  return bots.map((b) => {
    const rawRuns = recentStmt.all(b.id);
    const recentRuns = rawRuns
      .slice()
      .reverse()
      .map((r) =>
        redactRunRow(vault, {
          id: r.id,
          status: r.status,
          triggerType: r.trigger_type,
          dryRun: Boolean(r.dry_run),
          cliUsed: r.cli_used,
          startedAt: r.started_at,
          finishedAt: r.finished_at,
          summary: r.summary,
        }),
      );
    const capEntries = Object.entries(b.config?.capabilityLevels || {}).sort(
      (a, b2) => (levelOrder[a[1]] ?? 9) - (levelOrder[b2[1]] ?? 9),
    );
    const stepsSummary = [];
    if (b.filterCmd) {
      stepsSummary.push({ label: "0원 1차 필터", capability: "stage1_filter", level: "FILTER" });
    }
    for (const [capName, lvl] of capEntries) {
      const capMeta = registry.get(capName);
      stepsSummary.push({
        label: capMeta?.title || capName,
        capability: capName,
        level: lvl,
      });
    }
    return {
      ...b,
      recentRuns,
      stepsSummary,
    };
  });
}

function buildFilteredSummary(db) {
  const todayStart = localDayStartIso();
  const sevenDaysAgo = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
  const todayRows = db
    .prepare(`SELECT status, dry_run FROM runs WHERE started_at >= ?`)
    .all(todayStart);
  let todayFiltered = 0;
  let todayLlm = 0;
  for (const r of todayRows) {
    if (r.status === "filtered_noop") todayFiltered += 1;
    else if (!r.dry_run) todayLlm += 1;
  }
  const byBotRows = db
    .prepare(
      `SELECT bot_id,
              COUNT(*) AS total_checks,
              SUM(CASE WHEN status = 'filtered_noop' THEN 1 ELSE 0 END) AS filtered_noop,
              SUM(CASE WHEN status != 'filtered_noop' AND dry_run = 0 THEN 1 ELSE 0 END) AS llm_runs,
              MAX(started_at) AS last_run_at
       FROM runs WHERE started_at >= ? GROUP BY bot_id ORDER BY total_checks DESC`,
    )
    .all(sevenDaysAgo);

  return {
    today: {
      totalChecks: todayRows.length,
      filteredNoop: todayFiltered,
      llmRuns: todayLlm,
    },
    byBot: byBotRows.map((r) => ({
      botId: r.bot_id,
      totalChecks: r.total_checks || 0,
      filteredNoop: r.filtered_noop || 0,
      llmRuns: r.llm_runs || 0,
      lastRunAt: r.last_run_at || null,
    })),
  };
}

function buildUndoStats(db) {
  const row = db
    .prepare(
      `SELECT SUM(CASE WHEN reverted_at IS NULL THEN 1 ELSE 0 END) AS available,
              SUM(CASE WHEN reverted_at IS NOT NULL AND reverted_at != 'reverting' THEN 1 ELSE 0 END) AS reverted
       FROM undo_log`,
    )
    .get();
  return {
    available: row?.available || 0,
    reverted: row?.reverted || 0,
  };
}

function buildMemoryCounts(db, conflictCount) {
  const total = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories`).get()?.cnt || 0;
  const active = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'active'`).get()?.cnt || 0;
  const candidate = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'candidate'`).get()?.cnt || 0;
  return {
    total,
    active,
    candidate,
    conflict: conflictCount,
  };
}

function listCapabilitiesSummary(registry) {
  const arr = [];
  for (const cap of registry.values()) {
    arr.push({
      name: cap.name,
      title: cap.title,
      defaultLevel: cap.defaultLevel,
      hardLocked: Boolean(cap.hardLocked),
      irreversible: Boolean(cap.irreversible),
      externalEffect: Boolean(cap.externalEffect),
    });
  }
  return arr;
}

async function handleOperatorMcp(rpc, { db, cfg, broker, scheduler, gma, vault, adapterRegistry, listenPort }) {
  if (Array.isArray(rpc)) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch requests are not supported." } };
  }
  if (!rpc || typeof rpc !== "object") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request." } };
  }
  const isNotification = !Object.hasOwn(rpc, "id") || rpc.id === undefined;
  const { id = null, method, params = {} } = rpc;
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "mybee-operator", version: "0.1.0" },
      },
    };
  }
  if (method === "notifications/initialized" || method === "ping") {
    return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
  }
  if (isNotification) {
    return null;
  }
  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: [
          { name: "kernel_status", description: "로컬 에이전트 커널 전체 상태 및 미결재 건수 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
          { name: "kernel_inbox", description: "결재함(L2 대기 티켓) 목록 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
          { name: "kernel_approve", description: "L2 결재 티켓 승인 및 결정론 실행", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, delayMs: { type: "number" } }, required: ["ticketId"] } },
          { name: "kernel_reject", description: "L2 결재 티켓 거절 및 GMA 반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, reason: { type: "string" } }, required: ["ticketId"] } },
          { name: "kernel_run_bot", description: "특정 봇 실행 또는 Dry-Run 점검", inputSchema: { type: "object", additionalProperties: false, properties: { botId: { type: "string" }, dryRun: { type: "boolean" }, instruction: { type: "string" } }, required: ["botId"] } },
          { name: "kernel_undo", description: "L1 자동 실행 작업 1클릭 되돌리기", inputSchema: { type: "object", additionalProperties: false, properties: { undoId: { type: "string" } }, required: ["undoId"] } },
          { name: "kernel_memory_list", description: "GMA 판단 기준·예외 기억 조회", inputSchema: { type: "object", additionalProperties: false, properties: { scope: { type: "string" }, query: { type: "string" }, state: { type: "string" } } } },
          { name: "kernel_memory_search", description: "GMA 상황 회상(FTS5 트라이그램 + 그래프 확산 + gma-hub 연동)", inputSchema: { type: "object", additionalProperties: false, properties: { query: { type: "string" }, scope: { type: "string" }, limit: { type: "integer" } }, required: ["query"] } },
          { name: "kernel_memory_record", description: "GMA 기준·선호·반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { text: { type: "string" }, scope: { type: "string" }, kind: { type: "string" }, condition: { type: "string" } }, required: ["text"] } },
          { name: "kernel_memory_correct", description: "기존 GMA 기준 정정(이력 보존)", inputSchema: { type: "object", additionalProperties: false, properties: { id: { type: "string" }, text: { type: "string" }, condition: { type: "string" }, reason: { type: "string" } }, required: ["id", "text"] } },
          { name: "kernel_policy_rules", description: "승격된 L1 신뢰 규칙 목록 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
          { name: "kernel_policy_revoke", description: "승격된 L1 신뢰 규칙 즉시 회수", inputSchema: { type: "object", additionalProperties: false, properties: { ruleId: { type: "string" } }, required: ["ruleId"] } },
          { name: "kernel_adapters", description: "런타임 어댑터(Native/Paseo/Hermes) 감지 및 상태 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
          { name: "kernel_kill_all", description: "전체 봇 비상 정지 및 모든 런타임 어댑터 실행 즉시 중단", inputSchema: { type: "object", additionalProperties: false, properties: { reason: { type: "string" } } } },
        ],
      },
    };
  }
  if (method === "tools/call") {
    try {
      const name = params.name;
      const args = params.arguments || {};
      let result;
      if (name === "kernel_status") result = await buildOverview({ db, cfg, broker, adapterRegistry, gma, listenPort });
      else if (name === "kernel_inbox") result = broker.listInboxTickets();
      else if (name === "kernel_approve") result = await broker.approveTicket(args.ticketId, { delayMs: args.delayMs ?? 0, actor: "mcp" });
      else if (name === "kernel_reject") result = broker.rejectTicket(args.ticketId, { reason: args.reason || "", actor: "mcp" });
      else if (name === "kernel_run_bot") result = await scheduler.runBot(args.botId, { triggerType: "mcp", dryRun: Boolean(args.dryRun), userInstruction: args.instruction });
      else if (name === "kernel_undo") result = await broker.revertUndo(args.undoId);
      else if (name === "kernel_memory_list") result = gma.list({ scope: args.scope || "", query: args.query || "", state: args.state || "" });
      else if (name === "kernel_memory_search") result = await gma.recallContext({ query: args.query, scope: args.scope || "", topK: args.limit || 10 });
      else if (name === "kernel_memory_record") result = gma.record({ text: args.text, scope: args.scope || "global", kind: args.kind || "rule", condition: args.condition || "", source: "mcp", actor: "human" });
      else if (name === "kernel_memory_correct") result = gma.correct({ id: args.id, text: args.text, condition: args.condition, reason: args.reason || "MCP 정정", actor: "human" });
      else if (name === "kernel_policy_rules") result = listPolicyRules(db);
      else if (name === "kernel_policy_revoke") result = revokePolicyRule(db, args.ruleId, "mcp");
      else if (name === "kernel_adapters") result = adapterRegistry ? await adapterRegistry.detectAllAsync(cfg) : { defaultAdapter: cfg.runtimeDefault || "native", adapters: [] };
      else if (name === "kernel_kill_all") result = await scheduler.killAllBots("mcp");
      else throw new Error(`Unknown operator tool: ${name}`);

      const safeResult = vault ? vault.redactOutput(result) : result;
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(safeResult, null, 2) }] },
      };
    } catch (err) {
      const rawErr = err?.message || String(err);
      const safeErr = String(vault ? vault.redactOutput(String(rawErr)) : rawErr);
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: safeErr }] },
      };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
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
