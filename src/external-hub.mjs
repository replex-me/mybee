import crypto from "node:crypto";
import { localDayStartIso, sha256Hex, timingSafeEqualStr } from "./config.mjs";
import { isGlobalKillActive, recordAudit, runInTx } from "./db.mjs";
import {
  dispatchJsonRpcWithBatch,
  dispatchMcpCommon,
  extractBearerToken,
  httpError,
  safeParseJson,
  sanitizeLine,
} from "./shared.mjs";

const EXT_BOT_ID_RE = /^[a-z0-9][a-z0-9_-]{1,39}$/;

export const EXT_HUB_TOOLS = [
  "hub_recall_principles",
  "hub_propose_action",
  "hub_add_briefing",
  "hub_propose_memory",
  "hub_status",
];

export const EXT_PROPOSABLE_BUILTINS = new Set([
  "mail.send",
  "calendar.propose_event",
  "browser.paseo_handoff",
  "handoff.app_action",
]);

const DEFAULT_EXT_TOOLS = [...EXT_HUB_TOOLS];
const DEFAULT_EXT_CAPABILITIES = [
  "mail.send",
  "calendar.propose_event",
  "browser.paseo_handoff",
  "handoff.app_action",
];

const _lastSeenTouchMs = new Map();
const _rateBuckets = new Map();

/**
 * Return true if the given capability definition is permitted for External Cloud Bots.
 * @param {object | null | undefined} cap
 * @returns {boolean}
 */
export function isCapabilityPermittedForExternalBot(cap) {
  if (!cap || !cap.name) return false;
  if (cap.defaultLevel === "L3" || cap.hardLocked) return false;
  if (EXT_PROPOSABLE_BUILTINS.has(cap.name)) return true;
  return cap.externalBotAllowed === true;
}

/**
 * Determine which capabilities may be assigned to External Cloud Bots.
 * Built-in high-risk / irreversible server-control capabilities (`files.*`, `system.restart_service`, L3) are never permitted.
 * @param {Map<string, object> | null} registry
 * @returns {string[]}
 */
export function listPermittedExternalCapabilities(registry = null) {
  const out = [];
  for (const name of EXT_PROPOSABLE_BUILTINS) {
    if (!registry || registry.has(name)) out.push(name);
  }
  if (registry) {
    for (const [name, cap] of registry.entries()) {
      if (EXT_PROPOSABLE_BUILTINS.has(name)) continue;
      if (isCapabilityPermittedForExternalBot(cap)) {
        out.push(name);
      }
    }
  }
  return out;
}

/**
 * List all registered external bots (hashed secrets omitted).
 * @param {import('node:sqlite').DatabaseSync} db
 * @returns {Array<object>}
 */
export function listExternalBots(db) {
  const dayStart = localDayStartIso();
  const rows = db.prepare(`SELECT * FROM external_bots ORDER BY revoked_at IS NOT NULL ASC, created_at DESC`).all();
  return rows.map((r) => hydrateExternalBot(db, r, dayStart));
}

/**
 * Get a single registered external bot by ID.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} id
 * @returns {object | null}
 */
export function getExternalBot(db, id) {
  const row = db.prepare(`SELECT * FROM external_bots WHERE id = ?`).get(id);
  return row ? hydrateExternalBot(db, row, localDayStartIso()) : null;
}

/**
 * Register a new external cloud bot, issuing a high-entropy bearer token (`mb_ext_...`) once
 * and creating an isolated `ext-<id>` proxy row in `bots` inside the same transaction.
 *
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} spec
 * @param {{ actor?: string, registry?: Map<string, object> | null }} [opts]
 * @returns {{ bot: object, rawToken: string }}
 */
export function createExternalBot(db, spec, opts = {}) {
  const id = String(spec?.id || "").trim().toLowerCase();
  if (!EXT_BOT_ID_RE.test(id)) {
    throw httpError(400, `Invalid external bot id '${id}' (2-40 chars [a-z0-9_-]).`);
  }
  const name = sanitizeLine(spec?.name || id, 80);
  if (!name) throw httpError(400, "External bot name is required.");
  const label = sanitizeLine(spec?.label || "", 60);
  const allowedScopes = normalizeScopeList(spec?.allowedScopes, id);
  if (spec?.includeGlobal !== undefined && typeof spec.includeGlobal !== "boolean") {
    throw httpError(400, "includeGlobal must be a boolean.");
  }
  const includeGlobal = Boolean(spec?.includeGlobal);
  const allowedTools = normalizeToolList(spec?.allowedTools);
  if (spec?.allowedCapabilities !== undefined && !Array.isArray(spec.allowedCapabilities)) {
    throw httpError(400, "allowedCapabilities must be an array of capability names.");
  }
  const allowedCapabilities = normalizeCapabilityList(spec?.allowedCapabilities, opts.registry || null);
  const dailyProposalCap = normalizeCapInt(spec?.dailyProposalCap, 10, 1, 100);
  if (spec?.enabled !== undefined && typeof spec.enabled !== "boolean") {
    throw httpError(400, "enabled must be a boolean.");
  }
  const enabled = spec?.enabled !== undefined ? (spec.enabled ? 1 : 0) : 1;

  const rawToken = `mb_ext_${crypto.randomBytes(32).toString("hex")}`;
  const tokenHash = sha256Hex(rawToken);
  const tokenPrefix = `${rawToken.slice(0, 14)}…${rawToken.slice(-4)}`;
  const now = new Date().toISOString();
  const proxyBotId = `ext-${id}`;

  runInTx(db, () => {
    const existingExt = db.prepare(`SELECT id FROM external_bots WHERE id = ?`).get(id);
    if (existingExt) throw httpError(409, `External bot '${id}' already exists.`);
    const existingProxy = db.prepare(`SELECT id, config_json FROM bots WHERE id = ?`).get(proxyBotId);
    if (existingProxy && !safeParseJson(existingProxy.config_json, {})?.externalProxy) {
      throw httpError(409, `Local bot id '${proxyBotId}' conflicts with external bot proxy ID.`);
    }

    db.prepare(
      `INSERT INTO external_bots (
        id, name, label, token_hash, token_prefix, allowed_scopes_json, include_global,
        allowed_tools_json, allowed_capabilities_json, daily_proposal_cap,
        enabled, revoked_at, last_seen_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
    ).run(
      id,
      name,
      label,
      tokenHash,
      tokenPrefix,
      JSON.stringify(allowedScopes),
      includeGlobal ? 1 : 0,
      JSON.stringify(allowedTools),
      JSON.stringify(allowedCapabilities),
      dailyProposalCap,
      enabled,
      now,
      now,
    );

    upsertExternalProxyBotRow(db, { id, name, allowedCapabilities, killed: 0, killedBy: "", now });
    recordAudit(db, opts.actor || "human", "EXT_BOT_CREATED", id, {
      label,
      allowedScopes,
      includeGlobal,
      allowedTools,
      allowedCapabilities,
      dailyProposalCap,
    });
  });

  return { bot: getExternalBot(db, id), rawToken };
}

/**
 * Rotate the bearer token for an existing external bot, returning the plaintext token once.
 */
export function rotateExternalBotToken(db, id, actor = "human") {
  const existing = db.prepare(`SELECT id, revoked_at FROM external_bots WHERE id = ?`).get(id);
  if (!existing) throw httpError(404, `External bot not found: ${id}`);
  if (existing.revoked_at) throw httpError(409, `Cannot rotate token for revoked external bot '${id}'.`);

  const rawToken = `mb_ext_${crypto.randomBytes(32).toString("hex")}`;
  const tokenHash = sha256Hex(rawToken);
  const tokenPrefix = `${rawToken.slice(0, 14)}…${rawToken.slice(-4)}`;
  const now = new Date().toISOString();

  runInTx(db, () => {
    db.prepare(`UPDATE external_bots SET token_hash = ?, token_prefix = ?, updated_at = ? WHERE id = ?`).run(
      tokenHash,
      tokenPrefix,
      now,
      id,
    );
    recordAudit(db, actor, "EXT_BOT_TOKEN_ROTATED", id, {});
  });

  return { bot: getExternalBot(db, id), rawToken };
}

/**
 * Update scopes, tools, allowed capabilities, daily cap, or active toggle on an external bot.
 */
export function updateExternalBot(db, id, patch, opts = {}) {
  runInTx(db, () => {
    const existing = db.prepare(`SELECT * FROM external_bots WHERE id = ?`).get(id);
    if (!existing) throw httpError(404, `External bot not found: ${id}`);
    if (existing.revoked_at) throw httpError(409, `Revoked external bot '${id}' cannot be modified.`);

    const nextName = patch?.name !== undefined ? sanitizeLine(patch.name, 80) : existing.name;
    if (!nextName) throw httpError(400, "External bot name cannot be empty.");
    const nextLabel = patch?.label !== undefined ? sanitizeLine(patch.label, 60) : existing.label;
    const nextScopes =
      patch?.allowedScopes !== undefined ? normalizeScopeList(patch.allowedScopes, id) : safeParseJson(existing.allowed_scopes_json, []);
    if (patch?.includeGlobal !== undefined && typeof patch.includeGlobal !== "boolean") {
      throw httpError(400, "includeGlobal must be a boolean.");
    }
    const nextIncludeGlobal =
      patch?.includeGlobal !== undefined ? (patch.includeGlobal ? 1 : 0) : existing.include_global;
    const nextTools =
      patch?.allowedTools !== undefined ? normalizeToolList(patch.allowedTools) : safeParseJson(existing.allowed_tools_json, DEFAULT_EXT_TOOLS);
    if (patch?.allowedCapabilities !== undefined && !Array.isArray(patch.allowedCapabilities)) {
      throw httpError(400, "allowedCapabilities must be an array of capability names.");
    }
    const nextCaps =
      patch?.allowedCapabilities !== undefined
        ? normalizeCapabilityList(patch.allowedCapabilities, opts.registry || null)
        : safeParseJson(existing.allowed_capabilities_json, []);
    const nextDailyCap =
      patch?.dailyProposalCap !== undefined ? normalizeCapInt(patch.dailyProposalCap, 10, 1, 100) : existing.daily_proposal_cap;
    if (patch?.enabled !== undefined && typeof patch.enabled !== "boolean") {
      throw httpError(400, "enabled must be a boolean.");
    }
    const nextEnabled = patch?.enabled !== undefined ? (patch.enabled ? 1 : 0) : existing.enabled;
    const now = new Date().toISOString();

    db.prepare(
      `UPDATE external_bots
       SET name = ?, label = ?, allowed_scopes_json = ?, include_global = ?, allowed_tools_json = ?,
           allowed_capabilities_json = ?, daily_proposal_cap = ?, enabled = ?, updated_at = ?
       WHERE id = ?`,
    ).run(
      nextName,
      nextLabel,
      JSON.stringify(nextScopes),
      nextIncludeGlobal,
      JSON.stringify(nextTools),
      JSON.stringify(nextCaps),
      nextDailyCap,
      nextEnabled,
      now,
      id,
    );

    const curProxy = db.prepare(`SELECT killed, killed_by FROM bots WHERE id = ?`).get(`ext-${id}`);
    upsertExternalProxyBotRow(db, {
      id,
      name: nextName,
      allowedCapabilities: nextCaps,
      killed: curProxy?.killed || 0,
      killedBy: curProxy?.killed_by || "",
      now,
    });
    recordAudit(db, opts.actor || "human", "EXT_BOT_UPDATED", id, {
      enabled: Boolean(nextEnabled),
      allowedScopes: nextScopes,
      includeGlobal: Boolean(nextIncludeGlobal),
      allowedCapabilities: nextCaps,
    });
  });

  return getExternalBot(db, id);
}

/**
 * Permanently revoke an external bot token, halt its proxy bot row, and cancel active countdowns.
 */
export function revokeExternalBot(db, id, { actor = "human", broker = null } = {}) {
  const existing = db.prepare(`SELECT id, revoked_at FROM external_bots WHERE id = ?`).get(id);
  if (!existing) throw httpError(404, `External bot not found: ${id}`);
  const now = new Date().toISOString();

  runInTx(db, () => {
    db.prepare(`UPDATE external_bots SET enabled = 0, revoked_at = COALESCE(revoked_at, ?), updated_at = ? WHERE id = ?`).run(
      now,
      now,
      id,
    );
    db.prepare(`UPDATE bots SET enabled = 0, killed = 1, killed_by = 'revoked', updated_at = ? WHERE id = ?`).run(
      now,
      `ext-${id}`,
    );
    recordAudit(db, actor, "EXT_BOT_REVOKED", id, {});
  });

  if (broker && typeof broker.cancelBotTimers === "function") {
    broker.cancelBotTimers(`ext-${id}`);
  }
  return getExternalBot(db, id);
}

/**
 * Authenticate an incoming `/ext/mcp` Bearer token (`mb_ext_...`) strictly in constant time.
 * Always enforces authentication regardless of `MYBEE_REQUIRE_AUTH`.
 */
export function authenticateExternalBot(db, authHeader, { touch = true, onFirstConnect = null } = {}) {
  const rawToken = extractBearerToken(authHeader);
  if (!rawToken || !rawToken.startsWith("mb_ext_") || rawToken.length < 24) {
    return null;
  }
  const digest = sha256Hex(rawToken);
  const row = db.prepare(`SELECT * FROM external_bots WHERE token_hash = ?`).get(digest);
  if (!row || !timingSafeEqualStr(digest, row.token_hash)) {
    return null;
  }
  if (row.enabled !== 1 || row.revoked_at) {
    return null;
  }

  const wasFirstConnect = !row.last_seen_at;
  if (touch) {
    const nowMs = Date.now();
    const lastTouch = _lastSeenTouchMs.get(row.id) || 0;
    if (wasFirstConnect || nowMs - lastTouch >= 30_000) {
      const nowIso = new Date(nowMs).toISOString();
      try {
        db.prepare(`UPDATE external_bots SET last_seen_at = ? WHERE id = ?`).run(nowIso, row.id);
        _lastSeenTouchMs.set(row.id, nowMs);
        row.last_seen_at = nowIso;
      } catch {
        // tolerate transient write busy without failing read auth
      }
    }
  }

  const bot = hydrateExternalBot(db, row, localDayStartIso());
  if (wasFirstConnect && typeof onFirstConnect === "function") {
    try {
      onFirstConnect(bot);
    } catch {
      // ignore event listener errors
    }
  }
  return bot;
}

/**
 * Per-bot sliding 60-second request burst limiter (counts individual JSON-RPC batch items).
 * @param {string} botId
 * @param {number} [cost]
 * @param {number} [limitPerMin]
 * @returns {{ allowed: boolean, retryAfterSec: number }}
 */
export function consumeExternalBotRateLimit(botId, cost = 1, limitPerMin = 30) {
  const now = Date.now();
  const windowStart = now - 60_000;
  const events = (_rateBuckets.get(botId) || []).filter((ts) => ts > windowStart);
  if (cost > limitPerMin) {
    _rateBuckets.set(botId, events);
    return { allowed: false, retryAfterSec: 60 };
  }
  if (events.length + cost > limitPerMin) {
    const needToExpire = events.length + cost - limitPerMin;
    const targetTs = events[Math.min(events.length - 1, Math.max(0, needToExpire - 1))] || now;
    const retryAfterSec = Math.max(1, Math.ceil((targetTs + 60_000 - now) / 1000));
    _rateBuckets.set(botId, events);
    return { allowed: false, retryAfterSec };
  }
  for (let i = 0; i < cost; i += 1) events.push(now);
  _rateBuckets.set(botId, events);
  return { allowed: true, retryAfterSec: 0 };
}

/**
 * Handle `/ext/mcp` JSON-RPC 2.0 (single or MCP 2025-03-26 batch) for an authenticated External Cloud Bot.
 */
export async function handleExternalHubMcp(payload, ctx) {
  return dispatchJsonRpcWithBatch(payload, (rpc) => handleSingleExternalRpc(rpc, ctx), {
    protocolVersion: ctx?.protocolVersion,
  });
}

async function handleSingleExternalRpc(rpc, { extBot, db, broker, gma, vault, registry, onEvent, authHeader = "" }) {
  const common = dispatchMcpCommon(rpc, { name: "mybee-external-hub", version: "0.3.1" });
  if (common.handled) return common.response;
  const { id, method, params } = common;

  if (method === "tools/list") {
    const allowedSet = new Set(extBot.allowedTools || []);
    const tools = buildExternalToolDefinitions(extBot, registry).filter((t) => allowedSet.has(t.name));
    return { jsonrpc: "2.0", id, result: { tools } };
  }

  if (method === "tools/call") {
    try {
      const toolName = String(params?.name || "");
      const args = params?.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? params.arguments : {};

      // Re-verify live external bot credentials and permissions at call time (closes stale client tool-list caching)
      const liveBot = authHeader ? authenticateExternalBot(db, authHeader, { touch: false }) : getExternalBot(db, extBot.id);
      if (!liveBot || !liveBot.enabled || liveBot.revokedAt) {
        throw httpError(403, `External bot '${extBot.id}' is disabled or revoked.`);
      }
      if (!liveBot.allowedTools.includes(toolName)) {
        throw httpError(403, `Tool '${toolName}' is not enabled for external bot '${liveBot.id}'.`);
      }

      const globalKilled = isGlobalKillActive(db);
      const proxyKilled = db.prepare(`SELECT killed FROM bots WHERE id = ?`).get(`ext-${liveBot.id}`)?.killed === 1;
      const halted = globalKilled || proxyKilled;

      // During Kill Switch: allow ONLY hub_status; block reads (principle exfil) and proposals/writes
      if (halted && toolName !== "hub_status") {
        throw httpError(409, "MyBee kill switch is active; external hub reads and proposals are halted.");
      }

      let result;
      if (toolName === "hub_status") {
        result = handleHubStatus(db, liveBot, halted, globalKilled);
      } else if (toolName === "hub_recall_principles") {
        result = await handleHubRecallPrinciples(db, gma, vault, liveBot, args, authHeader);
      } else if (toolName === "hub_propose_action") {
        result = handleHubProposeAction(broker, liveBot, args);
      } else if (toolName === "hub_add_briefing") {
        result = handleHubAddBriefing(db, vault, liveBot, args, onEvent);
      } else if (toolName === "hub_propose_memory") {
        result = handleHubProposeMemory(gma, vault, liveBot, args, onEvent);
      } else {
        throw httpError(404, `Unknown external hub tool: ${toolName}`);
      }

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

function handleHubStatus(db, extBot, halted, globalKilled) {
  const dayStart = localDayStartIso();
  const pendingTicketsCount =
    db
      .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE external_bot_id = ? AND status IN ('pending', 'countdown', 'executing')`)
      .get(extBot.id)?.cnt || 0;
  const todayProposals =
    db.prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE external_bot_id = ? AND created_at >= ?`).get(extBot.id, dayStart)
      ?.cnt || 0;
  const todayBriefingsCount =
    db
      .prepare(`SELECT COUNT(*) AS cnt FROM digest_items WHERE bot_id = ? AND created_at >= ?`)
      .get(`ext-${extBot.id}`, dayStart)?.cnt || 0;

  return {
    id: extBot.id,
    name: extBot.name,
    label: extBot.label,
    halted,
    globalKilled,
    todayProposals,
    dailyProposalCap: extBot.dailyProposalCap,
    pendingTicketsCount,
    todayBriefingsCount,
    allowedCapabilities: extBot.allowedCapabilities,
    allowedScopes: extBot.allowedScopes,
    includeGlobal: extBot.includeGlobal,
  };
}

async function handleHubRecallPrinciples(db, gma, vault, extBot, args, authHeader = "") {
  const topK = Math.max(1, Math.min(12, Math.floor(Number(args.limit || 8) || 8)));
  const rawQuery = String(args.query || "");
  const redactedQuery = vault?.redactSearchQuery
    ? String(vault.redactSearchQuery(rawQuery))
    : vault
      ? String(vault.redactOutput(rawQuery))
      : rawQuery;
  const query = sanitizeLine(redactedQuery, 300);
  const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();

  const recall = await gma.recallContext({
    scope: extBot.allowedScopes[0] || `ext:${extBot.id}`,
    query,
    topK,
    hops: 1,
    includeRemote: Boolean(extBot.includeGlobal),
    includeCandidates: false,
    strictScopes: extBot.allowedScopes,
    includeGlobal: extBot.includeGlobal,
  });

  // Re-verify live token & permissions AFTER async remote recall to close rotation/revocation race window
  const latestBot = authHeader ? authenticateExternalBot(db, authHeader, { touch: false }) : getExternalBot(db, extBot.id);
  if (!latestBot || !latestBot.enabled || latestBot.revokedAt) {
    throw httpError(401, `External bot '${extBot.id}' credentials rotated, disabled, or revoked.`);
  }
  if (!latestBot.allowedTools.includes("hub_recall_principles")) {
    throw httpError(403, `Tool 'hub_recall_principles' is not enabled for external bot '${latestBot.id}'.`);
  }
  const liveGlobalKill = isGlobalKillActive(db);
  const liveProxyKill = db.prepare(`SELECT killed FROM bots WHERE id = ?`).get(`ext-${latestBot.id}`)?.killed === 1;
  if (liveGlobalKill || liveProxyKill) {
    throw httpError(409, "MyBee kill switch is active; external hub reads and proposals are halted.");
  }

  const allowedSet = new Set([
    ...latestBot.allowedScopes,
    ...(latestBot.includeGlobal ? ["global"] : []),
  ]);
  const filteredItems = (recall.items || []).filter((m) => {
    if (!allowedSet.has(m.scope)) return false;
    if (!latestBot.includeGlobal && m.origin && m.origin !== "local") return false;
    return true;
  });
  const allowedIds = new Set(filteredItems.map((m) => m.id));
  const filteredConflicts = (recall.conflicts || []).filter(
    (c) => (!c.aId || allowedIds.has(c.aId)) && (!c.bId || allowedIds.has(c.bId)),
  );

  const decisionRows = db
    .prepare(
      `SELECT id, capability, title, summary, display_title, display_summary, status, decision_reason, decided_at, created_at
       FROM action_tickets
       WHERE external_bot_id = ? AND status IN ('executed', 'rejected', 'failed', 'outcome_unknown') AND COALESCE(decided_at, created_at) >= ?
       ORDER BY COALESCE(decided_at, created_at) DESC
       LIMIT 10`,
    )
    .all(latestBot.id, since24h);

  const recentDecisions = decisionRows.map((d) => ({
    ticketId: d.id,
    capability: d.capability,
    title:
      d.display_title !== null && d.display_title !== undefined
        ? d.display_title
        : d.title
          ? "[REDACTED_LEGACY_UNVERIFIED]"
          : "",
    summary:
      d.display_summary !== null && d.display_summary !== undefined
        ? d.display_summary
        : d.summary
          ? "[REDACTED_LEGACY_UNVERIFIED]"
          : "",
    status: d.status,
    decisionReason: d.decision_reason || "",
    decidedAt: d.decided_at || d.created_at,
  }));

  const rawMapped = filteredItems.map((m) => ({
    id: m.id,
    kind: m.kind,
    scope: m.scope,
    condition: m.condition || "",
    text: m.text,
    matchReason: m.matchReason || "",
  }));
  const safePrinciples = gma?.redactMemoriesForDisplay ? gma.redactMemoriesForDisplay(rawMapped) : rawMapped;
  const safeConflicts = gma?.redactMemoriesForDisplay
    ? gma.redactMemoriesForDisplay(filteredConflicts)
    : filteredConflicts;

  return vault.redactOutput({
    botId: latestBot.id,
    scopes: latestBot.allowedScopes,
    includeGlobal: latestBot.includeGlobal,
    principles: safePrinciples,
    conflicts: safeConflicts,
    recentDecisions,
  });
}

function handleHubProposeAction(broker, extBot, args) {
  const capability = String(args.capability || "").trim();
  if (!capability) throw httpError(400, "capability is required.");
  const payload = args.payload && typeof args.payload === "object" && !Array.isArray(args.payload) ? args.payload : {};
  const { ticket, deduplicated } = broker.createExternalProposal({
    extBot,
    capability,
    payload,
    title: args.title ? String(args.title) : "",
    summary: args.summary ? String(args.summary) : "",
    requestKey: args.requestKey ? String(args.requestKey) : "",
  });

  const ticketStatus =
    !deduplicated || ticket.status === "pending" ? "PENDING_APPROVAL" : String(ticket.status || "pending").toUpperCase();
  return {
    status: ticketStatus,
    deduplicated,
    ticketId: ticket.id,
    capability: ticket.capability,
    title: ticket.title,
    summary: ticket.summary,
    message: deduplicated
      ? `Deduplicated idempotent request; current ticket status is ${ticketStatus}.`
      : "Action queued cleanly in MyBee Action Inbox for explicit human approval.",
  };
}

function redactBeforeClip(vault, raw) {
  const s = String(raw ?? "");
  if (!s || !vault) return s;
  return String(vault.redactSearchQuery ? vault.redactSearchQuery(s) : vault.redactOutput(s));
}

function handleHubAddBriefing(db, vault, extBot, args, onEvent) {
  const title = sanitizeLine(redactBeforeClip(vault, args.title || ""), 140);
  const summary = redactBeforeClip(vault, args.summary || "").trim().slice(0, 2000);
  if (!title || !summary) {
    throw httpError(400, "title and summary are required.");
  }
  const rawSlot = args.slot === undefined || args.slot === null || args.slot === "" ? "morning" : String(args.slot).trim();
  if (rawSlot !== "morning" && rawSlot !== "evening") {
    throw httpError(400, `Invalid briefing slot '${rawSlot}' (must be 'morning' or 'evening').`);
  }
  const slot = rawSlot;
  const dayStart = localDayStartIso();
  const proxyBotId = `ext-${extBot.id}`;

  let suggestedActionJson = null;
  if (args.suggestedPrompt && typeof args.suggestedPrompt === "string") {
    const cleanPrompt = sanitizeLine(redactBeforeClip(vault, args.suggestedPrompt), 400);
    if (cleanPrompt) {
      suggestedActionJson = JSON.stringify({ label: "MyBee로 실행하기", prompt: cleanPrompt });
    }
  }

  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const runId = crypto.randomUUID();

  runInTx(db, () => {
    const todayCnt =
      db.prepare(`SELECT COUNT(*) AS cnt FROM digest_items WHERE bot_id = ? AND created_at >= ?`).get(proxyBotId, dayStart)?.cnt || 0;
    if (todayCnt >= 20) {
      throw httpError(429, `Daily briefing item cap (20) reached for external bot '${extBot.id}'.`);
    }

    db.prepare(
      `INSERT INTO runs (id, bot_id, source_external_bot_id, trigger_type, dry_run, status, cli_used, started_at, finished_at, summary)
       VALUES (?, ?, ?, ?, 0, 'completed', 'external_mcp', ?, ?, ?)`,
    ).run(runId, proxyBotId, extBot.id, `ext_mcp:${extBot.id}`, now, now, `외부 브리핑 등록: ${title}`);

    db.prepare(
      `INSERT INTO digest_items (id, run_id, bot_id, digest_slot, title, summary_md, source_kind, suggested_action_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'ext_bot', ?, ?)`,
    ).run(id, runId, proxyBotId, slot, title, summary, suggestedActionJson, now);

    recordAudit(db, `ext_bot:${extBot.id}`, "EXT_BOT_BRIEFING_ADDED", id, { title, slot });
  });

  if (typeof onEvent === "function") {
    onEvent("digest.updated", { id, externalBotId: extBot.id, title, slot });
  }
  return { ok: true, digestId: id, slot, title, sourceKind: "ext_bot" };
}

function handleHubProposeMemory(gma, vault, extBot, args, onEvent) {
  const cleanText = sanitizeLine(redactBeforeClip(vault, args.text || ""), 500);
  if (!cleanText) throw httpError(400, "text is required.");

  const requestedScope = String(args.scope || "").trim();
  const fallbackScope = extBot.allowedScopes[0] || `ext:${extBot.id}`;
  let targetScope = requestedScope || fallbackScope;
  if (extBot.allowedScopes.length > 0 && !extBot.allowedScopes.includes(targetScope)) {
    throw httpError(403, `Requested memory scope '${targetScope}' is outside external bot allowedScopes.`);
  }
  const allowedKinds = new Set(["observation", "preference", "rule", "procedure", "question"]);
  const kind = allowedKinds.has(String(args.kind || "").toLowerCase()) ? String(args.kind).toLowerCase() : "observation";
  const condition = sanitizeLine(redactBeforeClip(vault, args.condition || ""), 160);

  const mem = gma.proposeCandidate({
    scope: targetScope,
    kind,
    text: cleanText,
    condition,
    source: `ext_bot:${extBot.id}`,
    actor: `ext_bot:${extBot.id}`,
    originActor: `ext_bot:${extBot.id}`,
    rawText: JSON.stringify({ externalBotId: extBot.id, externalBotName: extBot.name, kind, scope: targetScope }),
    meta: { externalBotId: extBot.id, externalBotLabel: extBot.label },
  });

  if (typeof onEvent === "function") {
    onEvent("memory.updated", mem);
  }
  return {
    ok: true,
    candidateId: mem.id,
    state: mem.state,
    scope: mem.scope,
    originActor: mem.originActor,
    message: "Quarantined as candidate memory until explicitly adopted by human in MyBee.",
  };
}

function buildExternalToolDefinitions(extBot, registry) {
  const capEnum = extBot.allowedCapabilities?.length ? extBot.allowedCapabilities : [];
  const capHint = capEnum.length ? `허용된 능력: ${capEnum.join(", ")}` : "허용된 능력 목록 확인 필요";
  const propSummary = capEnum
    .map((name) => {
      const meta = registry?.get?.(name);
      return meta ? `${name}(필수: ${(meta.schema?.required || []).join(",") || "없음"})` : name;
    })
    .join("; ");

  return [
    {
      name: "hub_status",
      description: "현재 외부 봇 연결 상태, 비상정지 여부, 오늘 제안 건수/한도 조회",
      inputSchema: { type: "object", additionalProperties: false, properties: {} },
    },
    {
      name: "hub_recall_principles",
      description: "허용 범위 내 MyBee GMA 활성 판단 기준·선호·반례 및 최근 24시간 결재 승인/거절 결과 회상",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          query: { type: "string", description: "현재 대화·작업과 관련된 검색어" },
          limit: { type: "integer", description: "최대 조회 건수 (1~12)" },
        },
      },
    },
    {
      name: "hub_propose_action",
      description: `외부 효과 작업(메일, 일정, 앱 인계 등)을 MyBee L2 결재함에 승인 대기로 등록 (직접 실행 금지). ${capHint}. ${propSummary}`,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["capability", "payload"],
        properties: {
          capability: { type: "string", description: capHint },
          payload: { type: "object", description: "해당 capability 스키마에 맞는 인자 객체" },
          title: { type: "string", description: "결재함 카드 제목 (선택)" },
          summary: { type: "string", description: "요약 설명 (선택)" },
          requestKey: { type: "string", description: "재시도 중복 방지용 멱등 키 (선택)" },
        },
      },
    },
    {
      name: "hub_add_briefing",
      description: "MyBee 통합 아침/저녁 브리핑에 요약 항목 등록",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "summary"],
        properties: {
          title: { type: "string", description: "브리핑 제목 (최대 140자)" },
          summary: { type: "string", description: "요약 본문 (최대 2000자)" },
          slot: { type: "string", enum: ["morning", "evening"], description: "브리핑 시간대" },
          suggestedPrompt: { type: "string", description: "사용자가 1탭으로 실행할 후속 지시문 (선택)" },
        },
      },
    },
    {
      name: "hub_propose_memory",
      description: "새로운 선호·기준 후보를 MyBee GMA에 격리(candidate) 제안 — 사람 채택 전까지 활성 규칙으로 미적용",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", description: "제안할 기준 또는 관찰 문장" },
          kind: { type: "string", enum: ["observation", "preference", "rule", "procedure", "question"] },
          condition: { type: "string", description: "적용 조건 (선택)" },
          scope: { type: "string", description: "허용된 스코프 중 하나" },
        },
      },
    },
  ];
}

function hydrateExternalBot(db, row, dayStart) {
  const todayProposals =
    db.prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE external_bot_id = ? AND created_at >= ?`).get(row.id, dayStart)
      ?.cnt || 0;
  const proxyRow = db.prepare(`SELECT killed, killed_by FROM bots WHERE id = ?`).get(`ext-${row.id}`);
  return {
    id: row.id,
    name: row.name,
    label: row.label || "",
    tokenPrefix: row.token_prefix,
    allowedScopes: safeParseJson(row.allowed_scopes_json, []),
    includeGlobal: Boolean(row.include_global),
    allowedTools: safeParseJson(row.allowed_tools_json, []),
    allowedCapabilities: safeParseJson(row.allowed_capabilities_json, []),
    dailyProposalCap: row.daily_proposal_cap || 10,
    todayProposals,
    enabled: Boolean(row.enabled),
    killed: Boolean(proxyRow?.killed),
    killedBy: proxyRow?.killed_by || "",
    revokedAt: row.revoked_at || null,
    lastSeenAt: row.last_seen_at || null,
    connectedOnce: Boolean(row.last_seen_at),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function upsertExternalProxyBotRow(db, { id, name, allowedCapabilities, killed, killedBy, now }) {
  const capLevels = {};
  for (const capName of allowedCapabilities || []) {
    capLevels[capName] = "L2";
  }
  const cfgJson = JSON.stringify({
    externalProxy: true,
    externalBotId: id,
    capabilityLevels: capLevels,
  });
  db.prepare(
    `INSERT INTO bots (
      id, name, role, cli_primary, cli_fallback, schedule, filter_cmd,
      daily_run_cap, max_tool_calls, max_consecutive_errors,
      memory_scope, memory_top_k, output_mode, digest_slot,
      enabled, killed, killed_by, prerequisite, config_json, config_sha256, updated_at
    ) VALUES (?, ?, ?, 'none', 'none', '', '', 1, 1, 3, ?, 6, 'inbox', 'morning', 0, ?, ?, '', ?, '', ?)
    ON CONFLICT(id) DO UPDATE SET
      name = excluded.name,
      config_json = excluded.config_json,
      updated_at = excluded.updated_at`,
  ).run(`ext-${id}`, `[외부봇] ${name}`, `External bot proxy (${id})`, `ext:${id}`, killed ? 1 : 0, killedBy || "", cfgJson, now);
}

function normalizeScopeList(raw, botId) {
  if (!Array.isArray(raw)) return [`ext:${botId}`];
  const out = [...new Set(raw.map((s) => sanitizeLine(s, 80)).filter(Boolean))].slice(0, 12);
  return out.length > 0 ? out : [`ext:${botId}`];
}

function normalizeToolList(raw) {
  if (raw === undefined) return [...DEFAULT_EXT_TOOLS];
  if (!Array.isArray(raw)) {
    throw httpError(400, "allowedTools must be an array of hub tool names.");
  }
  const allowed = new Set(EXT_HUB_TOOLS);
  const out = [];
  for (const item of raw) {
    const t = String(item || "").trim();
    if (!allowed.has(t)) {
      throw httpError(400, `Unknown external hub tool '${t}'.`);
    }
    if (!out.includes(t)) out.push(t);
  }
  return out;
}

function normalizeCapabilityList(raw, registry) {
  const permitted = new Set(listPermittedExternalCapabilities(registry));
  const source = Array.isArray(raw) ? raw : DEFAULT_EXT_CAPABILITIES;
  const out = [];
  for (const item of source) {
    const s = String(item || "").trim();
    if (!s) continue;
    if (!permitted.has(s)) {
      throw httpError(403, `Capability '${s}' is not permitted for External Cloud Bots.`);
    }
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

function normalizeCapInt(val, def, min, max) {
  if (val === undefined || val === null || val === "") return def;
  const n = Math.floor(Number(val));
  if (!Number.isFinite(n)) throw httpError(400, "Invalid dailyProposalCap.");
  return Math.max(min, Math.min(max, n));
}
