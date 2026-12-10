import crypto from "node:crypto";
import { getBot } from "./bot-loader.mjs";
import { canonicalJson, localDayKey, localDayStartIso, sha256Hex, timingSafeEqualStr } from "./config.mjs";
import { recordAudit, runInTx } from "./db.mjs";
import { evaluatePolicy, inferSuggestedCondition, normalizePromoteHours, promoteTrustRule, validatePromoteSpec } from "./policy.mjs";
import { isCapabilityPermittedForExternalBot } from "./external-hub.mjs";
import { analyzeRiskSignals } from "./risk.mjs";
import { CTRL_BIDI_RE, dispatchJsonRpcWithBatch, dispatchMcpCommon, extractBearerToken, httpError, safeParseJson } from "./shared.mjs";
import { validateCapabilityInput } from "./capabilities/index.mjs";

/**
 * Capability Broker & Deterministic Approval Executor.
 * Acts as the sole MCP boundary for background CLIs, enforces L0~L3 policy,
 * prevents prompt injection exfiltration via taint tracking, and executes approved L2
 * tickets deterministically without calling an LLM again.
 */
export class CapabilityBroker {
  /**
   * @param {object} deps
   * @param {import('node:sqlite').DatabaseSync} deps.db
   * @param {object} deps.cfg
   * @param {import('./vault.mjs').BlindVault} deps.vault
   * @param {import('./gma-bridge.mjs').GmaBridge} deps.gma
   * @param {Map<string, object>} deps.registry
   * @param {Function} [deps.onEvent]
   * @param {Function} [deps.onNotifyL2]
   * @param {Function} [deps.onContinueRun]
   * @param {object} [deps.extraCtx]
   */
  constructor({ db, cfg, vault, gma, registry, onEvent, onNotifyL2, onContinueRun, extraCtx = {} }) {
    this.db = db;
    this.cfg = cfg;
    this.vault = vault;
    this.gma = gma;
    this.registry = registry;
    this.onEvent = onEvent || (() => {});
    this.onNotifyL2 = onNotifyL2 || (() => {});
    this.onContinueRun = onContinueRun || null;
    this.extraCtx = extraCtx;

    /** @type {Map<string, { runId: string, bot: object, dryRun: boolean, stepSeq: number, toolCalls: number, maxTools: number, taintedSources: Array<object>, previewActions: Array<object> }>} */
    this.activeSessions = new Map();
    /** @type {Map<string, NodeJS.Timeout>} */
    this.countdownTimers = new Map();
    /** @type {Set<Promise<unknown>>} */
    this._inFlightExecutions = new Set();
  }

  /**
   * Wait briefly for any active L2 ticket executions or post-exec continuations during shutdown.
   * @param {number} [timeoutMs]
   */
  async waitForIdle(timeoutMs = 2000) {
    if (this._inFlightExecutions.size === 0) return;
    let timer = null;
    await Promise.race([
      Promise.allSettled([...this._inFlightExecutions]),
      new Promise((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
        if (typeof timer.unref === "function") timer.unref();
      }),
    ]).finally(() => clearTimeout(timer));
  }

  /**
   * Mint an ephemeral run-scoped Bearer token for `/broker/mcp` (stored keyed only by SHA-256 digest).
   * @param {{ runId: string, bot: object, dryRun?: boolean, recalledMemories?: Array<object> }} params
   * @returns {string}
   */
  openRunSession({ runId, bot, dryRun = false, recalledMemories = [] }) {
    const token = crypto.randomBytes(24).toString("hex");
    const tokenDigest = sha256Hex(token);
    this.activeSessions.set(tokenDigest, {
      tokenDigest,
      runId,
      bot,
      dryRun: Boolean(dryRun),
      halted: false,
      stepSeq: 0,
      toolCalls: 0,
      maxTools: Math.max(1, bot.maxToolCalls || 8),
      taintedSources: [],
      recalledMemories: compactMemoryRefs(recalledMemories),
      previewActions: [],
    });
    return token;
  }

  /**
   * Merge newly recalled memories (from mid-turn `memory.recall`) into the session,
   * persist them on `runs.recalled_memory_ids_json`, and record usage attribution.
   * @param {object} sess
   * @param {Array<object>} items
   */
  recordRecalledMemories(sess, items) {
    if (!sess || !Array.isArray(items) || items.length === 0) return;
    const seen = new Set(sess.recalledMemories.map((m) => m.id));
    const newlyAdded = [];
    for (const item of items) {
      if (!item?.id || seen.has(item.id)) continue;
      seen.add(item.id);
      newlyAdded.push(item);
    }
    if (newlyAdded.length === 0) return;
    sess.recalledMemories = [...sess.recalledMemories, ...compactMemoryRefs(newlyAdded)].slice(0, 20);
    this.db
      .prepare(`UPDATE runs SET recalled_memory_ids_json = ? WHERE id = ?`)
      .run(JSON.stringify(sess.recalledMemories), sess.runId);
    this.gma.recordUsage(newlyAdded, { runId: sess.runId, botId: sess.bot?.id || "" });
  }

  /**
   * Lookup active session by raw ephemeral token (hashes before map access).
   * @param {string} token
   */
  getSessionByToken(token) {
    if (!token || typeof token !== "string") return null;
    return this.activeSessions.get(sha256Hex(token)) || null;
  }

  /**
   * Close an ephemeral run session and return collected telemetry/dry-run preview.
   * @param {string} token
   */
  closeRunSession(token) {
    if (!token) return null;
    const digest = sha256Hex(token);
    const sess = this.activeSessions.get(digest);
    this.activeSessions.delete(digest);
    return sess || null;
  }

  /**
   * Revoke all active broker sessions belonging to a killed bot.
   * @param {string} botId
   */
  revokeBotSessions(botId) {
    for (const [digest, sess] of this.activeSessions.entries()) {
      if (sess.bot?.id === botId) {
        sess.halted = true;
        this.activeSessions.delete(digest);
      }
    }
  }

  /**
   * Cancel any active L2 countdown timers for a killed bot, moving tickets safely back to pending.
   * @param {string} botId
   */
  cancelBotTimers(botId) {
    const rows = this.db.prepare(`SELECT id FROM action_tickets WHERE bot_id = ? AND status = 'countdown'`).all(botId);
    for (const r of rows) {
      try {
        this.cancelCountdown(r.id);
      } catch {
        // ignore concurrent transition
      }
    }
  }

  /**
   * Recover persisted countdown timers and interrupted executions after a daemon restart.
   */
  recoverPendingState() {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const timersToSchedule = [];

    runInTx(this.db, () => {
      // 1. Interrupted mid-flight L2 executions must NOT be blindly re-executed
      const inflight = this.db.prepare(`SELECT id, run_id, bot_id, capability FROM action_tickets WHERE status = 'executing'`).all();
      for (const t of inflight) {
        this.db
          .prepare(`UPDATE action_tickets SET status = 'outcome_unknown', execution_result_json = ? WHERE id = ? AND status = 'executing'`)
          .run(JSON.stringify({ error: "Server restarted while action was executing; verify state manually." }), t.id);
        this.db
          .prepare(`UPDATE runs SET status = 'failed', finished_at = ?, error = 'Execution interrupted by restart' WHERE id = ? AND status IN ('running', 'waiting_approval')`)
          .run(nowIso, t.run_id);
        recordAudit(this.db, "system", "EXECUTION_INTERRUPTED_ON_CRASH", t.id, { capability: t.capability });
      }

      // 2. Active countdown timers: resume if future deadline remains, else return safely to pending
      const countdowns = this.db
        .prepare(`SELECT id, version, countdown_until, decided_by, pending_promote_json, pending_promote_hours, pending_note FROM action_tickets WHERE status = 'countdown'`)
        .all();
      for (const c of countdowns) {
        const targetMs = c.countdown_until ? new Date(c.countdown_until).getTime() : 0;
        const remaining = targetMs - nowMs;
        if (Number.isFinite(remaining) && remaining > 0) {
          timersToSchedule.push({ c, remaining });
        } else {
          this.db
            .prepare(`UPDATE action_tickets SET status = 'pending', countdown_until = NULL, pending_promote_json = NULL, pending_promote_hours = NULL, pending_note = '', version = version + 1 WHERE id = ? AND status = 'countdown'`)
            .run(c.id);
          recordAudit(this.db, "system", "COUNTDOWN_INTERRUPTED_REQUEUED", c.id, {});
        }
      }

      // 3. Orphaned 'running' runs from crashed daemon
      this.db
        .prepare(`UPDATE runs SET status = 'failed', finished_at = ?, error = 'Interrupted by server restart' WHERE status = 'running'`)
        .run(nowIso);

      // 4. Interrupted mid-flight L1 undo transitions stuck in 'reverting': mark unknown to prevent double-undo
      const stuckUndos = this.db
        .prepare(`SELECT id, capability FROM undo_log WHERE reverted_at = 'reverting'`)
        .all();
      for (const u of stuckUndos) {
        this.db
          .prepare(`UPDATE undo_log SET reverted_at = 'revert_unknown', revert_result = ? WHERE id = ? AND reverted_at = 'reverting'`)
          .run("Server restarted during undo; verify state manually.", u.id);
        recordAudit(this.db, "system", "UNDO_INTERRUPTED_ON_CRASH", u.id, { capability: u.capability });
      }
    });

    for (const { c, remaining } of timersToSchedule) {
      const promoteCondition = c.pending_promote_json ? safeParseJson(c.pending_promote_json, undefined) : undefined;
      const promoteHours = Number.isInteger(c.pending_promote_hours) ? c.pending_promote_hours : undefined;
      const timer = setTimeout(() => {
        this.countdownTimers.delete(c.id);
        this.finalizeTicketExecution(c.id, {
          promoteCondition,
          promoteHours,
          note: c.pending_note || "",
          actor: c.decided_by || "human",
          expectedStatus: "countdown",
          expectedVersion: c.version,
        }).catch(() => {});
      }, remaining);
      this.countdownTimers.set(c.id, timer);
    }
  }

  /**
   * Record external/pre-filter untrusted context directly into a session's taint trail.
   * @param {object} sess
   * @param {string} sourceName
   * @param {string} text
   */
  recordUntrustedContext(sess, sourceName, text) {
    if (!sess || !text) return;
    const excerpt = String(this.vault.redactOutput(String(text))).slice(0, 16384);
    sess.taintedSources.push({ capability: sourceName, untrusted: true, excerpt });
    this.db.prepare(`UPDATE runs SET tainted_sources_json = ? WHERE id = ?`).run(JSON.stringify(sess.taintedSources), sess.runId);
  }

  /**
   * Authenticate an incoming `/broker/mcp` Bearer header using constant-time SHA-256 digest lookup.
   * @param {string} authHeader
   */
  authenticateRunToken(authHeader) {
    const supplied = extractBearerToken(authHeader);
    if (!supplied) return null;
    const digest = sha256Hex(supplied);
    const sess = this.activeSessions.get(digest);
    if (sess && timingSafeEqualStr(digest, sess.tokenDigest)) {
      return { token: supplied, sess };
    }
    return null;
  }

  /**
   * Handle MCP JSON-RPC requests on `/broker/mcp` for a bound CLI run session.
   * Returns null for JSON-RPC notifications (no `id` field) so callers emit HTTP 202.
   * @param {object} sess
   * @param {object} rpc
   * @returns {Promise<object | null>}
   */
  async handleMcpRequest(sess, payload, opts = {}) {
    return dispatchJsonRpcWithBatch(payload, (rpc) => this._handleSingleMcpRequest(sess, rpc), {
      protocolVersion: opts?.protocolVersion,
    });
  }

  async _handleSingleMcpRequest(sess, rpc) {
    const common = dispatchMcpCommon(rpc, { name: "mybee-broker", version: "0.2.0" });
    if (common.handled) return common.response;
    const { id, method, params } = common;
    if (method === "tools/list") {
      const capLevels = sess.bot.config?.capabilityLevels || {};
      const allowedCaps = Object.keys(capLevels);
      const list = [];
      if (allowedCaps.length > 0) {
        for (const cap of this.registry.values()) {
          if (!Object.hasOwn(capLevels, cap.name)) continue;
          if (cap.defaultLevel === "L3" || cap.hardLocked || capLevels[cap.name] === "L3") continue;
          list.push({
            name: cap.name,
            description: `${cap.title} [기본정책 ${cap.defaultLevel}]`,
            inputSchema: {
              type: "object",
              properties: cap.schema?.properties || {},
              required: cap.schema?.required || [],
              additionalProperties: false,
            },
          });
        }
      }
      return { jsonrpc: "2.0", id, result: { tools: list } };
    }
    if (method === "tools/call") {
      try {
        const out = await this.invokeCapability(sess, params.name, params.arguments || {});
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(this.vault.redactOutput(out)) }],
          },
        };
      } catch (err) {
        const safeErr = this.vault.redactOutput(err?.message || String(err));
        return {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: String(safeErr) }],
          },
        };
      }
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
  }

  /**
   * Core capability invocation enforcing kill switch, halt-on-L2, fail-closed allowlist, tool limits, L0~L3 policy, Dry-Run, taint, and Undo capture.
   * @param {object} sess
   * @param {string} capName
   * @param {object} rawArgs
   */
  async invokeCapability(sess, capName, rawArgs) {
    if (sess.halted) {
      throw new Error("Turn is paused pending L2 human approval in Action Inbox. End this turn now.");
    }
    const botLive = this.db.prepare(`SELECT killed FROM bots WHERE id = ?`).get(sess.bot.id);
    if (botLive?.killed) {
      sess.halted = true;
      throw new Error(`Bot '${sess.bot.id}' is halted by kill switch.`);
    }
    const freshBot = getBot(this.db, sess.bot.id);
    if (freshBot) {
      sess.bot = freshBot;
    }
    if (sess.toolCalls >= sess.maxTools) {
      throw new Error(`Run tool-call cap (${sess.maxTools}) reached; stopping to prevent runaway loop.`);
    }
    sess.toolCalls += 1;

    const cap = this.registry.get(capName);
    if (!cap) {
      throw new Error(`Unknown capability: ${capName}`);
    }
    const botCapLevels = sess.bot.config?.capabilityLevels || {};
    if (Object.keys(botCapLevels).length === 0 || !Object.hasOwn(botCapLevels, capName)) {
      throw new Error(`Capability '${capName}' is not granted to bot '${sess.bot.id}'.`);
    }
    this._assertConnectorFreshness(cap);

    const input = validateCapabilityInput(cap, rawArgs);
    const stepId = crypto.randomUUID();
    const seq = ++sess.stepSeq;
    const now = new Date().toISOString();

    const budgetState = this._getTodayBudget(sess.bot.id, sess.bot.dailyRunCap);
    const riskSignals = analyzeRiskSignals({
      db: this.db,
      botId: sess.bot.id,
      bot: sess.bot,
      cfg: this.cfg,
      capabilityMeta: cap,
      rawPayload: input,
      taintedSources: sess.taintedSources,
      budgetState,
    });

    const policy = evaluatePolicy({
      db: this.db,
      bot: sess.bot,
      capabilityMeta: cap,
      payload: input,
      riskSignals,
      taintedSources: sess.taintedSources,
    });

    // L3 Hard Block
    if (policy.level === "L3") {
      this._recordStep(stepId, sess.runId, seq, capName, "L3", "blocked", input, { reason: policy.reason }, false, now);
      recordAudit(this.db, `bot:${sess.bot.id}`, "L3_BLOCKED", capName, { runId: sess.runId });
      throw new Error(`Action permanently blocked by L3 policy: ${capName}`);
    }

    // L2 Human Approval Gate (also simulated cleanly in Dry-Run)
    if (policy.level === "L2") {
      if (sess.dryRun) {
        const preview = this.vault.redactOutput({
          wouldCreateTicket: true,
          capability: capName,
          title: cap.title,
          level: "L2",
          rawPayload: input,
          riskSignals,
        });
        sess.previewActions.push(preview);
        this._recordStep(stepId, sess.runId, seq, capName, "L2", "dry_run_ticket", input, preview, false, now);
        return { status: "DRY_RUN_PENDING_APPROVAL", preview };
      }

      const ticket = runInTx(this.db, () => {
        const created = this._createTicket({
          runId: sess.runId,
          botId: sess.bot.id,
          capability: capName,
          title: cap.title,
          summary: buildTicketSummary(cap, input),
          rawPayload: input,
          connectorSha256: cap.connectorSha256 || "",
          riskSignals,
          evidenceRefs: sess.taintedSources.slice(-4),
          recalledMemories: sess.recalledMemories,
        });
        this._recordStep(stepId, sess.runId, seq, capName, "L2", "waiting_approval", input, { ticketId: created.id }, false, now);
        this.db.prepare(`UPDATE runs SET status = 'waiting_approval' WHERE id = ?`).run(sess.runId);
        recordAudit(this.db, `bot:${sess.bot.id}`, "L2_TICKET_CREATED", created.id, { capability: capName });
        return created;
      });
      sess.halted = true;
      this.onEvent("ticket.created", ticket);
      Promise.resolve(this.onNotifyL2(ticket))
        .then((nRes) => {
          if (nRes && nRes.error) recordAudit(this.db, "system", "L2_NOTIFY_FAILED", ticket.id, { error: nRes.error });
        })
        .catch(() => {});
      return {
        status: "PENDING_APPROVAL",
        ticketId: ticket.id,
        message: "Execution paused for human approval in Action Inbox. End this turn now.",
      };
    }

    // Dry-Run for L1 writes: do NOT mutate workspace, just preview
    if (sess.dryRun && policy.level === "L1") {
      const preview = this.vault.redactOutput({
        wouldExecuteAuto: true,
        capability: capName,
        title: cap.title,
        level: "L1",
        rawPayload: input,
      });
      sess.previewActions.push(preview);
      this._recordStep(stepId, sess.runId, seq, capName, "L1", "dry_run_l1", input, preview, false, now);
      return { status: "DRY_RUN_L1_AUTO", preview };
    }

    // Execute L0 or L1 directly
    const execCtx = this._buildExecCtx(sess.runId, sess.bot.id, sess);
    const result = await cap.execute(input, execCtx);
    const isTainted = Boolean(cap.untrustedOutput);
    if (isTainted) {
      const taintText = String(result?.taintExcerpt || JSON.stringify(result?.data || ""));
      this.recordUntrustedContext(sess, capName, taintText);
    }

    const safeSummary = String(this.vault.redactOutput(result?.summary || cap.title));
    let undoId = null;
    if (policy.level === "L1" && typeof cap.undo === "function" && result?.undoBefore !== undefined) {
      undoId = crypto.randomUUID();
      this.db
        .prepare(
          `INSERT INTO undo_log (id, run_id, bot_id, capability, summary, before_state_json, after_state_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          undoId,
          sess.runId,
          sess.bot.id,
          capName,
          safeSummary,
          JSON.stringify(result.undoBefore),
          JSON.stringify(result.undoAfter || {}),
          now,
        );
    }

    const safeData = this.vault.redactOutput(result?.data || {});
    this._recordStep(stepId, sess.runId, seq, capName, policy.level, "completed", input, { ...safeData, undoId }, isTainted, now);
    this.onEvent("step.completed", {
      runId: sess.runId,
      botId: sess.bot.id,
      capability: capName,
      level: policy.level,
      summary: safeSummary,
      undoId,
    });
    return { status: "EXECUTED", level: policy.level, undoId, summary: safeSummary, data: safeData };
  }

  /**
   * Approve an L2 ticket (with optional inline edited payload and trust promotion).
   * Starts a recoverable countdown (`delayMs`) before atomic deterministic execution.
   *
   * @param {string} ticketId
   * @param {{ editedPayload?: object, delayMs?: number, promoteCondition?: object, actor?: string, note?: string }} [opts]
   */
  async approveTicket(ticketId, opts = {}) {
    const row = this.db.prepare(`SELECT * FROM action_tickets WHERE id = ?`).get(ticketId);
    if (!row) throw httpError(404, `Ticket not found: ${ticketId}`);
    if (row.status !== "pending") {
      throw httpError(409, `Ticket ${ticketId} cannot be approved from status '${row.status}'`);
    }
    if (opts.expectedVersion !== undefined && row.version !== Number(opts.expectedVersion)) {
      throw httpError(409, "Ticket was modified concurrently; refresh before approving.");
    }
    const botLive = this.db.prepare(`SELECT killed FROM bots WHERE id = ?`).get(row.bot_id);
    if (botLive?.killed) {
      throw httpError(409, `Bot '${row.bot_id}' is halted by kill switch; revive bot before approving.`);
    }

    const cap = this.registry.get(row.capability);
    if (!cap || cap.defaultLevel === "L3" || cap.hardLocked) {
      throw httpError(403, `Capability not permitted: ${row.capability}`);
    }
    if (row.external_bot_id) {
      if (opts.promoteCondition) {
        throw httpError(400, "External bot tickets cannot be promoted to automatic L1 rules.");
      }
      this._assertExternalBotPermitsTicket(row, cap);
    }
    this._assertConnectorFreshness(cap, row.connector_sha256 || "");
    const botNowPre = getBot(this.db, row.bot_id);
    const botLevelPre = botNowPre?.config?.capabilityLevels?.[row.capability];
    if (!botLevelPre || botLevelPre === "L3") {
      throw httpError(403, `Capability '${row.capability}' is blocked (L3/unlisted) for bot '${row.bot_id}'.`);
    }

    const rawPayload = JSON.parse(row.raw_payload_json);
    if (row.payload_hash && sha256Hex(canonicalJson(rawPayload)) !== row.payload_hash) {
      throw httpError(409, "Ticket payload integrity verification failed.");
    }

    const candidatePayload = opts.editedPayload && typeof opts.editedPayload === "object"
      ? opts.editedPayload
      : rawPayload;
    const validatedPayload = validateCapabilityInput(cap, candidatePayload);

    let updatedRiskJson = row.risk_signals_json;
    if (opts.editedPayload) {
      const evidence = safeParseJson(row.evidence_refs_json, []);
      const newSignals = analyzeRiskSignals({
        db: this.db,
        botId: row.bot_id,
        cfg: this.cfg,
        capabilityMeta: cap,
        rawPayload: validatedPayload,
        taintedSources: evidence,
      });
      updatedRiskJson = JSON.stringify(newSignals);
    }

    let delayMs = this.cfg.countdownMs;
    if (opts.delayMs !== undefined) {
      const n = Number(opts.delayMs);
      if (!Number.isFinite(n) || n < 0 || n > 60000) {
        throw httpError(400, `Invalid delayMs (must be 0..60000): ${opts.delayMs}`);
      }
      delayMs = Math.floor(n);
    }
    const actor = opts.actor || "human";
    const parsedHours = normalizePromoteHours(opts.promoteHours);
    const promoteHours = parsedHours !== undefined ? parsedHours : null;
    if (opts.promoteCondition) {
      validatePromoteSpec(this.db, {
        botId: row.bot_id,
        capability: row.capability,
        condition: opts.promoteCondition,
        ticketId,
        payloadOverride: validatedPayload,
        capabilityMeta: cap,
        expiresInHours: promoteHours ?? undefined,
      });
    }

    if (delayMs > 0) {
      const countdownUntil = new Date(Date.now() + delayMs).toISOString();
      const pendingPromJson = opts.promoteCondition ? JSON.stringify(opts.promoteCondition) : null;
      const pendingNote = String(this.vault.redactOutput(String(opts.note || ""))).slice(0, 500);
      const upd = this.db
        .prepare(
          `UPDATE action_tickets
           SET status = 'countdown', edited_payload_json = ?, risk_signals_json = ?, countdown_until = ?,
               decided_by = ?, pending_promote_json = ?, pending_promote_hours = ?, pending_note = ?, version = version + 1
           WHERE id = ? AND status = 'pending' AND version = ?`,
        )
        .run(
          opts.editedPayload ? JSON.stringify(validatedPayload) : row.edited_payload_json,
          updatedRiskJson,
          countdownUntil,
          actor,
          pendingPromJson,
          promoteHours,
          pendingNote,
          ticketId,
          row.version,
        );
      if (upd.changes === 0) throw httpError(409, "Concurrent state update prevented approval countdown.");

      const timer = setTimeout(() => {
        this.countdownTimers.delete(ticketId);
        this.finalizeTicketExecution(ticketId, {
          promoteCondition: opts.promoteCondition,
          promoteHours: promoteHours ?? undefined,
          note: opts.note,
          actor,
          expectedStatus: "countdown",
          expectedVersion: row.version + 1,
        }).catch(() => {});
      }, delayMs);
      this.countdownTimers.set(ticketId, timer);

      const updated = this.getTicket(ticketId);
      this.onEvent("ticket.countdown", updated);
      return updated;
    }

    if (opts.editedPayload) {
      const updEdit = this.db
        .prepare(
          `UPDATE action_tickets
           SET edited_payload_json = ?, risk_signals_json = ?, decided_by = ?, version = version + 1
           WHERE id = ? AND status = 'pending' AND version = ?`,
        )
        .run(JSON.stringify(validatedPayload), updatedRiskJson, actor, ticketId, row.version);
      if (updEdit.changes === 0) {
        throw httpError(409, "Concurrent state update prevented approval.");
      }
    }
    return this.finalizeTicketExecution(ticketId, {
      promoteCondition: opts.promoteCondition,
      promoteHours: promoteHours ?? undefined,
      note: opts.note,
      actor,
      expectedStatus: "pending",
      expectedVersion: opts.editedPayload ? row.version + 1 : row.version,
    });
  }

  /**
   * Cancel an active 5-second approval countdown cleanly via CAS, returning the ticket to `pending`.
   * @param {string} ticketId
   */
  cancelCountdown(ticketId) {
    const timer = this.countdownTimers.get(ticketId);
    if (timer) {
      clearTimeout(timer);
      this.countdownTimers.delete(ticketId);
    }
    const row = this.db.prepare(`SELECT status FROM action_tickets WHERE id = ?`).get(ticketId);
    if (!row) throw httpError(404, `Ticket not found: ${ticketId}`);
    const upd = this.db
      .prepare(
        `UPDATE action_tickets
         SET status = 'pending', countdown_until = NULL, pending_promote_json = NULL, pending_promote_hours = NULL, pending_note = '', version = version + 1
         WHERE id = ? AND status = 'countdown'`,
      )
      .run(ticketId);
    if (upd.changes === 0) {
      throw httpError(409, `Ticket ${ticketId} is not currently in countdown (status=${row.status}).`);
    }
    const updated = this.getTicket(ticketId);
    recordAudit(this.db, "human", "L2_COUNTDOWN_CANCELLED", ticketId, {});
    this.onEvent("ticket.cancelled_countdown", updated);
    return updated;
  }

  /**
   * Atomically claim (`countdown|pending` -> `executing`) and run approved payload deterministically.
   * @param {string} ticketId
   * @param {{ promoteCondition?: object, promoteHours?: number, note?: string, actor?: string, expectedStatus?: string, expectedVersion?: number }} [opts]
   */
  async finalizeTicketExecution(ticketId, opts = {}) {
    const execPromise = this._finalizeTicketExecutionInner(ticketId, opts);
    this._inFlightExecutions.add(execPromise);
    try {
      return await execPromise;
    } finally {
      this._inFlightExecutions.delete(execPromise);
    }
  }

  async _finalizeTicketExecutionInner(ticketId, opts = {}) {
    const preRow = this.db.prepare(`SELECT bot_id, pending_promote_json, pending_promote_hours, pending_note FROM action_tickets WHERE id = ?`).get(ticketId);
    if (!preRow) throw httpError(404, `Ticket not found: ${ticketId}`);
    const botLive = this.db.prepare(`SELECT killed FROM bots WHERE id = ?`).get(preRow.bot_id);
    if (botLive?.killed) {
      this.cancelBotTimers(preRow.bot_id);
      throw httpError(409, `Execution aborted because bot '${preRow.bot_id}' is killed.`);
    }

    const now = new Date().toISOString();
    const hasExpectedStatus = typeof opts.expectedStatus === "string" && opts.expectedStatus.length > 0;
    const hasExpectedVersion = Number.isInteger(Number(opts.expectedVersion));
    const claimParams = [now, opts.actor || "human", ticketId];
    let claimWhere = `WHERE id = ? AND status IN ('pending', 'countdown')`;
    if (hasExpectedStatus && hasExpectedVersion) {
      claimWhere = `WHERE id = ? AND status = ? AND version = ?`;
      claimParams.push(opts.expectedStatus, Number(opts.expectedVersion));
    } else if (hasExpectedStatus) {
      claimWhere = `WHERE id = ? AND status = ?`;
      claimParams.push(opts.expectedStatus);
    } else if (hasExpectedVersion) {
      claimWhere = `WHERE id = ? AND status IN ('pending', 'countdown') AND version = ?`;
      claimParams.push(Number(opts.expectedVersion));
    }

    const claim = this.db
      .prepare(
        `UPDATE action_tickets
         SET status = 'executing', countdown_until = NULL, pending_promote_json = NULL, pending_promote_hours = NULL, pending_note = '',
             decided_at = ?, decided_by = COALESCE(decided_by, ?), version = version + 1
         ${claimWhere}`,
      )
      .run(...claimParams);

    if (claim.changes === 0) {
      return this.getTicket(ticketId);
    }

    const row = this.db.prepare(`SELECT * FROM action_tickets WHERE id = ?`).get(ticketId);
    const cap = this.registry.get(row.capability);
    const rawPayload = JSON.parse(row.raw_payload_json);
    const finalPayload = row.edited_payload_json ? JSON.parse(row.edited_payload_json) : rawPayload;
    const promoteCond = opts.promoteCondition || (preRow.pending_promote_json ? safeParseJson(preRow.pending_promote_json, undefined) : undefined);
    const promoteHours = opts.promoteHours ?? (Number.isInteger(preRow.pending_promote_hours) ? preRow.pending_promote_hours : undefined);
    const noteText = String(
      this.vault.redactOutput(String(opts.note !== undefined ? opts.note : preRow.pending_note || "")),
    ).slice(0, 500);

    let res;
    try {
      if (row.payload_hash && sha256Hex(canonicalJson(rawPayload)) !== row.payload_hash) {
        throw new Error("Ticket payload hash mismatch; execution refused.");
      }
      if (!cap || cap.defaultLevel === "L3" || cap.hardLocked) {
        throw new Error(`Capability '${row.capability}' is not executable.`);
      }
      if (row.external_bot_id) {
        this._assertExternalBotPermitsTicket(row, cap);
      }
      this._assertConnectorFreshness(cap, row.connector_sha256 || "");
      const botNowExec = getBot(this.db, row.bot_id);
      const botLevelExec = botNowExec?.config?.capabilityLevels?.[row.capability];
      if (!botLevelExec || botLevelExec === "L3") {
        throw httpError(403, `Capability '${row.capability}' is blocked (L3/unlisted) for bot '${row.bot_id}'.`);
      }
      const execCtx = this._buildExecCtx(row.run_id, row.bot_id);
      res = await cap.execute(finalPayload, execCtx);
    } catch (err) {
      const safeErr = String(this.vault.redactOutput(err?.message || String(err)));
      const errOut = { error: safeErr };
      runInTx(this.db, () => {
        this.db
          .prepare(`UPDATE action_tickets SET status = 'failed', execution_result_json = ? WHERE id = ?`)
          .run(JSON.stringify(errOut), ticketId);
        this.db
          .prepare(`UPDATE runs SET status = 'failed', finished_at = ?, error = ? WHERE id = ?`)
          .run(new Date().toISOString(), errOut.error, row.run_id);
        recordAudit(this.db, opts.actor || "human", "L2_TICKET_FAILED", ticketId, errOut);
      });
      const failed = this.getTicket(ticketId);
      this.onEvent("ticket.failed", failed);
      throw safeErr === err?.message ? err : Object.assign(new Error(safeErr), { statusCode: err?.statusCode, code: err?.code });
    }

    let runRow;
    let ticketObj;
    let execOut;
    try {
      const safeData = this.vault.redactOutput(res?.data || {});
      execOut = { summary: String(this.vault.redactOutput(res?.summary || cap.title)), data: safeData };

      runRow = runInTx(this.db, () => {
        this.db
          .prepare(`UPDATE action_tickets SET status = 'executed', execution_result_json = ? WHERE id = ?`)
          .run(JSON.stringify(execOut), ticketId);

        const pendingSibling = this.db
          .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE run_id = ? AND status IN ('pending', 'countdown', 'executing')`)
          .get(row.run_id);
        const rRow = this.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(row.run_id);
        if ((pendingSibling?.cnt || 0) === 0) {
          const safeExecSummary = String(this.vault.redactOutput(execOut.summary || ""));
          this.db
            .prepare(`UPDATE runs SET status = 'completed', finished_at = ?, summary = ? WHERE id = ?`)
            .run(new Date().toISOString(), safeExecSummary, row.run_id);
        }
        recordAudit(this.db, opts.actor || "human", "L2_TICKET_EXECUTED", ticketId, { capability: row.capability });
        return rRow;
      });
      ticketObj = this.getTicket(ticketId);
    } catch (postExecErr) {
      const safeErr = String(this.vault.redactOutput(postExecErr?.message || String(postExecErr))).slice(0, 240);
      try {
        runInTx(this.db, () => {
          this.db
            .prepare(`UPDATE action_tickets SET status = 'outcome_unknown', execution_result_json = ? WHERE id = ? AND status = 'executing'`)
            .run(JSON.stringify({ error: `Executed side-effect succeeded but DB commit failed: ${safeErr}` }), ticketId);
          this.db
            .prepare(`UPDATE runs SET status = 'failed', finished_at = ?, error = ? WHERE id = ? AND status IN ('running', 'waiting_approval')`)
            .run(new Date().toISOString(), safeErr, row.run_id);
        });
        try {
          recordAudit(this.db, opts.actor || "human", "L2_TICKET_OUTCOME_UNKNOWN", ticketId, { error: safeErr });
        } catch {
          // audit redaction error must never roll back outcome_unknown state transition
        }
      } catch {
        // best-effort fallback when DB is unavailable
      }
      throw postExecErr;
    }

    const wasEdited = Boolean(row.edited_payload_json && row.edited_payload_json !== row.raw_payload_json);
    try {
      this.gma.updateRunUsageOutcome(row.run_id, wasEdited ? "edited_approve" : "approved");
      if (wasEdited) {
        this.gma.recordTicketFeedback({
          ticket: ticketObj,
          outcome: "edited_approve",
          reason: noteText,
        });
      }
    } catch (gmaErr) {
      recordAudit(this.db, opts.actor || "human", "GMA_FEEDBACK_FAILED_POST_EXEC", ticketId, {
        error: String(this.vault.redactOutput(gmaErr?.message || String(gmaErr))).slice(0, 240),
      });
    }

    // Optional narrow trust promotion (pre-validated in approveTicket; never overwrite 'executed' if post-exec insert fails)
    if (promoteCond && !row.external_bot_id) {
      try {
        promoteTrustRule(this.db, {
          botId: row.bot_id,
          capability: row.capability,
          condition: promoteCond,
          ticketId,
          capabilityMeta: cap,
          expiresInHours: promoteHours,
        });
      } catch (promErr) {
        recordAudit(this.db, opts.actor || "human", "POLICY_PROMOTION_FAILED_POST_EXEC", ticketId, {
          error: String(this.vault.redactOutput(promErr?.message || String(promErr))).slice(0, 240),
        });
      }
    }

    this.onEvent("ticket.executed", ticketObj);

    if (!row.external_bot_id && runRow?.continue_on_approve_json && this.onContinueRun) {
      const contPromise = Promise.resolve(this.onContinueRun(row.run_id, ticketObj, execOut)).catch(() => {});
      this._inFlightExecutions.add(contPromise);
      contPromise.finally(() => this._inFlightExecutions.delete(contPromise));
    }
    return ticketObj;
  }

  /**
   * Reject an L2 ticket and immediately capture the reason as a GMA counterexample.
   * @param {string} ticketId
   * @param {{ reason?: string, actor?: string }} [opts]
   */
  rejectTicket(ticketId, opts = {}) {
    const now = new Date().toISOString();
    const safeReason = String(this.vault.redactOutput(String(opts.reason || ""))).slice(0, 1000);
    const ticket = runInTx(this.db, () => {
      const existing = this.db.prepare(`SELECT id, status FROM action_tickets WHERE id = ?`).get(ticketId);
      if (!existing) throw httpError(404, `Ticket not found: ${ticketId}`);
      const upd = this.db
        .prepare(
          `UPDATE action_tickets
           SET status = 'rejected', decided_at = ?, decided_by = ?, decision_reason = ?, countdown_until = NULL,
               pending_promote_json = NULL, pending_promote_hours = NULL, pending_note = '', version = version + 1
           WHERE id = ? AND status IN ('pending', 'countdown')`,
        )
        .run(now, opts.actor || "human", safeReason, ticketId);
      if (upd.changes === 0) {
        throw httpError(409, `Ticket ${ticketId} is not pending or in countdown (status=${existing.status}).`);
      }
      const hydrated = this.getTicket(ticketId);
      const safeRejectSummary = String(this.vault.redactOutput(`결재 거절됨: ${safeReason || hydrated.title}`));
      this.db
        .prepare(`UPDATE runs SET status = 'completed', finished_at = ?, summary = ? WHERE id = ? AND status = 'waiting_approval'`)
        .run(now, safeRejectSummary, hydrated.runId);
      return hydrated;
    });

    const timer = this.countdownTimers.get(ticketId);
    if (timer) {
      clearTimeout(timer);
      this.countdownTimers.delete(ticketId);
    }

    let mem = null;
    try {
      this.gma.updateRunUsageOutcome(ticket.runId, "rejected");
      mem = this.gma.recordTicketFeedback({
        ticket,
        outcome: "rejected",
        reason: safeReason,
      });
    } catch (gmaErr) {
      recordAudit(this.db, opts.actor || "human", "GMA_FEEDBACK_FAILED_POST_REJECT", ticketId, {
        error: String(this.vault.redactOutput(gmaErr?.message || String(gmaErr))).slice(0, 240),
      });
    }
    recordAudit(this.db, opts.actor || "human", "L2_TICKET_REJECTED", ticketId, {
      reason: safeReason,
      memoryId: mem?.id || null,
    });
    this.onEvent("ticket.rejected", { ticket, memory: mem });
    return { ticket, memory: mem };
  }

  /**
   * Revert a previously completed L1 action atomically (CAS guard prevents double-undo races).
   * @param {string} undoId
   */
  async revertUndo(undoId) {
    const existing = this.db.prepare(`SELECT * FROM undo_log WHERE id = ?`).get(undoId);
    if (!existing) throw httpError(404, `Undo record not found: ${undoId}`);

    const claim = this.db
      .prepare(`UPDATE undo_log SET reverted_at = 'reverting' WHERE id = ? AND reverted_at IS NULL`)
      .run(undoId);
    if (claim.changes === 0) {
      throw httpError(409, `Undo ${undoId} was already reverted or is currently reverting.`);
    }

    const cap = this.registry.get(existing.capability);
    if (!cap || typeof cap.undo !== "function") {
      this.db.prepare(`UPDATE undo_log SET reverted_at = NULL WHERE id = ? AND reverted_at = 'reverting'`).run(undoId);
      throw httpError(400, `Capability '${existing.capability}' does not support automated Undo.`);
    }
    let rawMsg;
    try {
      const beforeState = JSON.parse(existing.before_state_json);
      const afterState = JSON.parse(existing.after_state_json);
      const execCtx = this._buildExecCtx(existing.run_id, existing.bot_id);
      rawMsg = await cap.undo(beforeState, afterState, execCtx);
    } catch (err) {
      this.db.prepare(`UPDATE undo_log SET reverted_at = NULL WHERE id = ? AND reverted_at = 'reverting'`).run(undoId);
      throw err;
    }

    try {
      const msg = String(this.vault.redactOutput(rawMsg || ""));
      const now = new Date().toISOString();
      runInTx(this.db, () => {
        this.db.prepare(`UPDATE undo_log SET reverted_at = ?, revert_result = ? WHERE id = ?`).run(now, msg, undoId);
        recordAudit(this.db, "human", "L1_REVERTED", undoId, { capability: existing.capability, message: msg });
      });
      this.onEvent("undo.reverted", { id: undoId, message: msg, revertedAt: now });
      return { id: undoId, revertedAt: now, message: msg };
    } catch (postUndoErr) {
      try {
        const safeErr = String(this.vault.redactOutput(postUndoErr?.message || String(postUndoErr))).slice(0, 240);
        this.db
          .prepare(`UPDATE undo_log SET reverted_at = 'revert_unknown', revert_result = ? WHERE id = ? AND reverted_at = 'reverting'`)
          .run(`Undo succeeded but DB update failed: ${safeErr}`, undoId);
      } catch {
        // best-effort fallback
      }
      throw postUndoErr;
    }
  }

  /**
   * Create a quarantined L2 approval ticket submitted by an External Cloud Bot via `/ext/mcp`.
   * Always creates an isolated run (`bot_id = ext-<id>`, `continue_on_approve_json = NULL`),
   * marks taint provenance, enforces daily proposal cap & requestKey idempotency,
   * and NEVER executes L2/L3 directly without human Inbox approval.
   */
  createExternalProposal({ extBot, capability, payload, title = "", summary = "", requestKey = "" }) {
    if (!extBot?.id) throw httpError(400, "External bot context is required.");
    const cap = this.registry.get(capability);
    if (!cap || !isCapabilityPermittedForExternalBot(cap)) {
      throw httpError(403, `Capability '${capability}' cannot be proposed by external bots.`);
    }
    const allowedCaps = Array.isArray(extBot.allowedCapabilities) ? extBot.allowedCapabilities : [];
    if (!allowedCaps.includes(capability)) {
      throw httpError(403, `External bot '${extBot.id}' is not permitted to propose '${capability}'.`);
    }
    this._assertConnectorFreshness(cap);

    const proxyBotId = `ext-${extBot.id}`;
    const proxyBot = getBot(this.db, proxyBotId);
    if (!proxyBot) {
      throw httpError(409, `Proxy bot '${proxyBotId}' is missing.`);
    }
    if (proxyBot.killed) {
      throw httpError(409, `External bot '${extBot.id}' is halted by kill switch.`);
    }
    const proxyLevel = proxyBot.config?.capabilityLevels?.[capability];
    if (!proxyLevel || proxyLevel === "L3") {
      throw httpError(403, `Capability '${capability}' is disabled on proxy bot '${proxyBotId}'.`);
    }

    const validatedPayload = validateCapabilityInput(cap, payload);
    const payloadHash = sha256Hex(canonicalJson(validatedPayload));
    const cleanReqKey = requestKey ? String(requestKey).trim().slice(0, 120) : "";

    let deduplicated = false;
    const ticket = runInTx(this.db, () => {
      const liveExt = this.db.prepare(`SELECT enabled, revoked_at, daily_proposal_cap FROM external_bots WHERE id = ?`).get(extBot.id);
      if (!liveExt || liveExt.enabled !== 1 || liveExt.revoked_at) {
        throw httpError(403, `External bot '${extBot.id}' is disabled or revoked.`);
      }
      const globalKilled = this.db.prepare(`SELECT COUNT(*) AS cnt FROM bots WHERE killed = 1 AND killed_by = 'global'`).get()?.cnt > 0;
      if (globalKilled) {
        throw httpError(409, "Global kill switch is active; proposals halted.");
      }

      if (cleanReqKey) {
        const existing = this.db
          .prepare(`SELECT id, capability, payload_hash FROM action_tickets WHERE external_bot_id = ? AND external_request_key = ?`)
          .get(extBot.id, cleanReqKey);
        if (existing) {
          if (existing.capability === capability && existing.payload_hash === payloadHash) {
            deduplicated = true;
            return this.getTicket(existing.id);
          }
          throw httpError(409, `Conflicting capability or payload for existing requestKey '${cleanReqKey}'.`);
        }
      }

      const dayStart = localDayStartIso();
      const todayCount =
        this.db
          .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE external_bot_id = ? AND created_at >= ?`)
          .get(extBot.id, dayStart)?.cnt || 0;
      const dailyCap = Math.max(1, Number(liveExt.daily_proposal_cap || 10));
      if (todayCount >= dailyCap) {
        throw httpError(429, `Daily proposal cap (${dailyCap}) reached for external bot '${extBot.id}'.`);
      }

      const now = new Date().toISOString();
      const runId = crypto.randomUUID();
      const stepId = crypto.randomUUID();
      const cleanTitle = String(this.vault.redactOutput(String(title || cap.title || capability).trim())).slice(0, 140);
      const fallbackSummary = buildTicketSummary(cap, validatedPayload);
      const cleanSummary = String(this.vault.redactOutput(String(summary || fallbackSummary).trim())).slice(0, 300);
      const excerpt = String(this.vault.redactOutput(JSON.stringify(validatedPayload))).slice(0, 16384);
      const taintedSources = [{ capability: `ext_mcp:${extBot.id}`, untrusted: true, excerpt }];

      const riskSignals = analyzeRiskSignals({
        db: this.db,
        botId: proxyBotId,
        bot: proxyBot,
        cfg: this.cfg,
        capabilityMeta: cap,
        rawPayload: validatedPayload,
        taintedSources,
      });
      riskSignals.unshift({
        severity: "medium",
        code: "EXTERNAL_BOT_PROPOSAL",
        label: "외부 봇 제안",
        detail: `외부 봇 '${extBot.label || extBot.name}'(${extBot.id})의 L2 승인 요청 — 실행 전 대상과 본문을 반드시 확인하세요.`,
      });

      this.db
        .prepare(
          `INSERT INTO runs (id, bot_id, source_external_bot_id, trigger_type, dry_run, status, cli_used, started_at, summary, tainted_sources_json, continue_on_approve_json)
           VALUES (?, ?, ?, ?, 0, 'waiting_approval', 'external_mcp', ?, ?, ?, NULL)`,
        )
        .run(runId, proxyBotId, extBot.id, `ext_mcp:${extBot.id}`, now, cleanSummary, JSON.stringify(taintedSources));

      const created = this._createTicket({
        runId,
        botId: proxyBotId,
        capability,
        title: cleanTitle || cap.title,
        summary: cleanSummary || fallbackSummary,
        rawPayload: validatedPayload,
        connectorSha256: cap.connectorSha256 || "",
        externalBotId: extBot.id,
        externalRequestKey: cleanReqKey || null,
        riskSignals,
        evidenceRefs: taintedSources,
        recalledMemories: [],
      });

      this._recordStep(stepId, runId, 1, capability, "L2", "waiting_approval", validatedPayload, { ticketId: created.id }, true, now);
      recordAudit(this.db, `ext_bot:${extBot.id}`, "EXT_L2_TICKET_CREATED", created.id, {
        capability,
        externalBotId: extBot.id,
        requestKey: cleanReqKey || null,
      });
      return created;
    });

    if (!deduplicated) {
      this.onEvent("ticket.created", ticket);
      Promise.resolve(this.onNotifyL2(ticket))
        .then((nRes) => {
          if (nRes && (nRes.error || (nRes.sent === false && !nRes.skipped))) {
            recordAudit(this.db, "system", "L2_NOTIFY_FAILED", ticket.id, {
              status: nRes.status || null,
              error: nRes.error || `Push delivery failed (HTTP ${nRes.status || "unknown"})`,
            });
          }
        })
        .catch(() => {});
    }
    return { ticket, deduplicated };
  }

  _assertExternalBotPermitsTicket(row, cap = null) {
    const ext = this.db.prepare(`SELECT id, enabled, revoked_at, allowed_capabilities_json FROM external_bots WHERE id = ?`).get(row.external_bot_id);
    if (!ext || ext.enabled !== 1 || ext.revoked_at) {
      throw httpError(409, `Execution refused: external bot '${row.external_bot_id}' is disabled or revoked.`);
    }
    const allowedCaps = safeParseJson(ext.allowed_capabilities_json, []);
    if (!Array.isArray(allowedCaps) || !allowedCaps.includes(row.capability)) {
      throw httpError(403, `Capability '${row.capability}' was revoked for external bot '${row.external_bot_id}'.`);
    }
    const liveCap = cap || this.registry.get(row.capability);
    if (!isCapabilityPermittedForExternalBot(liveCap)) {
      throw httpError(403, `Capability '${row.capability}' is no longer permitted for external bots.`);
    }
  }

  _assertConnectorFreshness(cap, ticketSha = undefined) {
    const capSha = String(cap?.connectorSha256 || "");
    const tSha = ticketSha !== undefined ? String(ticketSha || "") : undefined;
    if (tSha !== undefined && ((capSha && tSha !== capSha) || (tSha && !capSha))) {
      throw httpError(409, "Connector definition changed since proposal; re-propose required.");
    }
    if (capSha) {
      let approvedRow = null;
      try {
        approvedRow = this.db.prepare(`SELECT value FROM kv_meta WHERE key = 'connectors_approved_sha256'`).get();
      } catch (err) {
        if (!String(err?.message || "").includes("no such table")) throw err;
      }
      if (!approvedRow?.value || approvedRow.value !== capSha) {
        throw httpError(409, "Connector approval was revoked or updated in DB; reload and re-approve required.");
      }
    }
  }

  /**
   * Hydrate an action ticket including risk signals, evidence references, and suggested narrow promotion condition.
   * @param {string} ticketId
   * @returns {object | null}
   */
  getTicket(ticketId) {
    const r = this.db.prepare(`SELECT * FROM action_tickets WHERE id = ?`).get(ticketId);
    return r ? this._hydrateTicketRow(r) : null;
  }

  /**
   * Fetch single ticket by ID for deep-link (`/?ticket=<id>`) resolution, including decided/archived tickets.
   * @param {string} ticketId
   * @returns {object | null}
   */
  getTicketById(ticketId) {
    return this.getTicket(ticketId);
  }

  /**
   * Count total pending / countdown / executing tickets in the Inbox.
   * @returns {number}
   */
  countInboxTickets() {
    return (
      this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE status IN ('pending', 'countdown', 'executing')`)
        .get()?.cnt || 0
    );
  }

  /**
   * List pending / countdown tickets for the Inbox UI without N+1 queries.
   * @param {{ limit?: number, offset?: number }} [opts]
   * @returns {Array<object>}
   */
  listInboxTickets({ limit = 100, offset = 0 } = {}) {
    const lim = Math.min(200, Math.max(1, Math.floor(Number(limit) || 100)));
    const off = Math.max(0, Math.floor(Number(offset) || 0));
    const rows = this.db
      .prepare(`SELECT * FROM action_tickets WHERE status IN ('pending', 'countdown', 'executing') ORDER BY created_at DESC LIMIT ? OFFSET ?`)
      .all(lim, off);
    return rows.map((r) => this._hydrateTicketRow(r));
  }

  _hydrateTicketRow(r) {
    const rawPayloadUnredacted = JSON.parse(r.raw_payload_json);
    const rawPayload = this.vault.redactOutput(rawPayloadUnredacted);
    const editedPayload = r.edited_payload_json ? this.vault.redactOutput(JSON.parse(r.edited_payload_json)) : null;
    const executionResult = r.execution_result_json ? this.vault.redactOutput(JSON.parse(r.execution_result_json)) : null;
    let extMeta = null;
    if (r.external_bot_id) {
      extMeta = this.db.prepare(`SELECT name, label FROM external_bots WHERE id = ?`).get(r.external_bot_id) || null;
    }
    return {
      id: r.id,
      runId: r.run_id,
      botId: r.bot_id,
      externalBotId: r.external_bot_id || null,
      externalBotName: extMeta?.name || null,
      externalBotLabel: extMeta?.label || null,
      capability: r.capability,
      title: this.vault.redactOutput(r.title),
      summary: this.vault.redactOutput(r.summary),
      rawPayload,
      editedPayload,
      effectivePayload: editedPayload || rawPayload,
      riskSignals: this.vault.redactOutput(JSON.parse(r.risk_signals_json || "[]")),
      evidenceRefs: this.vault.redactOutput(JSON.parse(r.evidence_refs_json || "[]")),
      recalledMemories: this.vault.redactOutput(safeParseJson(r.recalled_memory_ids_json, [])),
      suggestedPromotion: r.external_bot_id ? null : inferSuggestedCondition(r.capability, rawPayloadUnredacted),
      allowPromotion: !r.external_bot_id,
      status: r.status,
      version: r.version || 1,
      countdownUntil: r.countdown_until,
      decidedBy: r.decided_by,
      decidedAt: r.decided_at,
      decisionReason: r.decision_reason ? this.vault.redactOutput(r.decision_reason) : r.decision_reason,
      executionResult,
      createdAt: r.created_at,
    };
  }

  /**
   * Clear pending countdown timers cleanly during graceful shutdown.
   */
  close() {
    for (const timer of this.countdownTimers.values()) {
      clearTimeout(timer);
    }
    this.countdownTimers.clear();
  }

  _createTicket({
    runId,
    botId,
    capability,
    title,
    summary,
    rawPayload,
    riskSignals,
    evidenceRefs,
    recalledMemories = [],
    connectorSha256 = "",
    externalBotId = null,
    externalRequestKey = null,
  }) {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const rawJson = JSON.stringify(rawPayload);
    const payloadHash = sha256Hex(canonicalJson(rawPayload));
    this.db
      .prepare(
        `INSERT INTO action_tickets
          (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, connector_sha256, external_bot_id, external_request_key, version, risk_signals_json, evidence_refs_json, recalled_memory_ids_json, status, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, 'pending', ?)`,
      )
      .run(
        id,
        runId,
        botId,
        capability,
        title,
        summary,
        rawJson,
        payloadHash,
        connectorSha256 || "",
        externalBotId || null,
        externalRequestKey || null,
        JSON.stringify(riskSignals || []),
        JSON.stringify(evidenceRefs || []),
        JSON.stringify(compactMemoryRefs(recalledMemories)),
        now,
      );
    return this.getTicket(id);
  }

  _recordStep(id, runId, seq, capName, level, status, input, output, tainted, now) {
    const safeInput = this.vault.redactOutput(input);
    const safeOutput = this.vault.redactOutput(output);
    this.db
      .prepare(
        `INSERT INTO steps (id, run_id, seq, capability, level, status, input_json, output_json, tainted, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, runId, seq, capName, level, status, JSON.stringify(safeInput), JSON.stringify(safeOutput), tainted ? 1 : 0, now);
  }

  _getTodayBudget(botId, maxRuns) {
    const day = localDayKey();
    const row = this.db.prepare(`SELECT cli_runs FROM budget_ledger WHERE bot_id = ? AND day = ?`).get(botId, day);
    return { usedRuns: row?.cli_runs || 0, maxRuns: maxRuns || 24 };
  }

  _buildExecCtx(runId, botId, sess = null) {
    return {
      db: this.db,
      cfg: this.cfg,
      vault: this.vault,
      gma: this.gma,
      runId,
      botId,
      bot: sess?.bot || null,
      tainted: Boolean(sess?.taintedSources?.length),
      onMemoriesRecalled: sess ? (items) => this.recordRecalledMemories(sess, items) : null,
      ...this.extraCtx,
    };
  }
}

function compactMemoryRefs(items) {
  if (!Array.isArray(items)) return [];
  const seen = new Set();
  const out = [];
  for (const m of items) {
    if (!m?.id || seen.has(m.id)) continue;
    seen.add(m.id);
    out.push({
      id: m.id,
      kind: m.kind || "rule",
      scope: m.scope || "global",
      origin: m.origin || "local",
      condition: m.condition || "",
      text: String(m.text || "").slice(0, 300),
      matchReason: m.matchReason || "",
    });
    if (out.length >= 20) break;
  }
  return out;
}

function buildTicketSummary(capOrName, input) {
  const cap = typeof capOrName === "object" && capOrName ? capOrName : null;
  const capName = cap ? cap.name : String(capOrName || "");
  const clean = (v) => String(v || "").replace(CTRL_BIDI_RE, "").trim().slice(0, 120);
  if (typeof cap?.formatSummary === "function") {
    return clean(cap.formatSummary(input));
  }
  if (capName === "mail.send") {
    return `${clean(input.to)}에게 "${clean(input.subject)}" 메일 발송`;
  }
  if (capName === "files.delete") {
    return `파일 영구 삭제: ${clean(input.path)}`;
  }
  if (capName === "system.restart_service") {
    return `서비스 재시작: ${clean(input.service)}`;
  }
  if (capName === "calendar.propose_event") {
    return `일정 등록: ${clean(input.title)} (${clean(input.start)})`;
  }
  if (capName === "web.fetch_feed") {
    return `미등록 피드 조회 요청: ${clean(input.url)}`;
  }
  return `${capName} 실행`;
}
