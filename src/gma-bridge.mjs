import crypto from "node:crypto";
import { recordAudit, runInTx } from "./db.mjs";
import {
  hasActiveDescendant,
  recallFromRemote,
  reconcileOrphanDeleteToRemote,
  syncCorrectionToRemote,
  syncDeleteToRemote,
  syncRecordToRemote,
} from "./gma-remote.mjs";
import { httpError, normalizeKey, sanitizeLine } from "./shared.mjs";
import { containsRedactedMarker, preferMoreRedactedValue, restoreOrRejectMaskedValue } from "./vault.mjs";

const GRAPH_RELATIONS = new Set(["supports", "contradicts", "refines", "requires", "opposes", "related"]);
const CONFLICT_RELATIONS = new Set(["contradicts", "opposes"]);
const VALID_KINDS = new Set([
  "rule",
  "preference",
  "counterexample",
  "observation",
  "belief",
  "principle",
  "goal",
  "procedure",
  "question",
]);
const STOPWORDS = new Set([
  "the", "and", "for", "with", "from", "this", "that", "into", "about", "your", "have",
  "있습니다", "입니다", "합니다", "하는", "에서", "으로", "에게", "관련", "내용", "확인", "정리", "요청", "작업",
]);

/**
 * Grounded Memory Architecture (GMA) bridge.
 * Combines immutable experience originals, FTS5 trigram + multi-hop graph recall,
 * semantic diff learning from inline edits, usage/outcome tracking, candidate quarantine,
 * and bidirectional synchronization with an external gma-hub MCP server.
 */
export class GmaBridge {
  /**
   * @param {import('node:sqlite').DatabaseSync} db
   * @param {{ gmaUrl?: string, gmaToken?: string, fetcher?: Function }} [opts]
   */
  constructor(db, opts = {}) {
    this.db = db;
    this.gmaUrl = opts.gmaUrl || "";
    this.gmaToken = opts.gmaToken || "";
    this.fetcher = opts.fetcher || globalThis.fetch;
    this.vault = opts.vault || null;
    this._stopping = false;
    this._syncTasks = new Set();
    this._activeSyncIds = new Set();
    this._leaseRetryTimer = null;
  }

  stop() {
    this._stopping = true;
    if (this._leaseRetryTimer) {
      clearTimeout(this._leaseRetryTimer);
      this._leaseRetryTimer = null;
    }
  }

  _pruneDeadSupersededChains() {
    try {
      const unsyncedActive = this.db
        .prepare(
          `SELECT id, supersedes_id FROM gma_memories
           WHERE provenance = 'human'
             AND state = 'active'
             AND sync_status IN ('pending', 'pending_parent', 'sync_failed')`,
        )
        .all();
      const parentRows = this.db
        .prepare(`SELECT id, supersedes_id FROM gma_memories WHERE state = 'superseded'`)
        .all();
      const parentMap = new Map(parentRows.map((r) => [r.id, r.supersedes_id]));
      const keepAncestors = new Set();
      for (const a of unsyncedActive) {
        let cur = a.supersedes_id;
        while (cur && !keepAncestors.has(cur)) {
          keepAncestors.add(cur);
          cur = parentMap.get(cur) || "";
        }
      }
      const candidates = this.db
        .prepare(
          `SELECT id, sync_status FROM gma_memories
           WHERE provenance = 'human'
             AND state = 'superseded'
             AND remote_id = ''
             AND sync_status IN ('pending', 'pending_parent', 'sync_failed')
             AND sync_lease_token IS NULL`,
        )
        .all();
      const pruneLocalStmt = this.db.prepare(
        `UPDATE gma_memories
         SET sync_status = 'local'
         WHERE id = ? AND state = 'superseded' AND remote_id = '' AND sync_status IN ('pending', 'pending_parent') AND sync_lease_token IS NULL`,
      );
      const pruneReconcileStmt = this.db.prepare(
        `UPDATE gma_memories
         SET sync_status = 'pending_delete_reconcile', sync_lease_until = NULL, sync_lease_token = NULL
         WHERE id = ? AND state = 'superseded' AND remote_id = '' AND sync_status = 'sync_failed' AND sync_lease_token IS NULL`,
      );
      for (const c of candidates) {
        if (keepAncestors.has(c.id) || this._activeSyncIds.has(c.id)) continue;
        if (c.sync_status === "sync_failed") {
          pruneReconcileStmt.run(c.id);
        } else {
          pruneLocalStmt.run(c.id);
        }
      }
    } catch {
      // ignore if DB unavailable
    }
  }

  _insertLink(id, fromId, toId, relation, reason, createdAt) {
    const rawReason = String(reason ?? "");
    const displayReason = this.vault ? String(this.vault.redactOutput(rawReason)) : rawReason;
    this.db
      .prepare(`INSERT INTO gma_links (id, from_id, to_id, relation, reason, display_reason, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`)
      .run(id, fromId, toId, relation, rawReason, displayReason, createdAt);
    return displayReason;
  }

  /**
   * Re-attempt pending remote GMA syncs, including superseded parents awaiting initial remote_id
   * and using pre-redacted remote sync snapshots when available across restarts.
   */
  retryPendingSyncs({ includeFailed = false, attemptedFailedIds = null, attemptedReconcileIds = null } = {}) {
    if (!this.gmaUrl || !this.gmaToken || this._stopping) return [];
    this._pruneDeadSupersededChains();
    const nowIso = new Date().toISOString();
    let pendingRows = [];
    try {
      pendingRows = this.db
        .prepare(
          `SELECT * FROM gma_memories
           WHERE (
             provenance = 'human'
             AND (
               (state = 'active' AND (
                 sync_status IN ('pending', 'pending_parent', 'sync_failed')
                 OR (sync_status = 'syncing' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
               ))
               OR (state = 'superseded' AND remote_id = '' AND (
                 sync_status IN ('pending', 'pending_parent', 'sync_failed')
                 OR (sync_status = 'syncing' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
               ))
             )
           ) OR (
             (state = 'withdrawn' OR state = 'superseded') AND remote_id != '' AND (
               sync_status IN ('pending_delete', 'sync_failed')
               OR (sync_status = 'deleting' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
             )
           ) OR (
             state IN ('withdrawn', 'superseded') AND remote_id = '' AND (
               (sync_status = 'pending_delete_reconcile' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
               OR (sync_status = 'deleting' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
             )
           )
           ORDER BY created_at ASC, rowid ASC`,
        )
        .all(nowIso, nowIso, nowIso, nowIso, nowIso);
    } catch {
      return [];
    }
    const tasks = [];
    for (const r of pendingRows) {
      if (this._activeSyncIds.has(r.id)) continue;
      if (r.sync_status === "sync_failed") {
        if (!includeFailed || attemptedFailedIds?.has(r.id)) continue;
        attemptedFailedIds?.add(r.id);
      }
      if (r.state === "withdrawn" || (r.state === "superseded" && r.remote_id) || r.sync_status === "pending_delete_reconcile" || (r.state === "superseded" && r.sync_status === "deleting" && !r.remote_id)) {
        if (r.state === "superseded" && hasActiveDescendant(this.db, r.id)) continue;
        if (r.remote_id) {
          const reason = r.state === "withdrawn" ? "withdrawn_sync_retry" : "superseded_chain_withdrawn";
          const p = this._trackSync(this._syncDeleteToRemote(r.id, r.remote_id, reason), r.id);
          tasks.push(p);
        } else if (r.sync_status === "pending_delete_reconcile" || r.sync_status === "deleting") {
          if (attemptedReconcileIds?.has(r.id)) continue;
          attemptedReconcileIds?.add(r.id);
          const reason = r.state === "withdrawn" ? "withdrawn_reconcile" : "superseded_chain_reconcile";
          const p = this._trackSync(reconcileOrphanDeleteToRemote(this._remoteCtx(), r.id, reason), r.id);
          tasks.push(p);
        }
        continue;
      }
      const snap = this._parseRemoteSyncPayload(r, "deferred_sync_retry");
      if (!snap) {
        try {
          const alreadyLogged = this.db
            .prepare(`SELECT 1 FROM audit_events WHERE event_type = 'GMA_LEGACY_SYNC_DEFERRED_NO_SNAPSHOT' AND target_id = ? LIMIT 1`)
            .get(r.id);
          if (!alreadyLogged) {
            recordAudit(this.db, "system", "GMA_LEGACY_SYNC_DEFERRED_NO_SNAPSHOT", r.id, {
              state: r.state,
              syncStatus: r.sync_status,
            });
          }
        } catch {
          // ignore if audit fails
        }
        continue;
      }
      if (r.supersedes_id) {
        const prevRow = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(r.supersedes_id);
        const prevWaitingOtherProc =
          prevRow &&
          !prevRow.remote_id &&
          (prevRow.sync_status === "pending" ||
            prevRow.sync_status === "pending_parent" ||
            prevRow.sync_status === "syncing" ||
            prevRow.sync_status === "sync_failed") &&
          !this._activeSyncIds.has(prevRow.id);
        if (!prevRow || prevWaitingOtherProc) continue;
        const p = this._trackSync(
          this._syncCorrectionToRemote(r.id, prevRow, {
            text: snap.text,
            condition: snap.condition,
            reason: "deferred_sync_retry",
            actor: "human",
          }),
          r.id,
        );
        tasks.push(p);
      } else {
        const p = this._trackSync(
          this._syncRecordToRemote(r.id, {
            scope: r.scope,
            kind: r.kind,
            text: snap.text,
            condition: snap.condition,
            source: snap.source || "deferred_sync_retry",
            actor: "human",
          }),
          r.id,
        );
        tasks.push(p);
      }
    }
    this._scheduleLeaseRetry();
    return tasks;
  }

  _scheduleLeaseRetry() {
    if (this._stopping || !this.gmaUrl || !this.gmaToken) return;
    try {
      const row = this.db
        .prepare(`SELECT MIN(sync_lease_until) AS next_lease FROM gma_memories WHERE sync_status IN ('syncing', 'deleting') AND sync_lease_until > ?`)
        .get(new Date().toISOString());
      if (this._leaseRetryTimer) {
        clearTimeout(this._leaseRetryTimer);
        this._leaseRetryTimer = null;
      }
      if (!row?.next_lease) return;
      const nextMs = Date.parse(row.next_lease);
      if (!Number.isFinite(nextMs)) return;
      const delayMs = Math.max(50, Math.min(65_000, nextMs - Date.now() + 50));
      this._leaseRetryTimer = setTimeout(() => {
        this._leaseRetryTimer = null;
        if (!this._stopping) this.retryPendingSyncs({ includeFailed: false });
      }, delayMs);
      if (typeof this._leaseRetryTimer.unref === "function") this._leaseRetryTimer.unref();
    } catch {
      // ignore if DB unavailable
    }
  }

  /**
   * Wait for any in-flight remote sync tasks and converge multi-hop deferred sync chains.
   */
  async flushSync() {
    const attemptedFailedIds = new Set();
    const attemptedReconcileIds = new Set();
    for (let round = 0; round < 25; round++) {
      if (this._syncTasks.size > 0) {
        await Promise.allSettled([...this._syncTasks]);
      }
      if (!this.gmaUrl || !this.gmaToken || this._stopping) break;
      const queued = this.retryPendingSyncs({
        includeFailed: round === 0,
        attemptedFailedIds,
        attemptedReconcileIds,
      });
      if (queued.length === 0 && this._syncTasks.size === 0) break;
      if (this._syncTasks.size > 0) {
        await Promise.allSettled([...this._syncTasks]);
      }
    }
  }

  /**
   * Record an immutable experience + linked grounded memory inside an immediate atomic transaction.
   * Mirrors active human rules to remote gma-hub when configured and tracks remote_id.
   * @param {object} params
   * @returns {object}
   */
  record({
    scope,
    kind = "rule",
    text,
    condition = "",
    source = "approval_inbox",
    actor = "human",
    provenance = "human",
    originActor = "",
    state = "active",
    rawText = "",
    meta = {},
    links = [],
  }) {
    const cleanText = String(text || "").trim();
    if (!cleanText) throw httpError(400, "Memory text is required.");
    const normKind = normalizeKind(kind);
    const normProv = actor === "human" || provenance === "human" ? "human" : "agent";
    const normOrigin = String(originActor || (normProv === "human" ? "human" : actor || "agent")).slice(0, 120);
    const normState = state === "candidate" ? "candidate" : "active";
    const cleanScope = String(scope || "global").trim() || "global";
    const cleanCond = String(condition || "").trim();
    const now = new Date().toISOString();
    const expId = crypto.randomUUID();
    const memId = crypto.randomUUID();
    const linkId = crypto.randomUUID();
    const initialSync = normState === "active" && normProv === "human" && this.gmaUrl && this.gmaToken ? "pending" : "local";
    const remoteSyncJson = this._buildRemoteSyncPayloadJson({ text: cleanText, condition: cleanCond, source });

    runInTx(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO gma_experiences (id, scope, source, actor, raw_text, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(expId, cleanScope, source, normOrigin || actor, rawText || cleanText, JSON.stringify(meta), now);

      this.db
        .prepare(
          `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, remote_id, sync_status, remote_sync_payload_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`,
        )
        .run(memId, normKind, cleanScope, cleanText, cleanCond, normProv, normOrigin, normState, initialSync, remoteSyncJson, now, now);

      this._insertLink(linkId, expId, memId, "supports", `Recorded from ${source}`, now);

      for (const extra of Array.isArray(links) ? links : []) {
        if (!extra?.toId || !GRAPH_RELATIONS.has(extra.relation)) continue;
        this._insertLink(crypto.randomUUID(), memId, String(extra.toId), extra.relation, String(extra.reason || ""), now);
      }

      this._upsertFts(memId, cleanText, cleanCond, cleanScope);
    });

    if (normState === "active" && normProv === "human") {
      this._trackSync(
        this._syncRecordToRemote(memId, {
          scope: cleanScope,
          kind: normKind,
          text: cleanText,
          condition: cleanCond,
          source,
          actor,
        }),
        memId,
      );
    }

    return this.getMemory(memId);
  }

  /**
   * Quarantine an agent-proposed memory candidate until a human explicitly adopts or rejects it.
   * Agent candidates are NEVER injected as active rules in prompts or default recallContext().
   * @param {object} params
   * @returns {object}
   */
  proposeCandidate({ scope, kind = "observation", text, condition = "", source = "agent_tool", actor = "agent", originActor = "", rawText = "", meta = {} }) {
    return this.record({
      scope,
      kind,
      text,
      condition,
      source,
      actor,
      provenance: "agent",
      originActor: originActor || actor || "agent",
      state: "candidate",
      rawText,
      meta,
    });
  }

  /**
   * Promote a quarantined agent candidate to an active human-verified GMA rule.
   * @param {string} id
   * @param {{ text?: string, condition?: string, kind?: string, scope?: string, actor?: string }} [opts]
   * @returns {object}
   */
  adoptCandidate(id, opts = {}) {
    let promoted = null;
    let remotePayload = null;
    const now = new Date().toISOString();

    runInTx(this.db, () => {
      const existing = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
      if (!existing) throw httpError(404, `Memory not found: ${id}`);
      if (existing.state !== "candidate") {
        throw httpError(409, `Memory ${id} is not a candidate (state=${existing.state}).`);
      }
      const nextText = opts.text !== undefined ? String(opts.text).trim() : existing.text;
      if (!nextText) throw httpError(400, "Adopted memory text cannot be empty.");
      const nextCond = opts.condition !== undefined ? String(opts.condition).trim() : existing.condition_text;
      const nextKind = opts.kind !== undefined ? normalizeKind(opts.kind) : existing.kind;
      const nextScope = opts.scope !== undefined ? String(opts.scope).trim() || existing.scope : existing.scope;
      const initialSync = this.gmaUrl && this.gmaToken ? "pending" : "local";

      const prevSnap = this._parseRemoteSyncPayload(existing, "kernel_adopted_candidate");
      let remoteSyncJson = null;
      const safeRemoteText =
        opts.text !== undefined
          ? opts.displayText !== undefined
            ? String(preferMoreRedactedValue(this.vault, nextText, opts.displayText))
            : this.vault
              ? String(this.vault.redactOutput(nextText))
              : nextText
          : prevSnap
            ? this.vault
              ? String(this.vault.redactOutput(prevSnap.text))
              : prevSnap.text
            : null;
      const safeRemoteCond =
        opts.condition !== undefined
          ? nextCond
            ? opts.displayCondition !== undefined
              ? String(preferMoreRedactedValue(this.vault, nextCond, opts.displayCondition))
              : this.vault
                ? String(this.vault.redactOutput(nextCond))
                : nextCond
            : ""
          : !existing.condition_text
            ? ""
            : prevSnap
              ? prevSnap.condition
                ? this.vault
                  ? String(this.vault.redactOutput(prevSnap.condition))
                  : prevSnap.condition
                : ""
              : null;
      if (safeRemoteText !== null && safeRemoteCond !== null) {
        remotePayload = { text: safeRemoteText, condition: safeRemoteCond, source: "kernel_adopted_candidate" };
        remoteSyncJson = JSON.stringify(remotePayload);
      }

      const upd = this.db
        .prepare(
          `UPDATE gma_memories
           SET kind = ?, scope = ?, text = ?, condition_text = ?, provenance = 'human', state = 'active', sync_status = ?, remote_sync_payload_json = ?, updated_at = ?
           WHERE id = ? AND state = 'candidate'`,
        )
        .run(nextKind, nextScope, nextText, nextCond, initialSync, remoteSyncJson, now, id);
      if (upd.changes !== 1) throw httpError(409, `Concurrent state change prevented candidate adoption: ${id}`);

      this._insertLink(crypto.randomUUID(), id, id, "adopted", "Human adopted agent candidate", now);

      this._upsertFts(id, nextText, nextCond, nextScope);
      promoted = { id, scope: nextScope, kind: nextKind, text: nextText, condition: nextCond };
    });

    recordAudit(this.db, opts.actor || "human", "GMA_CANDIDATE_ADOPTED", id, { scope: promoted.scope });
    if (remotePayload) {
      this._trackSync(
        this._syncRecordToRemote(promoted.id, {
          scope: promoted.scope,
          kind: promoted.kind,
          text: remotePayload.text,
          condition: remotePayload.condition,
          source: remotePayload.source,
          actor: opts.actor || "human",
        }),
        promoted.id,
      );
    } else if (this.gmaUrl && this.gmaToken) {
      try {
        recordAudit(this.db, "system", "GMA_LEGACY_SYNC_DEFERRED_NO_SNAPSHOT", id, {
          state: "active",
          syncStatus: "pending",
          reason: "missing_candidate_snapshot",
        });
      } catch {
        // ignore audit failure
      }
    }

    return this.getMemory(id);
  }

  /**
   * Reject an agent-proposed candidate cleanly.
   * @param {string} id
   * @param {string} [reason]
   * @returns {object}
   */
  rejectCandidate(id, reason = "Candidate rejected") {
    return this.withdraw(id, reason, { allowCandidate: true, requireCandidate: true });
  }

  /**
   * Atomically supersede an active memory with a refined or contradicted version.
   * Prevents fork races when two corrections target the same active memory ID.
   * @param {{ id: string, text: string, condition?: string, relation?: 'refines'|'contradicts', reason?: string, actor?: string }} params
   * @returns {object}
   */
  correct({ id, text, condition, displayText, displayCondition, relation = "refines", reason = "User correction", actor = "human" }) {
    if (text !== undefined && !String(text || "").trim()) {
      throw httpError(400, "Corrected memory text must not be empty.");
    }
    if (text === undefined && condition === undefined) {
      throw httpError(400, "Corrected memory text or condition is required.");
    }
    const nextId = crypto.randomUUID();
    const now = new Date().toISOString();
    let existing = null;
    let nextText = "";
    let nextCond = "";
    let remotePayload = null;

    runInTx(this.db, () => {
      existing = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
      if (!existing) throw httpError(404, `Memory not found: ${id}`);
      if (existing.state !== "active") {
        throw httpError(409, `Memory ${id} is already '${existing.state}' and cannot be superseded again.`);
      }
      const upd = this.db
        .prepare(`UPDATE gma_memories SET state = 'superseded', updated_at = ? WHERE id = ? AND state = 'active'`)
        .run(now, id);
      if (upd.changes !== 1) {
        throw httpError(409, `Concurrent modification prevented correction of memory ${id}`);
      }
      nextText = text !== undefined ? String(text).trim() : String(existing.text || "").trim();
      if (!nextText) throw httpError(400, "Corrected memory text is required.");
      nextCond = condition !== undefined ? String(condition).trim() : existing.condition_text;
      const normProv = actor === "human" ? "human" : existing.provenance || "human";
      const nextSync = this.gmaUrl && this.gmaToken ? "pending" : "local";
      const prevSnap = this._parseRemoteSyncPayload(existing, "kernel_correction");
      let remoteSyncJson = null;
      if (normProv === "human") {
        const safeRemoteText =
          text !== undefined
            ? displayText !== undefined
              ? String(preferMoreRedactedValue(this.vault, nextText, displayText))
              : this.vault
                ? String(this.vault.redactOutput(nextText))
                : nextText
            : prevSnap
              ? this.vault
                ? String(this.vault.redactOutput(prevSnap.text))
                : prevSnap.text
              : null;
        const safeRemoteCond =
          condition !== undefined
            ? nextCond
              ? displayCondition !== undefined
                ? String(preferMoreRedactedValue(this.vault, nextCond, displayCondition))
                : this.vault
                  ? String(this.vault.redactOutput(nextCond))
                  : nextCond
              : ""
            : !existing.condition_text
              ? ""
              : prevSnap
                ? prevSnap.condition
                  ? this.vault
                    ? String(this.vault.redactOutput(prevSnap.condition))
                    : prevSnap.condition
                  : ""
                : null;
        if (safeRemoteText !== null && safeRemoteCond !== null) {
          remotePayload = { text: safeRemoteText, condition: safeRemoteCond, source: "kernel_correction" };
          remoteSyncJson = JSON.stringify(remotePayload);
        }
      }

      this.db
        .prepare(
          `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, supersedes_id, remote_id, sync_status, remote_sync_payload_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          nextId,
          existing.kind,
          existing.scope,
          nextText,
          nextCond,
          normProv,
          existing.origin_actor || (normProv === "human" ? "human" : "agent"),
          id,
          "",
          nextSync,
          remoteSyncJson,
          now,
          now,
        );

      this._insertLink(crypto.randomUUID(), nextId, id, relation, reason, now);

      this._deleteFts(id);
      this._upsertFts(nextId, nextText, nextCond, existing.scope);
    });

    if (remotePayload) {
      this._trackSync(
        this._syncCorrectionToRemote(nextId, existing, {
          text: remotePayload.text,
          condition: remotePayload.condition,
          reason,
          actor,
        }),
        nextId,
      );
    } else if (this.gmaUrl && this.gmaToken && existing?.provenance === "human") {
      try {
        recordAudit(this.db, "system", "GMA_LEGACY_SYNC_DEFERRED_NO_SNAPSHOT", nextId, {
          state: "active",
          syncStatus: "pending",
          reason: "missing_parent_snapshot",
        });
      } catch {
        // ignore audit failure
      }
    }

    return this.getMemory(nextId);
  }

  /**
   * Withdraw (soft-delete) a memory or candidate cleanly inside an atomic transaction.
   * Also mirrors withdrawal to gma-hub when a remote_id is known.
   * @param {string} id
   * @param {string} [reason]
   * @param {{ allowCandidate?: boolean }} [opts]
   * @returns {object}
   */
  withdraw(id, reason = "User withdrew rule", opts = {}) {
    let existing = null;
    let needsReconcileDelete = false;
    const ancestorDeletes = [];
    const ancestorReconciles = [];
    runInTx(this.db, () => {
      existing = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
      if (!existing) throw httpError(404, `Memory not found: ${id}`);
      if (opts.requireCandidate && existing.state !== "candidate") {
        throw httpError(409, `Memory ${id} is not a candidate (state=${existing.state}).`);
      }
      if (opts.keepId) {
        const kept = this.db.prepare(`SELECT state FROM gma_memories WHERE id = ?`).get(String(opts.keepId));
        if (!kept || kept.state !== "active") {
          throw httpError(409, "Conflict already resolved: kept memory is no longer active.");
        }
      }
      if (existing.state === "withdrawn") {
        throw httpError(409, `Memory ${id} is already withdrawn.`);
      }
      if (!opts.allowCandidate && existing.state === "superseded") {
        throw httpError(409, `Memory ${id} is already superseded.`);
      }
      const now = new Date().toISOString();
      const uncertainRemoteRecord =
        !existing.remote_id &&
        existing.provenance === "human" &&
        (existing.sync_status === "syncing" || existing.sync_status === "sync_failed");
      const preserveInflightLease = Boolean(uncertainRemoteRecord && existing.sync_status === "syncing");
      needsReconcileDelete = Boolean(uncertainRemoteRecord);
      const nextSyncStatus = existing.remote_id
        ? "pending_delete"
        : uncertainRemoteRecord
          ? "pending_delete_reconcile"
          : "local";
      const leaseResetClause = preserveInflightLease ? "" : ", sync_lease_until = NULL, sync_lease_token = NULL";
      const upd = opts.requireCandidate
        ? this.db
            .prepare(
              `UPDATE gma_memories SET state = 'withdrawn', sync_status = ?${leaseResetClause}, updated_at = ? WHERE id = ? AND state = 'candidate'`,
            )
            .run(nextSyncStatus, now, id)
        : this.db
            .prepare(
              `UPDATE gma_memories SET state = 'withdrawn', sync_status = ?${leaseResetClause}, updated_at = ? WHERE id = ?`,
            )
            .run(nextSyncStatus, now, id);
      if (opts.requireCandidate && upd.changes !== 1) {
        throw httpError(409, `Concurrent state change prevented rejecting candidate: ${id}`);
      }
      this._insertLink(crypto.randomUUID(), id, id, "withdrawn", reason, now);
      this._deleteFts(id);
      if (existing.supersedes_id) {
        const seenAnc = new Set([id]);
        const seenRemoteIds = new Set(existing.remote_id && existing.sync_status === "synced" ? [existing.remote_id] : []);
        let curId = existing.supersedes_id;
        while (curId && !seenAnc.has(curId)) {
          seenAnc.add(curId);
          const anc = this.db.prepare(`SELECT id, state, provenance, remote_id, sync_status, supersedes_id FROM gma_memories WHERE id = ?`).get(curId);
          if (!anc) break;
          if (anc.state === "superseded" && !hasActiveDescendant(this.db, anc.id)) {
            if (
              anc.remote_id &&
              !seenRemoteIds.has(anc.remote_id) &&
              anc.sync_status !== "withdrawn_synced" &&
              anc.sync_status !== "superseded_in_place"
            ) {
              seenRemoteIds.add(anc.remote_id);
              this.db
                .prepare(`UPDATE gma_memories SET sync_status = 'pending_delete', sync_lease_until = NULL, sync_lease_token = NULL, updated_at = ? WHERE id = ?`)
                .run(now, anc.id);
              ancestorDeletes.push({ id: anc.id, remoteId: anc.remote_id });
            } else if (
              !anc.remote_id &&
              anc.provenance === "human" &&
              (anc.sync_status === "syncing" || anc.sync_status === "sync_failed")
            ) {
              const ancSql =
                anc.sync_status === "syncing"
                  ? `UPDATE gma_memories SET sync_status = 'pending_delete_reconcile', updated_at = ? WHERE id = ?`
                  : `UPDATE gma_memories SET sync_status = 'pending_delete_reconcile', sync_lease_until = NULL, sync_lease_token = NULL, updated_at = ? WHERE id = ?`;
              this.db.prepare(ancSql).run(now, anc.id);
              ancestorReconciles.push(anc.id);
            }
          }
          curId = anc.supersedes_id || "";
        }
      }
      this._pruneDeadSupersededChains();
    });

    if (existing?.remote_id) {
      this._trackSync(this._syncDeleteToRemote(id, existing.remote_id, reason), id);
    } else if (needsReconcileDelete && this.gmaUrl && this.gmaToken) {
      this._trackSync(reconcileOrphanDeleteToRemote(this._remoteCtx(), id, reason), id);
    }
    for (const anc of ancestorDeletes) {
      this._trackSync(this._syncDeleteToRemote(anc.id, anc.remoteId, "superseded_chain_withdrawn"), anc.id);
    }
    for (const ancId of ancestorReconciles) {
      if (this.gmaUrl && this.gmaToken) {
        this._trackSync(reconcileOrphanDeleteToRemote(this._remoteCtx(), ancId, "superseded_chain_reconcile"), ancId);
      }
    }

    return this.getMemory(id);
  }

  /**
   * Add an explicit semantic link between two GMA memories (e.g., contradicts / supports / refines / requires).
   * @param {{ fromId: string, toId: string, relation: string, reason?: string }} params
   */
  addLink({ fromId, toId, relation, reason = "" }) {
    if (!GRAPH_RELATIONS.has(relation)) {
      throw httpError(400, `Unsupported relation '${relation}'.`);
    }
    const fromRow = this.db.prepare(`SELECT id FROM gma_memories WHERE id = ?`).get(fromId);
    const toRow = this.db.prepare(`SELECT id FROM gma_memories WHERE id = ?`).get(toId);
    if (!fromRow || !toRow) throw httpError(404, "Both source and target memory IDs must exist.");
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const cleanReason = String(reason || "").slice(0, 300);
    const displayReason = this._insertLink(id, fromId, toId, relation, cleanReason, now);
    return { id, fromId, toId, relation, reason: displayReason, createdAt: now };
  }

  /**
   * Capture a human decision (approve-with-edit or reject+reason) directly as grounded experience + memory.
   * Extracts concrete semantic field diffs on inline edits even when no manual note was supplied.
   * @param {{ ticket: object, outcome: 'edited_approve'|'rejected', reason?: string }} params
   */
  recordTicketFeedback({ ticket, outcome, reason = "" }) {
    const scope = ticket.externalBotId ? `ext:${ticket.externalBotId}` : `bot:${ticket.botId}`;
    const originActor = "human";
    const cleanReason = sanitizeLine(reason, 220);

    if (outcome === "rejected") {
      const targetHint = sanitizeLine(summarizeTargetHint(ticket.capability, ticket.rawPayload), 120);
      const text = cleanReason
        ? `[금지/예외] ${ticket.capability} 거절${targetHint ? ` (${targetHint})` : ""}: ${cleanReason}`
        : `[금지/예외] ${ticket.capability} 작업 요청${targetHint ? ` (${targetHint})` : ""}이 대표자에 의해 승인되지 않음`;
      return this.record({
        scope,
        kind: "counterexample",
        text,
        condition: `capability=${ticket.capability}`,
        source: "ticket_reject",
        actor: "human",
        provenance: "human",
        originActor,
        rawText: JSON.stringify({ ticketId: ticket.id, rawPayload: ticket.rawPayload, reason: cleanReason }),
        meta: { ticketId: ticket.id, capability: ticket.capability, externalBotId: ticket.externalBotId || null },
      });
    }

    const diffSummary = summarizePayloadDiff(ticket.capability, ticket.rawPayload, ticket.editedPayload);
    let text;
    if (cleanReason && diffSummary) {
      text = `[선호/교정] ${ticket.capability} (${cleanReason}): ${diffSummary}`;
    } else if (diffSummary) {
      text = `[선호/교정] ${ticket.capability} 대표 수정 학습: ${diffSummary}`;
    } else if (cleanReason) {
      text = `[선호/교정] ${ticket.capability} 수정: ${cleanReason}`;
    } else {
      text = `[선호/교정] ${ticket.capability} 작성 시 대표 수정 형식을 우선 따를 것`;
    }

    return this.record({
      scope,
      kind: "preference",
      text,
      condition: `capability=${ticket.capability}`,
      source: "ticket_inline_edit",
      actor: "human",
      provenance: "human",
      originActor,
      rawText: JSON.stringify({
        ticketId: ticket.id,
        before: ticket.rawPayload,
        after: ticket.editedPayload,
        diffSummary,
        reason: cleanReason,
      }),
      meta: { ticketId: ticket.id, capability: ticket.capability, diffSummary, externalBotId: ticket.externalBotId || null },
    });
  }

  /**
   * Situational recall combining SQLite FTS5 trigram, 2-char Korean LIKE fallback,
   * multi-hop gma_links graph spreading activation, conflict surfacing, and optional remote gma-hub lookup.
   * Strictly excludes agent-proposed candidates unless includeCandidates=true.
   *
   * @param {{ scope?: string, query?: string, topK?: number, hops?: number, includeRemote?: boolean, includeCandidates?: boolean }} [opts]
   * @returns {Promise<{ items: Array<object>, conflicts: Array<object>, remoteStatus: 'disabled'|'ok'|'degraded' }>}
   */
  async recallContext({
    scope = "",
    query = "",
    topK = 8,
    hops = 2,
    includeRemote = true,
    includeCandidates = false,
    strictScopes = null,
    includeGlobal = true,
  } = {}) {
    if (topK !== undefined && Number(topK) === 0) {
      return { items: [], conflicts: [], remoteStatus: "disabled" };
    }
    const rawLimit = topK === undefined || topK === null ? 8 : Number(topK);
    const limit = Math.max(1, Math.min(25, Number.isFinite(rawLimit) ? Math.floor(rawLimit) : 8));
    const rawHops = hops === undefined || hops === null ? 2 : Number(hops);
    const maxHops = Number.isFinite(rawHops) ? Math.max(0, Math.min(3, Math.floor(rawHops))) : 2;
    const cleanScope = String(scope || "").trim();
    const cleanQuery = String(query || "").trim();
    const allowedSet = Array.isArray(strictScopes)
      ? new Set([
          ...strictScopes.map((s) => String(s || "").trim()).filter(Boolean),
          ...(includeGlobal ? ["global"] : []),
        ])
      : null;

    if (allowedSet && allowedSet.size === 0) {
      return { items: [], conflicts: [], remoteStatus: "disabled" };
    }

    const scopeAllowed = (s) => (allowedSet ? allowedSet.has(s) : !cleanScope || s === cleanScope || s === "global");
    const safeQuery = this.vault
      ? String(this.vault.redactSearchQuery ? this.vault.redactSearchQuery(cleanQuery) : this.vault.redactOutput(cleanQuery))
      : cleanQuery;
    const cleanedSafeQuery = safeQuery.replace(/\[REDACTED(?:_[A-Z0-9]+)*\]/gi, " ");
    const safeTokens = extractRecallTokens(cleanedSafeQuery).filter((t) => !this.vault?.isTrackedSecretInsensitive?.(t));
    const remoteTokens = safeTokens;
    const safeTokenSet = new Set(safeTokens);
    const tokens = safeTokens;
    const sanitizeMatchTok = (tok) =>
      safeTokenSet.has(tok) && !this.vault?.isTrackedSecretInsensitive?.(tok) ? tok : "[REDACTED_SECRET]";
    const localPool = this._loadLocalRecallPool(cleanScope, includeCandidates, allowedSet);
    const byId = new Map(localPool.map((r) => [r.id, r]));

    // 1. Score lexical matches (FTS5 trigram for >=3 chars + LIKE fallback for 2-char Korean terms)
    const lexicalScores = new Map();
    const matchReasons = new Map();
    const longTokens = tokens.filter((t) => Array.from(t).length >= 3);
    const shortTokens = tokens.filter((t) => Array.from(t).length === 2);

    if (longTokens.length > 0 && this._hasFtsTable()) {
      for (const tok of longTokens) {
        const quoted = `"${tok.replaceAll('"', '""')}"`;
        const displayTok = sanitizeMatchTok(tok);
        try {
          const hits = this.db
            .prepare(`SELECT mem_id FROM gma_memory_fts WHERE gma_memory_fts MATCH ? LIMIT 40`)
            .all(quoted);
          for (const h of hits) {
            if (!byId.has(h.mem_id)) {
              const cand = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(h.mem_id);
              const stateOk = cand && (includeCandidates ? cand.state === "active" || cand.state === "candidate" : cand.state === "active" && cand.provenance === "human");
              const scopeOk = cand && scopeAllowed(cand.scope);
              if (!stateOk || !scopeOk) continue;
              byId.set(h.mem_id, cand);
              localPool.push(cand);
            }
            lexicalScores.set(h.mem_id, (lexicalScores.get(h.mem_id) || 0) + 2.6);
            appendReason(matchReasons, h.mem_id, `키워드 '${displayTok}' 일치`);
          }
        } catch {
          // Ignore malformed FTS query and fall back to substring scan below
        }
      }
    }

    // Substring match for 2-char Korean words (and condition matches / FTS fallback)
    for (const row of localPool) {
      const hay = `${row.text}\n${row.condition_text || ""}`.toLowerCase();
      for (const tok of shortTokens) {
        if (hay.includes(tok.toLowerCase())) {
          lexicalScores.set(row.id, (lexicalScores.get(row.id) || 0) + 2.0);
          appendReason(matchReasons, row.id, `핵심어 '${sanitizeMatchTok(tok)}' 일치`);
        }
      }
      if (!this._hasFtsTable()) {
        for (const tok of longTokens) {
          if (hay.includes(tok.toLowerCase())) {
            lexicalScores.set(row.id, (lexicalScores.get(row.id) || 0) + 2.4);
            appendReason(matchReasons, row.id, `키워드 '${sanitizeMatchTok(tok)}' 일치`);
          }
        }
      }
    }

    // 2. Compute base situational relevance score (lexical + scope specificity + kind safety priority + recency)
    const nowMs = Date.now();
    const baseScores = new Map();
    for (const row of localPool) {
      const lex = lexicalScores.get(row.id) || 0;
      const scopeBoost = cleanScope && row.scope === cleanScope ? 1.8 : row.scope === "global" ? 0.8 : 0.4;
      const kindBoost = row.kind === "counterexample" ? 1.7 : row.kind === "rule" ? 1.2 : 0.9;
      const ageDays = Math.max(0, (nowMs - new Date(row.updated_at || row.created_at).getTime()) / 86400000);
      const recency = 1.4 * Math.exp(-ageDays / 30);

      // Include entries either because they lexically matched OR because we keep top anchors when query is weak
      const score = lex > 0 ? lex * 2.0 + scopeBoost + kindBoost + recency : scopeBoost + kindBoost + recency * 0.7;
      baseScores.set(row.id, score);
      if (lex === 0) {
        appendReason(matchReasons, row.id, row.kind === "counterexample" ? "핵심 반례 기준" : "최근 기준");
      }
    }

    // 3. Multi-hop Personalized spreading activation across gma_links
    const activatedScores = new Map(baseScores);
    const isHopScopeAllowed = (rawScope) => {
      const s = String(rawScope || "");
      return allowedSet ? allowedSet.has(s) : !s.startsWith("ext:") || s === cleanScope;
    };
    const hopSeedIds = [...baseScores.entries()]
      .filter(([id]) => lexicalScores.has(id) && isHopScopeAllowed(byId.get(id)?.scope))
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6)
      .map(([id]) => id);

    // Fallback seeds if no lexical hit occurred
    if (hopSeedIds.length === 0) {
      hopSeedIds.push(
        ...[...baseScores.entries()]
          .filter(([id]) => isHopScopeAllowed(byId.get(id)?.scope))
          .sort((a, b) => b[1] - a[1])
          .slice(0, 3)
          .map(([id]) => id),
      );
    }

    if (maxHops > 0 && hopSeedIds.length > 0) {
      {
        const linkStmt = this.db.prepare(
          `SELECT id, from_id, to_id, relation, reason FROM gma_links WHERE from_id = ? OR to_id = ?`,
        );
        let frontier = hopSeedIds.map((id) => ({ id, energy: (baseScores.get(id) || 1) * 0.6 }));
        const visitedDepth = new Map(hopSeedIds.map((id) => [id, 0]));

        for (let hop = 1; hop <= maxHops; hop++) {
          const nextFrontier = [];
          for (const node of frontier) {
            const edges = linkStmt.all(node.id, node.id);
            for (const edge of edges) {
              if (!GRAPH_RELATIONS.has(edge.relation)) continue;
              const neighborId = edge.from_id === node.id ? edge.to_id : edge.from_id;
              if (!neighborId || neighborId === node.id) continue;

              let cand = byId.get(neighborId);
              if (!cand) {
                cand = this.db
                  .prepare(`SELECT * FROM gma_memories WHERE id = ? AND state = 'active' AND provenance = 'human'`)
                  .get(neighborId);
              }
              if (!cand || !isHopScopeAllowed(cand.scope)) continue;
              if (!byId.has(neighborId)) byId.set(neighborId, cand);

              const boost = node.energy * 0.55;
              activatedScores.set(neighborId, (activatedScores.get(neighborId) || 0) + boost);
              appendReason(matchReasons, neighborId, `연관 링크(${edge.relation})`);
              if (!visitedDepth.has(neighborId) && boost >= 0.35) {
                visitedDepth.set(neighborId, hop);
                nextFrontier.push({ id: neighborId, energy: boost });
              }
            }
          }
          frontier = nextFrontier;
          if (frontier.length === 0) break;
        }
      }
    }

    // 4. Rank & keep local candidates; merge optional remote gma-hub BEFORE truncating to topK
    const rankedLocal = [...activatedScores.entries()]
      .map(([id, score]) => ({ row: byId.get(id), score }))
      .filter((x) => Boolean(x.row))
      .sort((a, b) => b.score - a.score)
      .slice(0, Math.max(limit * 2, 16));

    const items = rankedLocal.map(({ row, score }) => ({
      ...this._hydrateRow(row),
      origin: "local",
      score: Number(score.toFixed(2)),
      matchReason: this.vault
        ? String(
            (this.vault.redactSearchQuery || this.vault.redactOutput).call(
              this.vault,
              [...(matchReasons.get(row.id) || ["활성 기준"])].slice(0, 3).join(", "),
            ),
          )
        : [...(matchReasons.get(row.id) || ["활성 기준"])].slice(0, 3).join(", "),
    }));

    // 5. Merge optional remote gma-hub memories (bidirectional recall with token-level search & unified scoring!)
    let remoteStatus = this.gmaUrl && this.gmaToken && includeRemote ? "ok" : "disabled";
    if (remoteStatus === "ok") {
      try {
        const remoteItems = await this._recallFromRemote({
          scope: cleanScope,
          query: cleanedSafeQuery,
          tokens: remoteTokens,
          limit: Math.min(10, Math.max(limit, 6)),
          strictScopes,
          includeGlobal,
        });
        const activeRemoteIds = new Set();
        const retiredRemoteIds = new Set();
        const activeIdemKeys = new Set();
        const retiredIdemKeys = new Set();
        for (const rm of this.db.prepare(`SELECT id, state, remote_id FROM gma_memories`).all()) {
          const k1 = `mybee:record:${rm.id}`;
          const k2 = `mybee:correct:${rm.id}`;
          if (rm.state === "active") {
            if (rm.remote_id) activeRemoteIds.add(rm.remote_id);
            activeIdemKeys.add(k1);
            activeIdemKeys.add(k2);
          } else if (rm.state === "withdrawn" || rm.state === "superseded") {
            if (rm.remote_id) retiredRemoteIds.add(rm.remote_id);
            retiredIdemKeys.add(k1);
            retiredIdemKeys.add(k2);
          }
        }
        const blockedRemoteIds = new Set([...retiredRemoteIds].filter((rid) => !activeRemoteIds.has(rid)));
        const blockedIdemKeys = new Set([...retiredIdemKeys].filter((k) => !activeIdemKeys.has(k)));

        const seenRemoteIds = new Set(items.map((x) => x.remoteId).filter(Boolean));
        const seenNormTexts = new Set(items.map((x) => normalizeForDedup(x.text)));

        for (const rItem of remoteItems) {
          if (!scopeAllowed(rItem.scope)) continue;
          if (rItem.remoteId && blockedRemoteIds.has(rItem.remoteId)) continue;
          if (rItem.idempotencyKey && blockedIdemKeys.has(rItem.idempotencyKey)) continue;
          const norm = normalizeForDedup(rItem.text);
          if ((rItem.remoteId && seenRemoteIds.has(rItem.remoteId)) || seenNormTexts.has(norm)) continue;
          if (rItem.remoteId) seenRemoteIds.add(rItem.remoteId);
          seenNormTexts.add(norm);
          items.push(rItem);
        }
      } catch {
        remoteStatus = "degraded";
      }
      // Always re-verify live local states AFTER remote recall attempt (both success and degraded failure paths)
      const liveLocalStates = new Map(
        this.db.prepare(`SELECT id, state FROM gma_memories`).all().map((r) => [r.id, r.state]),
      );
      const allowedLocalStates = includeCandidates ? new Set(["active", "candidate"]) : new Set(["active"]);
      for (let idx = items.length - 1; idx >= 0; idx--) {
        if (items[idx].origin === "local") {
          const st = liveLocalStates.get(items[idx].id);
          if (!st || !allowedLocalStates.has(st)) {
            items.splice(idx, 1);
          }
        }
      }
    }

    items.sort((a, b) => (b.score || 0) - (a.score || 0));
    const finalItems = items.slice(0, limit);
    const conflicts = this._detectConflicts(finalItems);

    return { items: finalItems, conflicts, remoteStatus };
  }

  /**
   * Synchronous local-only prompt context helper kept for backwards compatibility.
   * @param {string} scope
   * @param {number} [topK]
   */
  getPromptContext(scope, topK = 8) {
    const rows = this.db
      .prepare(
        `SELECT id, kind, text, condition_text FROM gma_memories
         WHERE state = 'active' AND provenance = 'human' AND (scope = ? OR scope = 'global')
         ORDER BY CASE WHEN kind = 'counterexample' THEN 0 WHEN scope = ? THEN 1 ELSE 2 END, updated_at DESC
         LIMIT ?`,
      )
      .all(scope, scope, Math.max(1, Math.min(20, topK)));
    return this.redactMemoriesForDisplay(
      rows.map((r) => ({
        id: r.id,
        kind: r.kind,
        text: r.text,
        condition: r.condition_text,
      })),
    );
  }

  /**
   * List memories with optional scope, query, state filter, and usage/evidence stats.
   * @param {{ scope?: string, query?: string, state?: string, includeInactive?: boolean, limit?: number }} [opts]
   * @returns {Array<object>}
   */
  _buildListWhere({ scope = "", query = "", state = "", includeInactive = false } = {}) {
    const conds = [];
    const args = [];
    if (state === "all" || includeInactive) {
      if (state && state !== "all") {
        conds.push(`state = ?`);
        args.push(state);
      }
    } else if (state) {
      conds.push(`state = ?`);
      args.push(state);
    } else {
      conds.push(`state = 'active'`);
    }

    if (scope) {
      conds.push(`(scope = ? OR scope = 'global')`);
      args.push(scope);
    }
    if (query) {
      const trimmed = String(query).trim();
      const longTerms = extractRecallTokens(trimmed).filter((t) => Array.from(t).length >= 3);
      if (longTerms.length > 0 && this._hasFtsTable() && Array.from(trimmed).length >= 3) {
        const quoted = longTerms.slice(0, 4).map((t) => `"${t.replaceAll('"', '""')}"`).join(" ");
        const escaped = trimmed.replace(/[\\%_]/g, "\\$&");
        const pat = `%${escaped}%`;
        conds.push(
          `(id IN (SELECT mem_id FROM gma_memory_fts WHERE gma_memory_fts MATCH ?) OR text LIKE ? ESCAPE '\\' OR condition_text LIKE ? ESCAPE '\\')`,
        );
        args.push(quoted, pat, pat);
      } else {
        const escaped = trimmed.replace(/[\\%_]/g, "\\$&");
        const pat = `%${escaped}%`;
        conds.push(`(text LIKE ? ESCAPE '\\' OR condition_text LIKE ? ESCAPE '\\' OR scope LIKE ? ESCAPE '\\')`);
        args.push(pat, pat, pat);
      }
    }
    const where = conds.length ? `WHERE ${conds.join(" AND ")}` : "";
    return { where, args };
  }

  /**
   * Count memories matching filter criteria without pagination cap.
   * @param {{ scope?: string, query?: string, state?: string, includeInactive?: boolean }} [opts]
   * @returns {number}
   */
  countList(opts = {}) {
    const { where, args } = this._buildListWhere(opts);
    return this.db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories ${where}`).get(...args)?.cnt || 0;
  }

  /**
   * List memories with optional scope, query, state filter, limit/offset pagination, and usage/evidence stats.
   * @param {{ scope?: string, query?: string, state?: string, includeInactive?: boolean, limit?: number, offset?: number }} [opts]
   * @returns {Array<object>}
   */
  list({ scope = "", query = "", state = "", includeInactive = false, limit = 50, offset = 0 } = {}) {
    const { where, args } = this._buildListWhere({ scope, query, state, includeInactive });
    const lim = Math.min(200, Math.max(1, Math.floor(Number(limit) || 50)));
    const off = Math.max(0, Math.floor(Number(offset) || 0));
    const rows = this.db
      .prepare(`SELECT * FROM gma_memories ${where} ORDER BY updated_at DESC LIMIT ? OFFSET ?`)
      .all(...args, lim, off);
    return rows.map((r) => this._hydrateRow(r));
  }

  /**
   * List all active GMA memory conflict pairs (`contradicts` or `opposes` links where both sides are active).
   * @param {{ scope?: string }} [opts]
   * @returns {Array<object>}
   */
  listConflicts({ scope = "" } = {}) {
    const cleanScope = String(scope || "").trim();
    const rows = this.db
      .prepare(
        `SELECT l.id AS link_id, l.relation, l.reason, l.created_at AS link_created_at,
                a.id AS a_id, a.scope AS a_scope, a.kind AS a_kind, a.text AS a_text, a.condition_text AS a_cond, a.updated_at AS a_updated,
                b.id AS b_id, b.scope AS b_scope, b.kind AS b_kind, b.text AS b_text, b.condition_text AS b_cond, b.updated_at AS b_updated
         FROM gma_links l
         JOIN gma_memories a ON l.from_id = a.id
         JOIN gma_memories b ON l.to_id = b.id
         WHERE l.relation IN ('contradicts', 'opposes')
           AND a.state = 'active'
           AND b.state = 'active'
         ORDER BY l.created_at DESC LIMIT 100`,
      )
      .all();

    const seenPairs = new Set();
    const out = [];
    for (const r of rows) {
      if (cleanScope && r.a_scope !== cleanScope && r.b_scope !== cleanScope && r.a_scope !== "global" && r.b_scope !== "global") {
        continue;
      }
      const pairKey = [r.a_id, r.b_id].sort().join(":");
      if (seenPairs.has(pairKey)) continue;
      seenPairs.add(pairKey);
      out.push({
        linkId: r.link_id,
        aId: r.a_id,
        bId: r.b_id,
        relation: r.relation,
        reason: r.reason || "",
        createdAt: r.link_created_at,
        aText: r.a_text,
        bText: r.b_text,
        a: { id: r.a_id, scope: r.a_scope, kind: r.a_kind, text: r.a_text, condition: r.a_cond, updatedAt: r.a_updated },
        b: { id: r.b_id, scope: r.b_scope, kind: r.b_kind, text: r.b_text, condition: r.b_cond, updatedAt: r.b_updated },
      });
    }
    return out;
  }

  /**
   * Return the most recently auto-learned active GMA memory captured from inline ticket edits or rejections,
   * enabling instant preview + 1-click withdrawal in the Memory console.
   * @returns {object | null}
   */
  getLastAutoLearned() {
    const row = this.db
      .prepare(
        `SELECT m.*, e.source AS learned_source, e.created_at AS learned_at
         FROM gma_experiences e
         JOIN gma_links l ON l.from_id = e.id AND l.relation = 'supports'
         JOIN gma_memories m ON m.id = l.to_id
         WHERE e.source IN ('ticket_inline_edit', 'ticket_reject')
           AND m.state = 'active'
         ORDER BY e.created_at DESC
         LIMIT 1`,
      )
      .get();
    if (!row) return null;
    return {
      ...this._hydrateRow(row),
      learnedSource: row.learned_source,
      learnedAt: row.learned_at,
    };
  }

  /**
   * Record which recalled memories were actually injected into or consulted during a run.
   * @param {Array<{ id: string, matchReason?: string }>} items
   * @param {{ runId: string, botId: string }} meta
   */
  recordUsage(items, { runId, botId }) {
    if (!runId || !Array.isArray(items) || items.length === 0) return;
    const now = new Date().toISOString();
    const check = this.db.prepare(`SELECT 1 FROM gma_usage WHERE run_id = ? AND memory_id = ?`);
    const ins = this.db.prepare(
      `INSERT INTO gma_usage (id, memory_id, run_id, bot_id, match_reason, outcome, created_at) VALUES (?, ?, ?, ?, ?, 'injected', ?)`,
    );
    const redactFn = this.vault
      ? (this.vault.redactSearchQuery || this.vault.redactOutput).bind(this.vault)
      : null;
    for (const item of items) {
      if (!item?.id) continue;
      if (check.get(runId, item.id)) continue;
      const safeReason = redactFn ? String(redactFn(String(item.matchReason || ""))) : String(item.matchReason || "");
      ins.run(crypto.randomUUID(), item.id, runId, botId || "", safeReason.slice(0, 200), now);
    }
  }

  /**
   * Ground usage outcomes after human approval / inline edit / rejection.
   * @param {string} runId
   * @param {'approved'|'edited_approve'|'rejected'} outcome
   */
  updateRunUsageOutcome(runId, outcome) {
    if (!runId) return;
    this.db
      .prepare(`UPDATE gma_usage SET outcome = ? WHERE run_id = ? AND outcome = 'injected'`)
      .run(outcome, runId);
  }

  /**
   * Fetch single memory with link counts and usage statistics.
   * @param {string} id
   * @returns {object | null}
   */
  getMemory(id) {
    const row = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
    return row ? this._hydrateRow(row) : null;
  }

  _loadLocalRecallPool(cleanScope, includeCandidates, allowedSet = null) {
    const statesSql = includeCandidates ? `state IN ('active', 'candidate')` : `state = 'active'`;
    const provSql = includeCandidates ? `1=1` : `provenance = 'human'`;
    if (allowedSet) {
      const scopes = [...allowedSet];
      if (scopes.length === 0) return [];
      const placeholders = scopes.map(() => "?").join(", ");
      return this.db
        .prepare(
          `SELECT * FROM gma_memories
           WHERE ${statesSql} AND ${provSql} AND scope IN (${placeholders})
           ORDER BY updated_at DESC LIMIT 200`,
        )
        .all(...scopes);
    }
    if (cleanScope) {
      return this.db
        .prepare(
          `SELECT * FROM gma_memories
           WHERE ${statesSql} AND ${provSql} AND (scope = ? OR scope = 'global')
           ORDER BY updated_at DESC LIMIT 200`,
        )
        .all(cleanScope);
    }
    return this.db
      .prepare(
        `SELECT * FROM gma_memories
         WHERE ${statesSql} AND ${provSql}
         ORDER BY CASE WHEN scope LIKE 'ext:%' THEN 1 ELSE 0 END ASC, updated_at DESC
         LIMIT 200`,
      )
      .all();
  }

  _detectConflicts(items) {
    const localIds = items.filter((i) => !String(i.id).startsWith("remote:")).map((i) => i.id);
    if (localIds.length < 2) return [];
    const byId = new Map(items.map((i) => [i.id, i]));
    const seen = new Set();
    const conflicts = [];
    const stmt = this.db.prepare(
      `SELECT id, from_id, to_id, relation, reason FROM gma_links WHERE relation IN ('contradicts', 'opposes') AND (from_id = ? OR to_id = ?)`,
    );
    for (const id of localIds) {
      for (const l of stmt.all(id, id)) {
        if (!CONFLICT_RELATIONS.has(l.relation)) continue;
        if (!byId.has(l.from_id) || !byId.has(l.to_id)) continue;
        const pairKey = [l.from_id, l.to_id].sort().join(":");
        if (seen.has(pairKey)) continue;
        seen.add(pairKey);
        conflicts.push({
          linkId: l.id,
          aId: l.from_id,
          bId: l.to_id,
          relation: l.relation,
          reason: l.reason || "",
          aText: byId.get(l.from_id).text,
          bText: byId.get(l.to_id).text,
        });
      }
    }
    return conflicts;
  }

  _hydrateRow(r) {
    const links = this.db
      .prepare(`SELECT id, from_id, to_id, relation, reason, created_at FROM gma_links WHERE to_id = ? OR from_id = ? ORDER BY created_at DESC LIMIT 12`)
      .all(r.id, r.id);
    const usageRows = this.db
      .prepare(`SELECT outcome, COUNT(*) AS cnt FROM gma_usage WHERE memory_id = ? GROUP BY outcome`)
      .all(r.id);
    const usageStats = { injected: 0, approved: 0, edited: 0, rejected: 0 };
    for (const u of usageRows) {
      usageStats.injected += u.cnt;
      if (u.outcome === "approved") usageStats.approved += u.cnt;
      else if (u.outcome === "edited_approve") usageStats.edited += u.cnt;
      else if (u.outcome === "rejected") usageStats.rejected += u.cnt;
    }

    const hydrated = {
      id: r.id,
      kind: r.kind,
      scope: r.scope,
      text: r.text,
      condition: r.condition_text,
      provenance: r.provenance || "human",
      originActor: r.origin_actor || "",
      state: r.state,
      supersedesId: r.supersedes_id,
      remoteId: r.remote_id || "",
      syncStatus: r.sync_status || "local",
      usageStats,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      links,
    };
    Object.defineProperty(hydrated, "_remoteSyncPayload", {
      value: this._parseRemoteSyncPayload(r, ""),
      enumerable: false,
      configurable: true,
    });
    return hydrated;
  }

  _hasFtsTable() {
    try {
      const row = this.db.prepare(`SELECT 1 FROM sqlite_master WHERE type='table' AND name='gma_memory_fts'`).get();
      return Boolean(row);
    } catch {
      return false;
    }
  }

  _upsertFts(memId, text, conditionText, scope) {
    if (!this._hasFtsTable()) return;
    try {
      this.db.prepare(`DELETE FROM gma_memory_fts WHERE mem_id = ?`).run(memId);
      this.db
        .prepare(`INSERT INTO gma_memory_fts (mem_id, text, condition_text, scope) VALUES (?, ?, ?, ?)`)
        .run(memId, text, conditionText || "", scope);
    } catch {
      // Ignore if FTS unavailable
    }
  }

  _deleteFts(memId) {
    if (!this._hasFtsTable()) return;
    try {
      this.db.prepare(`DELETE FROM gma_memory_fts WHERE mem_id = ?`).run(memId);
    } catch {
      // Ignore
    }
  }

  _trackSync(promise, memId = "") {
    if (!promise) return promise;
    const settled = Promise.resolve(promise).catch(() => {});
    this._syncTasks.add(settled);
    if (memId) this._activeSyncIds.add(memId);
    settled.finally(() => {
      this._syncTasks.delete(settled);
      if (memId) this._activeSyncIds.delete(memId);
    });
    return settled;
  }

  _buildRemoteSyncPayloadJson({ text, condition = "", source = "" }) {
    const safeText = this.vault ? String(this.vault.redactOutput(String(text ?? ""))) : String(text ?? "");
    const safeCondition = condition
      ? this.vault
        ? String(this.vault.redactOutput(String(condition)))
        : String(condition)
      : "";
    const safeSource = this.vault ? String(this.vault.redactOutput(String(source ?? ""))) : String(source ?? "");
    return JSON.stringify({ text: safeText, condition: safeCondition, source: safeSource });
  }

  _parseRemoteSyncPayload(row, _fallbackSource) {
    if (row?.remote_sync_payload_json) {
      try {
        const parsed = JSON.parse(row.remote_sync_payload_json);
        if (parsed && typeof parsed === "object" && typeof parsed.text === "string") {
          return {
            text: parsed.text,
            condition: typeof parsed.condition === "string" ? parsed.condition : "",
            source: typeof parsed.source === "string" ? parsed.source : _fallbackSource,
          };
        }
      } catch {
        // invalid JSON cannot safely bypass redaction snapshot requirement
      }
    }
    return null;
  }

  /**
   * Redact single memory, memory array, or recall/conflict payload for cold CLI/HTTP/MCP output,
   * preferring stored masked remote_sync_payload_json snapshots when the current process vault is cold.
   * @param {unknown} value
   * @returns {unknown}
   */
  redactMemoriesForDisplay(value) {
    const snapMap = new Map();
    const linkSnapMap = new Map();
    const collectIds = (v) => {
      if (!v || typeof v !== "object") return;
      if (Array.isArray(v)) {
        for (const item of v) collectIds(item);
        return;
      }
      if (typeof v.linkId === "string" && v.linkId) {
        linkSnapMap.set(v.linkId, null);
      }
      if (typeof v.id === "string" && v.id && !v.id.startsWith("remote:")) {
        if ((v.from_id !== undefined && v.to_id !== undefined) || (v.fromId !== undefined && v.toId !== undefined)) {
          linkSnapMap.set(v.id, null);
        } else {
          snapMap.set(v.id, null);
        }
      }
      for (const k of ["aId", "bId"]) {
        if (typeof v[k] === "string" && v[k] && !v[k].startsWith("remote:")) snapMap.set(v[k], null);
      }
      if (Array.isArray(v.items)) collectIds(v.items);
      if (Array.isArray(v.conflicts)) collectIds(v.conflicts);
      if (Array.isArray(v.memories)) collectIds(v.memories);
      if (Array.isArray(v.links)) collectIds(v.links);
      if (v.a && typeof v.a === "object") collectIds(v.a);
      if (v.b && typeof v.b === "object") collectIds(v.b);
    };
    collectIds(value);
    if (snapMap.size > 0) {
      const ids = [...snapMap.keys()];
      for (let i = 0; i < ids.length; i += 200) {
        const chunk = ids.slice(i, i + 200);
        const ph = chunk.map(() => "?").join(", ");
        for (const r of this.db.prepare(`SELECT id, remote_sync_payload_json FROM gma_memories WHERE id IN (${ph})`).all(...chunk)) {
          const snap = this._parseRemoteSyncPayload(r, "");
          snapMap.set(r.id, { existsInDb: true, snap: snap || null });
        }
      }
    }
    if (linkSnapMap.size > 0) {
      const linkIds = [...linkSnapMap.keys()];
      for (let i = 0; i < linkIds.length; i += 200) {
        const chunk = linkIds.slice(i, i + 200);
        const ph = chunk.map(() => "?").join(", ");
        try {
          for (const lr of this.db.prepare(`SELECT id, display_reason FROM gma_links WHERE id IN (${ph})`).all(...chunk)) {
            linkSnapMap.set(lr.id, { existsInDb: true, displayReason: lr.display_reason ?? null });
          }
        } catch {
          for (const lr of this.db.prepare(`SELECT id FROM gma_links WHERE id IN (${ph})`).all(...chunk)) {
            linkSnapMap.set(lr.id, { existsInDb: true, displayReason: null });
          }
        }
      }
    }
    const redStr = (s) => (this.vault ? String(this.vault.redactOutput(String(s ?? ""))) : String(s ?? ""));
    const redQueryStr = (s) =>
      this.vault
        ? String((this.vault.redactSearchQuery || this.vault.redactOutput).call(this.vault, String(s ?? "")))
        : String(s ?? "");
    const countRedacted = (s) => (String(s).match(/\[REDACTED(?:_[A-Z0-9]+)*\]/gi) || []).length;
    const preferSnapshotStr = (rawStr, snapStr) => {
      const curRed = redStr(rawStr);
      if (typeof snapStr !== "string") return curRed;
      const snapRed = redStr(snapStr);
      return countRedacted(snapRed) >= countRedacted(curRed) ? snapRed : curRed;
    };
    const maskLegacyOrPrefer = (val, meta, fieldName) => {
      if (meta?.snap) {
        return preferSnapshotStr(val, meta.snap[fieldName]);
      }
      if (meta?.existsInDb) {
        const s = String(val ?? "");
        return s.trim() ? "[REDACTED_LEGACY_UNVERIFIED]" : "";
      }
      return redStr(val);
    };
    const maskLinkReasonOrPrefer = (val, linkMeta) => {
      if (linkMeta?.displayReason !== null && linkMeta?.displayReason !== undefined) {
        return preferSnapshotStr(val, linkMeta.displayReason);
      }
      if (linkMeta?.existsInDb) {
        const s = String(val ?? "");
        return s.trim() ? "[REDACTED_LEGACY_UNVERIFIED]" : "";
      }
      return redStr(val);
    };
    const transform = (v) => {
      if (v === null || v === undefined) return v;
      if (typeof v === "string") return redStr(v);
      if (Array.isArray(v)) return v.map((x) => transform(x));
      if (typeof v === "object") {
        const meta = typeof v.id === "string" ? snapMap.get(v.id) : null;
        const linkMeta =
          typeof v.linkId === "string"
            ? linkSnapMap.get(v.linkId)
            : typeof v.id === "string"
              ? linkSnapMap.get(v.id)
              : null;
        const aMeta = typeof v.aId === "string" ? snapMap.get(v.aId) : null;
        const bMeta = typeof v.bId === "string" ? snapMap.get(v.bId) : null;
        const out = {};
        for (const [k, val] of Object.entries(v)) {
          if (k === "text" && meta) out[k] = maskLegacyOrPrefer(val, meta, "text");
          else if (k === "condition" && meta) out[k] = maskLegacyOrPrefer(val, meta, "condition");
          else if (k === "reason" && linkMeta) out[k] = maskLinkReasonOrPrefer(val, linkMeta);
          else if (k === "aText" && aMeta) out[k] = maskLegacyOrPrefer(val, aMeta, "text");
          else if (k === "bText" && bMeta) out[k] = maskLegacyOrPrefer(val, bMeta, "text");
          else if (k === "aCondition" && aMeta) out[k] = maskLegacyOrPrefer(val, aMeta, "condition");
          else if (k === "bCondition" && bMeta) out[k] = maskLegacyOrPrefer(val, bMeta, "condition");
          else if (k === "matchReason") out[k] = redQueryStr(val);
          else out[k] = transform(val);
        }
        return out;
      }
      return v;
    };
    return transform(value);
  }

  _remoteCtx() {
    return {
      db: this.db,
      gmaUrl: this.gmaUrl,
      gmaToken: this.gmaToken,
      fetcher: this.fetcher,
      vault: this.vault,
      _stopping: () => this._stopping,
    };
  }

  _syncRecordToRemote(memId, payload) {
    return syncRecordToRemote(this._remoteCtx(), memId, payload);
  }

  _syncCorrectionToRemote(nextId, prevRow, payload) {
    return syncCorrectionToRemote(this._remoteCtx(), nextId, prevRow, payload);
  }

  _syncDeleteToRemote(memId, remoteId, reason) {
    return syncDeleteToRemote(this._remoteCtx(), memId, remoteId, reason);
  }

  _recallFromRemote(params) {
    return recallFromRemote(this._remoteCtx(), params);
  }
}

/**
 * Preserve unredacted vault secrets in GMA memory fields when UI/MCP sends back a masked display value unchanged.
 * @param {object | null} existing
 * @param {import('./vault.mjs').BlindVault | null} vault
 * @param {{ text?: string, condition?: string }} updates
 * @returns {{ text?: string, condition?: string }}
 */
export function preserveUnredactedMemoryFields(existing, vault, { text, condition } = {}) {
  if (!existing || !vault) return { text, condition };
  const rawText = existing.text ?? "";
  const rawCond = existing.condition ?? existing.condition_text ?? "";
  let snap = existing._remoteSyncPayload || null;
  if (!snap && existing.remote_sync_payload_json) {
    try {
      const parsed = JSON.parse(existing.remote_sync_payload_json);
      if (parsed && typeof parsed === "object") snap = parsed;
    } catch {
      snap = null;
    }
  }
  const snapText = typeof snap?.text === "string" ? snap.text : undefined;
  const snapCond = typeof snap?.condition === "string" ? snap.condition : undefined;
  let nextText = text;
  let displayText;
  let nextCondition = condition;
  let displayCondition;
  if (nextText !== undefined && rawText) {
    const rawTextStr = String(rawText);
    const incTextStr = String(nextText);
    if (incTextStr.includes("[REDACTED_LEGACY_UNVERIFIED]")) {
      throw httpError(
        400,
        "레거시 마스킹([REDACTED_LEGACY_UNVERIFIED])은 그대로 저장하거나 부분 편집할 수 없습니다. 전체 문장을 새로 입력해 주세요.",
      );
    }
    const redactedOrig = String(vault.redactOutput(rawTextStr)).trim();
    if (
      (incTextStr.trim() === redactedOrig && redactedOrig !== rawTextStr.trim()) ||
      (snapText !== undefined && incTextStr.trim() === String(snapText).trim() && String(snapText).trim() !== rawTextStr.trim())
    ) {
      nextText = rawText;
      displayText = String(vault.redactOutput(incTextStr)).trim();
    } else {
      nextText = restoreOrRejectMaskedValue(vault, rawTextStr, incTextStr, snapText);
      if (String(nextText) !== incTextStr || containsRedactedMarker(incTextStr)) {
        displayText = String(vault.redactOutput(incTextStr)).trim();
      }
    }
  } else if (nextText !== undefined && !rawText && containsRedactedMarker(String(nextText))) {
    throw httpError(400, "평문 필드에는 마스킹 표기([REDACTED_*])를 입력할 수 없습니다.");
  }
  if (nextCondition !== undefined && rawCond) {
    const rawCondStr = String(rawCond);
    const incCondStr = String(nextCondition);
    if (incCondStr.includes("[REDACTED_LEGACY_UNVERIFIED]")) {
      throw httpError(
        400,
        "레거시 마스킹([REDACTED_LEGACY_UNVERIFIED])은 그대로 저장하거나 부분 편집할 수 없습니다. 전체 문장을 새로 입력해 주세요.",
      );
    }
    const redactedCond = String(vault.redactOutput(rawCondStr)).trim();
    if (
      (incCondStr.trim() === redactedCond && redactedCond !== rawCondStr.trim()) ||
      (snapCond !== undefined && incCondStr.trim() === String(snapCond).trim() && String(snapCond).trim() !== rawCondStr.trim())
    ) {
      nextCondition = rawCond;
      displayCondition = String(vault.redactOutput(incCondStr)).trim();
    } else {
      nextCondition = restoreOrRejectMaskedValue(vault, rawCondStr, incCondStr, snapCond);
      if (String(nextCondition) !== incCondStr || containsRedactedMarker(incCondStr)) {
        displayCondition = String(vault.redactOutput(incCondStr)).trim();
      }
    }
  } else if (nextCondition !== undefined && !rawCond && containsRedactedMarker(String(nextCondition))) {
    throw httpError(400, "평문 필드에는 마스킹 표기([REDACTED_*])를 입력할 수 없습니다.");
  }
  return { text: nextText, condition: nextCondition, displayText, displayCondition };
}

/**
 * Summarize concrete field changes when a human edits an L2 payload inline before approving.
 * Keeps output clean, control-char free, and bounded so bots immediately learn concrete rules.
 *
 * @param {string} capability
 * @param {object} before
 * @param {object} after
 * @returns {string}
 */
export function summarizePayloadDiff(capability, before, after) {
  if (!before || !after || typeof before !== "object" || typeof after !== "object") return "";
  const diffs = [];

  if (capability === "mail.send") {
    if (before.to !== after.to) {
      diffs.push(`수신자 '${sanitizeLine(before.to, 45)}' → '${sanitizeLine(after.to, 45)}'`);
    }
    if (before.subject !== after.subject) {
      diffs.push(`제목 '${sanitizeLine(before.subject, 45)}' → '${sanitizeLine(after.subject, 45)}'`);
    }
    if (before.body !== after.body) {
      const bStr = String(before.body || "");
      const aStr = String(after.body || "");
      const numRe = /\d[\d,.]*(?:만원|억원|천원|원|달러|USD|KRW|%)/g;
      const beforeNums = new Set(bStr.match(numRe) || []);
      const afterNums = new Set(aStr.match(numRe) || []);
      const removedNums = [...beforeNums].filter((n) => !afterNums.has(n));
      if (removedNums.length > 0) {
        diffs.push(`수치/금액 표현 제거(${removedNums.slice(0, 3).join(", ")})`);
      }
      const snippet = extractSnippetDiff(bStr, aStr);
      if (snippet) diffs.push(snippet);
    }
    return diffs.join("; ").slice(0, 260);
  }

  if (capability === "calendar.propose_event") {
    if (before.title !== after.title) {
      diffs.push(`일정명 '${sanitizeLine(before.title, 40)}' → '${sanitizeLine(after.title, 40)}'`);
    }
    if (before.start !== after.start || before.end !== after.end) {
      diffs.push(`시간 '${sanitizeLine(before.start, 24)}' → '${sanitizeLine(after.start, 24)}'`);
    }
    if (JSON.stringify(before.attendees || []) !== JSON.stringify(after.attendees || [])) {
      diffs.push(`참석자 '${sanitizeLine((after.attendees || []).join(","), 60)}'로 조정`);
    }
    return diffs.join("; ").slice(0, 260);
  }

  for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const bVal = typeof before[key] === "string" ? before[key] : JSON.stringify(before[key]);
    const aVal = typeof after[key] === "string" ? after[key] : JSON.stringify(after[key]);
    if (bVal !== aVal) {
      diffs.push(`${key}: '${sanitizeLine(bVal, 35)}' → '${sanitizeLine(aVal, 35)}'`);
    }
  }
  return diffs.join("; ").slice(0, 260);
}

function extractSnippetDiff(before, after) {
  const bClean = sanitizeLine(before, 220);
  const aClean = sanitizeLine(after, 220);
  if (!bClean && !aClean) return "";
  if (aClean.length < bClean.length * 0.65) {
    return `본문 간결화('${clipText(aClean, 80)}')`;
  }
  return `본문 수정('${clipText(bClean, 40)}' → '${clipText(aClean, 70)}')`;
}

function summarizeTargetHint(capability, payload) {
  if (!payload || typeof payload !== "object") return "";
  if (capability === "mail.send" && payload.to) return sanitizeLine(payload.to, 50);
  if (capability === "files.delete" && payload.path) return sanitizeLine(payload.path, 50);
  if (capability === "system.restart_service" && payload.service) return sanitizeLine(payload.service, 50);
  if (capability === "calendar.propose_event" && payload.title) return sanitizeLine(payload.title, 50);
  return "";
}

/**
 * Extract meaningful search tokens (emails, domains, >=2-char Korean/ASCII words) from free text.
 * @param {string} raw
 * @returns {string[]}
 */
export function extractRecallTokens(raw) {
  const text = sanitizeLine(raw, 2000).toLowerCase();
  if (!text) return [];
  const tokens = [];
  const seen = new Set();

  const add = (tok) => {
    const clean = tok.replace(/^['"()[\]{}<>,.:;!?]+|['"()[\]{}<>,.:;!?]+$/g, "");
    if (!clean || STOPWORDS.has(clean)) return;
    if (Array.from(clean).length < 2) return;
    if (seen.has(clean)) return;
    seen.add(clean);
    tokens.push(clean);
  };

  for (const m of text.matchAll(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi)) {
    add(m[0]);
    const dom = m[0].split("@")[1];
    if (dom) add(dom);
  }
  for (const m of text.matchAll(/[가-힣a-z0-9._-]{2,}/gi)) {
    add(m[0]);
    if (tokens.length >= 12) break;
  }
  return tokens.slice(0, 12);
}

function appendReason(map, id, reason) {
  if (!map.has(id)) map.set(id, new Set());
  map.get(id).add(reason);
}

function normalizeForDedup(s) {
  return normalizeKey(s).replace(/\s+/g, " ").trim();
}

function clipText(s, maxLen) {
  return s.length > maxLen ? `${s.slice(0, maxLen)}…` : s;
}

function normalizeKind(kind) {
  const k = String(kind || "rule").trim().toLowerCase();
  return VALID_KINDS.has(k) ? k : "rule";
}
