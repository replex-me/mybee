import crypto from "node:crypto";
import { recordAudit, runInTx } from "./db.mjs";

/**
 * Remote `gma-hub` MCP JSON-RPC client and schema mapper for Grounded Memory Architecture.
 */

export function mapScopeToRemote(scope) {
  const raw = String(scope || "global").trim() || "global";
  if (raw === "global" || raw === "default") return raw;
  if (/^bot:[a-zA-Z0-9_-]{1,58}$/.test(raw)) return `bot-${raw.slice(4)}`;
  if (/^ext:[a-zA-Z0-9_-]{1,58}$/.test(raw)) return `xext.${raw.slice(4)}`;
  if (
    /^[a-zA-Z0-9_-]{1,64}$/.test(raw) &&
    !raw.startsWith("bot-") &&
    !raw.startsWith("ext-") &&
    !raw.startsWith("xext.") &&
    !raw.startsWith("s.") &&
    !raw.startsWith("h.")
  ) {
    return raw;
  }
  const b64 = Buffer.from(raw, "utf8").toString("base64url");
  if (b64.length <= 62) return `s.${b64}`;
  return `h.${crypto.createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 40)}`;
}

export function unmapRemoteScope(remoteScope, remoteToLocal = null) {
  const s = String(remoteScope || "");
  if (remoteToLocal && typeof remoteToLocal.get === "function" && remoteToLocal.has(s)) {
    return remoteToLocal.get(s);
  }
  if (s.startsWith("s.")) {
    const b64 = s.slice(2);
    try {
      const decoded = Buffer.from(b64, "base64url").toString("utf8");
      if (decoded && Buffer.from(decoded, "utf8").toString("base64url") === b64) {
        return decoded;
      }
    } catch {
      // fall through cleanly
    }
  }
  if (s.startsWith("bot-")) return `bot:${s.slice(4)}`;
  if (s.startsWith("xext.")) return `ext:${s.slice(5)}`;
  if (s.startsWith("ext-")) return `legacy:${s}`;
  return s;
}

function redactRemoteStr(ctx, val) {
  const s = String(val ?? "");
  return ctx?.vault ? String(ctx.vault.redactOutput(s)) : s;
}

function redactRemoteQueryStr(ctx, val) {
  const s = String(val ?? "");
  if (!ctx?.vault) return s;
  return ctx.vault.redactSearchQuery ? String(ctx.vault.redactSearchQuery(s)) : String(ctx.vault.redactOutput(s));
}

export function mapKindToRemote(kind) {
  const kindMap = {
    rule: "principle",
    preference: "belief",
    counterexample: "observation",
  };
  return kindMap[kind] || (["observation", "belief", "principle", "goal", "procedure", "question"].includes(kind) ? kind : "observation");
}

export function mapKindFromRemote(remoteKind) {
  if (remoteKind === "principle") return "rule";
  if (remoteKind === "belief") return "preference";
  return remoteKind || "observation";
}

const MAX_REMOTE_GMA_BYTES = 262_144;
const _memSyncQueues = new Map();

function enqueueMemSync(memId, waitForId, fn) {
  const hasWait = Boolean(waitForId && waitForId !== memId && _memSyncQueues.has(waitForId));
  const hasCur = Boolean(memId && _memSyncQueues.has(memId));
  let next;
  if (!hasWait && !hasCur) {
    try {
      next = Promise.resolve(fn());
    } catch (err) {
      next = Promise.reject(err);
    }
  } else {
    const prevChain = hasWait ? _memSyncQueues.get(waitForId) : Promise.resolve();
    const curChain = hasCur ? _memSyncQueues.get(memId) : Promise.resolve();
    next = Promise.all([prevChain.catch(() => {}), curChain.catch(() => {})]).then(fn);
  }
  const tail = next.catch(() => {});
  if (memId) {
    _memSyncQueues.set(memId, tail);
    tail.finally(() => {
      if (_memSyncQueues.get(memId) === tail) _memSyncQueues.delete(memId);
    });
  }
  return next;
}

async function readBoundedText(resp, maxBytes = MAX_REMOTE_GMA_BYTES) {
  if (!resp.body || typeof resp.body.getReader !== "function") {
    const raw = await resp.text();
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw new Error("Remote GMA response exceeded 256KB cap");
    }
    return raw;
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        // ignore cancel errors
      }
      throw new Error("Remote GMA response exceeded 256KB cap");
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function parseRemoteRpcBody(rawText, contentType = "") {
  const trimmed = String(rawText || "").trim();
  const looksSse = String(contentType || "").toLowerCase().includes("text/event-stream") || /^(event|data):/m.test(trimmed);
  if (looksSse) {
    const dataPayloads = [];
    for (const block of trimmed.split(/\r?\n\r?\n/)) {
      const dataLines = [];
      for (const line of block.split(/\r?\n/)) {
        if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
      }
      if (dataLines.length > 0) dataPayloads.push(dataLines.join("\n"));
    }
    for (let i = dataPayloads.length - 1; i >= 0; i--) {
      try {
        return JSON.parse(dataPayloads[i]);
      } catch {
        // inspect preceding event frame if non-JSON
      }
    }
    throw new Error("Remote GMA event-stream contained no valid JSON frame");
  }
  return JSON.parse(trimmed);
}

export async function callRemoteTool({ gmaUrl, gmaToken, fetcher = globalThis.fetch }, toolName, args, opts = {}) {
  if (!gmaUrl || !gmaToken) return null;
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), 2000);
  try {
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${gmaToken}`,
    };
    if (opts?.idempotencyKey) {
      headers["Idempotency-Key"] = String(opts.idempotencyKey);
    }
    const resp = await fetcher(gmaUrl, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: toolName, arguments: args },
      }),
      signal: controller.signal,
    });
    if (resp.status >= 300 && resp.status < 400) {
      throw new Error(`Remote GMA redirect refused (${resp.status})`);
    }
    if (!resp.ok) {
      throw new Error(`Remote GMA HTTP ${resp.status}`);
    }
    const rawText = await readBoundedText(resp);
    const rpc = parseRemoteRpcBody(rawText, resp.headers?.get?.("content-type") || "");
    if (rpc?.error) throw new Error(rpc.error.message || "Remote RPC error");
    if (rpc?.result?.isError) {
      const msg = rpc.result?.content?.[0]?.text || "Remote tool error";
      throw new Error(msg);
    }
    const txt = rpc?.result?.content?.[0]?.text;
    if (!txt) return {};
    try {
      return JSON.parse(txt);
    } catch {
      return { text: txt };
    }
  } finally {
    clearTimeout(t);
  }
}

export function hasActiveDescendant(db, memId) {
  if (!db || !memId) return false;
  const childrenStmt = db.prepare(`SELECT id, state FROM gma_memories WHERE supersedes_id = ?`);
  const visited = new Set([memId]);
  const queue = [memId];
  while (queue.length > 0) {
    const cur = queue.shift();
    for (const row of childrenStmt.all(cur)) {
      if (row.state === "active") return true;
      if (!visited.has(row.id)) {
        visited.add(row.id);
        queue.push(row.id);
      }
    }
  }
  return false;
}

function claimSyncLease(db, memId, targetState, eligibleStatuses, requireWithdrawn = false, leaseMs = 60_000) {
  if (!db || !memId) return null;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const leaseUntil = new Date(nowMs + leaseMs).toISOString();
  const leaseToken = crypto.randomUUID();
  const ph = eligibleStatuses.map(() => "?").join(", ");
  const stateClause = requireWithdrawn ? `state = 'withdrawn' AND remote_id != ''` : `state != 'withdrawn'`;
  const res = db
    .prepare(
      `UPDATE gma_memories
       SET sync_status = ?, sync_lease_until = ?, sync_lease_token = ?
       WHERE id = ?
         AND ${stateClause}
         AND (
           sync_status IN (${ph})
           OR (sync_status = ? AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
         )`,
    )
    .run(targetState, leaseUntil, leaseToken, memId, ...eligibleStatuses, targetState, nowIso);
  return res.changes === 1 ? leaseToken : null;
}

export function syncRecordToRemote(ctx, memId, payload) {
  if (!ctx.gmaUrl || !ctx.gmaToken) return Promise.resolve();
  return enqueueMemSync(memId, null, () => _syncRecordToRemoteInner(ctx, memId, payload));
}

async function _syncRecordToRemoteInner(ctx, memId, { scope, kind, text, condition, source, actor }) {
  let leaseToken = null;
  try {
    leaseToken = claimSyncLease(ctx.db, memId, "syncing", ["local", "pending", "pending_parent", "sync_failed"], false);
    if (!leaseToken) return;
  } catch {
    return;
  }
  try {
    const safeText = redactRemoteStr(ctx, text);
    const safeCondition = condition ? redactRemoteStr(ctx, condition) : undefined;
    const idempotencyKey = `mybee:record:${memId}`;
    const out = await callRemoteTool(
      ctx,
      "memory_record",
      {
        scope: mapScopeToRemote(scope),
        kind: mapKindToRemote(kind),
        text: safeText,
        condition: safeCondition,
        source: redactRemoteStr(ctx, source),
        actor,
        idempotencyKey,
      },
      { idempotencyKey },
    );
    const remoteId = out?.id ? String(out.id) : "";
    let deleteReservation = null;
    runInTx(ctx.db, () => {
      const cur = ctx.db.prepare(`SELECT state, sync_lease_token FROM gma_memories WHERE id = ?`).get(memId);
      if (!cur || cur.sync_lease_token !== leaseToken) {
        return;
      }
      const chainWithdrawn = cur.state === "withdrawn" || (cur.state === "superseded" && !hasActiveDescendant(ctx.db, memId));
      if (chainWithdrawn) {
        if (remoteId) {
          const leaseUntil = new Date(Date.now() + 60_000).toISOString();
          const delToken = crypto.randomUUID();
          const delClaim = ctx.db
            .prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = 'deleting', sync_lease_until = ?, sync_lease_token = ? WHERE id = ? AND sync_lease_token = ?`)
            .run(remoteId, leaseUntil, delToken, memId, leaseToken);
          if (delClaim.changes === 1) {
            deleteReservation = {
              remoteId,
              leaseToken: delToken,
              reason: cur.state === "withdrawn" ? "withdrawn_before_remote_sync" : "superseded_chain_withdrawn_before_sync",
            };
          }
        } else {
          ctx.db
            .prepare(`UPDATE gma_memories SET sync_status = 'pending_delete_reconcile', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`)
            .run(memId, leaseToken);
        }
        return;
      }
      ctx.db
        .prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = ?, sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND state != 'withdrawn' AND sync_lease_token = ?`)
        .run(remoteId, remoteId ? "synced" : "synced_no_id", memId, leaseToken);
    });
    if (deleteReservation) {
      await _syncDeleteToRemoteInner(ctx, memId, deleteReservation.remoteId, deleteReservation.reason, {
        alreadyLeasedToken: deleteReservation.leaseToken,
      });
      return;
    }
  } catch (err) {
    try {
      ctx.db
        .prepare(
          `UPDATE gma_memories
           SET sync_status = CASE
             WHEN state = 'withdrawn' OR (state = 'superseded' AND sync_status = 'pending_delete_reconcile') THEN 'pending_delete_reconcile'
             ELSE 'sync_failed'
           END,
           sync_lease_until = NULL,
           sync_lease_token = NULL
           WHERE id = ? AND sync_lease_token = ?`,
        )
        .run(memId, leaseToken);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", memId, {
        op: "record",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export function syncCorrectionToRemote(ctx, nextId, prevRow, payload) {
  if (!ctx.gmaUrl || !ctx.gmaToken) return Promise.resolve();
  return enqueueMemSync(nextId, prevRow?.id, () => _syncCorrectionToRemoteInner(ctx, nextId, prevRow, payload));
}

async function _syncCorrectionToRemoteInner(ctx, nextId, prevRow, { text, condition, reason, actor }) {
  let leaseToken = null;
  try {
    leaseToken = claimSyncLease(ctx.db, nextId, "syncing", ["local", "pending", "pending_parent", "sync_failed"], false);
    if (!leaseToken) return;
  } catch {
    return;
  }
  try {
    let latestPrev = prevRow?.id
      ? ctx.db.prepare(`SELECT remote_id, sync_status FROM gma_memories WHERE id = ?`).get(prevRow.id)
      : null;
    const isParentPending = (st) => st === "pending" || st === "pending_parent" || st === "syncing";
    if (!latestPrev?.remote_id && prevRow?.id && isParentPending(latestPrev?.sync_status)) {
      for (let i = 0; i < 12; i++) {
        if (ctx?._stopping?.()) break;
        await new Promise((r) => setTimeout(r, 150));
        latestPrev = ctx.db.prepare(`SELECT remote_id, sync_status FROM gma_memories WHERE id = ?`).get(prevRow.id);
        if (latestPrev?.remote_id || !isParentPending(latestPrev?.sync_status)) break;
      }
    }
    const prevRemoteId = latestPrev?.remote_id || prevRow?.remote_id || "";
    if (!prevRemoteId && isParentPending(latestPrev?.sync_status)) {
      // Cross-process parent sync is still in flight; mark pending_parent so deferred retry picks it up cleanly
      try {
        ctx.db
          .prepare(`UPDATE gma_memories SET sync_status = 'pending_parent', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND state = 'active' AND sync_status = 'syncing' AND sync_lease_token = ?`)
          .run(nextId, leaseToken);
      } catch {
        // ignore if DB closed concurrently
      }
      return;
    }
    const safeText = redactRemoteStr(ctx, text);
    const safeCondition = condition === undefined ? undefined : condition === "" ? "" : redactRemoteStr(ctx, condition);
    if (prevRemoteId) {
      const idempotencyKey = `mybee:correct:${nextId}`;
      const out = await callRemoteTool(
        ctx,
        "memory_correct",
        {
          id: prevRemoteId,
          text: safeText,
          condition: safeCondition,
          kind: mapKindToRemote(prevRow.kind),
          scope: mapScopeToRemote(prevRow.scope),
          reason: redactRemoteStr(ctx, reason),
          actor,
          idempotencyKey,
        },
        { idempotencyKey },
      );
      const remoteId = out?.id ? String(out.id) : prevRemoteId;
      let deleteReservation = null;
      runInTx(ctx.db, () => {
        const cur = ctx.db.prepare(`SELECT state, sync_lease_token FROM gma_memories WHERE id = ?`).get(nextId);
        if (!cur || cur.sync_lease_token !== leaseToken) {
          return;
        }
        if (remoteId === prevRemoteId && prevRow?.id) {
          ctx.db
            .prepare(`UPDATE gma_memories SET sync_status = 'superseded_in_place' WHERE id = ? AND state = 'superseded' AND remote_id = ?`)
            .run(prevRow.id, prevRemoteId);
        }
        const chainWithdrawn = cur.state === "withdrawn" || (cur.state === "superseded" && !hasActiveDescendant(ctx.db, nextId));
        if (chainWithdrawn && remoteId) {
          const leaseUntil = new Date(Date.now() + 60_000).toISOString();
          const delToken = crypto.randomUUID();
          const delClaim = ctx.db
            .prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = 'deleting', sync_lease_until = ?, sync_lease_token = ? WHERE id = ? AND sync_lease_token = ?`)
            .run(remoteId, leaseUntil, delToken, nextId, leaseToken);
          if (delClaim.changes === 1) {
            deleteReservation = {
              remoteId,
              leaseToken: delToken,
              reason: cur.state === "withdrawn" ? "withdrawn_before_remote_sync" : "superseded_chain_withdrawn_before_sync",
            };
          }
          return;
        }
        ctx.db
          .prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = 'synced', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND state != 'withdrawn' AND sync_lease_token = ?`)
          .run(remoteId, nextId, leaseToken);
      });
      if (deleteReservation) {
        await _syncDeleteToRemoteInner(ctx, nextId, deleteReservation.remoteId, deleteReservation.reason, {
          alreadyLeasedToken: deleteReservation.leaseToken,
        });
        return;
      }
    } else {
      const handoff = ctx.db
        .prepare(`UPDATE gma_memories SET sync_status = 'pending', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND state != 'withdrawn' AND sync_status = 'syncing' AND sync_lease_token = ?`)
        .run(nextId, leaseToken);
      if (handoff.changes === 1) {
        await _syncRecordToRemoteInner(ctx, nextId, {
          scope: prevRow.scope,
          kind: prevRow.kind,
          text,
          condition,
          source: "kernel_correction",
          actor,
        });
      } else {
        ctx.db
          .prepare(
            `UPDATE gma_memories SET sync_status = 'local', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND state = 'withdrawn' AND sync_lease_token = ?`,
          )
          .run(nextId, leaseToken);
      }
    }
  } catch (err) {
    try {
      ctx.db
        .prepare(
          `UPDATE gma_memories
           SET sync_status = CASE
             WHEN state = 'withdrawn' OR (state = 'superseded' AND sync_status = 'pending_delete_reconcile') THEN 'pending_delete_reconcile'
             ELSE 'sync_failed'
           END,
           sync_lease_until = NULL,
           sync_lease_token = NULL
           WHERE id = ? AND sync_lease_token = ?`,
        )
        .run(nextId, leaseToken);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", nextId, {
        op: "correct",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export function syncDeleteToRemote(ctx, memId, remoteId, reason) {
  if (!ctx.gmaUrl || !ctx.gmaToken) return Promise.resolve();
  return enqueueMemSync(memId, null, async () => {
    let targetRemoteId = remoteId;
    if (!targetRemoteId && memId) {
      try {
        const latest = ctx.db.prepare(`SELECT remote_id FROM gma_memories WHERE id = ?`).get(memId);
        targetRemoteId = latest?.remote_id || "";
      } catch {
        return;
      }
    }
    if (!targetRemoteId) return;
    await _syncDeleteToRemoteInner(ctx, memId, targetRemoteId, reason);
  });
}

async function _syncDeleteToRemoteInner(ctx, memId, remoteId, reason, opts = {}) {
  if (!ctx.gmaUrl || !ctx.gmaToken || !remoteId) return;
  let leaseToken = opts.alreadyLeasedToken || null;
  if (!leaseToken) {
    try {
      const nowIso = new Date().toISOString();
      const leaseUntil = new Date(Date.now() + 60_000).toISOString();
      leaseToken = crypto.randomUUID();
      const res = ctx.db
        .prepare(
          `UPDATE gma_memories
           SET sync_status = 'deleting', sync_lease_until = ?, sync_lease_token = ?
           WHERE id = ?
             AND remote_id != ''
             AND (state = 'withdrawn' OR state = 'superseded')
             AND (
               sync_status IN ('pending_delete', 'sync_failed', 'synced', 'local')
               OR (sync_status = 'deleting' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
             )`,
        )
        .run(leaseUntil, leaseToken, memId, nowIso);
      if (res.changes !== 1) return;
    } catch {
      return;
    }
  }
  try {
    await callRemoteTool(ctx, "memory_delete", { id: remoteId, reason: redactRemoteStr(ctx, reason), actor: "human" });
    ctx.db
      .prepare(`UPDATE gma_memories SET sync_status = 'withdrawn_synced', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`)
      .run(memId, leaseToken);
  } catch (err) {
    try {
      ctx.db
        .prepare(`UPDATE gma_memories SET sync_status = 'sync_failed', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`)
        .run(memId, leaseToken);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", memId, {
        op: "withdraw",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export function reconcileOrphanDeleteToRemote(ctx, memId, reason = "withdrawn_reconcile") {
  if (!ctx.gmaUrl || !ctx.gmaToken || !memId) return Promise.resolve();
  return enqueueMemSync(memId, null, () => _reconcileOrphanDeleteInner(ctx, memId, reason));
}

async function _reconcileOrphanDeleteInner(ctx, memId, reason) {
  let leaseToken = null;
  let row = null;
  try {
    const nowIso = new Date().toISOString();
    const leaseUntil = new Date(Date.now() + 60_000).toISOString();
    leaseToken = crypto.randomUUID();
    const res = ctx.db
      .prepare(
        `UPDATE gma_memories
         SET sync_status = 'deleting', sync_lease_until = ?, sync_lease_token = ?
         WHERE id = ?
           AND remote_id = ''
           AND state IN ('withdrawn', 'superseded')
           AND (
             (sync_status = 'pending_delete_reconcile' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
             OR (sync_status = 'deleting' AND (sync_lease_until IS NULL OR sync_lease_until <= ?))
           )`,
      )
      .run(leaseUntil, leaseToken, memId, nowIso, nowIso);
    if (res.changes !== 1) return;
    row = ctx.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(memId);
  } catch {
    return;
  }
  if (!row) return;
  try {
    const remoteScope = mapScopeToRemote(row.scope);
    const pageLimit = 200;
    const maxPages = 5;
    const allRecords = [];
    const seenRecIds = new Set();
    let listTruncated = false;
    let offset = 0;
    for (let page = 0; page < maxPages; page++) {
      const listOut = await callRemoteTool(ctx, "memory_list", {
        scope: remoteScope,
        limit: pageLimit,
        offset,
      });
      if (!listOut || !Array.isArray(listOut.records)) {
        throw new Error("Remote GMA memory_list returned invalid payload (missing records array).");
      }
      const records = listOut.records;
      for (const rec of records) {
        const key = rec?.id ? String(rec.id) : `idx:${allRecords.length}`;
        if (!seenRecIds.has(key)) {
          seenRecIds.add(key);
          allRecords.push(rec);
        }
      }
      if (records.length === 0) {
        if (Boolean(listOut?.truncated)) listTruncated = true;
        break;
      }
      offset += records.length;
      const truncatedFlag = Boolean(listOut?.truncated);
      if (!truncatedFlag && records.length < pageLimit) break;
      if (page + 1 === maxPages && (truncatedFlag || records.length >= pageLimit)) {
        listTruncated = true;
      }
    }

    let snap = null;
    try {
      snap = row.remote_sync_payload_json ? JSON.parse(row.remote_sync_payload_json) : null;
    } catch {
      snap = null;
    }
    const norm = (s) => String(s || "").replace(/\s+/g, " ").trim().toLowerCase();
    const expText = norm(snap?.text ?? redactRemoteStr(ctx, row.text));
    const expCond = norm(snap?.condition ?? (row.condition_text ? redactRemoteStr(ctx, row.condition_text) : ""));
    const expectedKeys = new Set([`mybee:record:${memId}`, `mybee:correct:${memId}`]);
    const matchRec = allRecords.find(
      (r) =>
        r?.id &&
        String(r?.state || "current") !== "withdrawn" &&
        expectedKeys.has(String(r.idempotencyKey || "")),
    );
    if (matchRec?.id) {
      const targetRemoteId = String(matchRec.id);
      const savedRid = ctx.db
        .prepare(`UPDATE gma_memories SET remote_id = ? WHERE id = ? AND sync_lease_token = ?`)
        .run(targetRemoteId, memId, leaseToken);
      if (savedRid.changes !== 1) return;
      await callRemoteTool(ctx, "memory_delete", {
        id: targetRemoteId,
        reason: redactRemoteStr(ctx, reason),
        actor: "human",
      });
      ctx.db
        .prepare(`UPDATE gma_memories SET sync_status = 'withdrawn_synced', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`)
        .run(memId, leaseToken);
      return;
    }

    const ambiguousCandidate = allRecords.some((r) => {
      if (!r?.id || String(r?.state || "current") === "withdrawn" || r.idempotencyKey) return false;
      const rText = norm(r.text);
      const rCond = norm(r.context?.condition || r.condition || "");
      return Boolean(expText) && rText === expText && rCond === expCond;
    });
    if (listTruncated || ambiguousCandidate) {
      ctx.db
        .prepare(
          `UPDATE gma_memories SET sync_status = 'pending_delete_reconcile', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`,
        )
        .run(memId, leaseToken);
      recordAudit(ctx.db, "system", "GMA_ORPHAN_RECONCILE_UNVERIFIED", memId, {
        truncated: listTruncated,
        ambiguousCandidate,
      });
      return;
    }

    ctx.db
      .prepare(`UPDATE gma_memories SET sync_status = 'withdrawn_synced', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ? AND sync_lease_token = ?`)
      .run(memId, leaseToken);
  } catch (err) {
    try {
      ctx.db
        .prepare(
          `UPDATE gma_memories
           SET sync_status = CASE WHEN remote_id != '' THEN 'pending_delete' ELSE 'pending_delete_reconcile' END,
               sync_lease_until = NULL,
               sync_lease_token = NULL
           WHERE id = ? AND sync_lease_token = ?`,
        )
        .run(memId, leaseToken);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", memId, {
        op: "reconcile_withdraw",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export async function recallFromRemote(ctx, { scope, query, tokens = [], limit, strictScopes = null, includeGlobal = true }) {
  const allowedRemoteScopes = new Set(includeGlobal !== false ? ["global", "default"] : []);
  const remoteToLocal = new Map();
  const registerKnownScope = (rawLocal) => {
    const clean = String(rawLocal || "").trim();
    if (!clean) return "";
    const rs = mapScopeToRemote(clean);
    if (rs.startsWith("h.") && !remoteToLocal.has(rs)) {
      remoteToLocal.set(rs, clean);
    }
    return rs;
  };
  const mappedScope = scope ? registerKnownScope(scope) : "";
  if (mappedScope) allowedRemoteScopes.add(mappedScope);
  if (Array.isArray(strictScopes)) {
    for (const s of strictScopes) {
      const rs = registerKnownScope(s);
      if (rs) allowedRemoteScopes.add(rs);
    }
  }
  try {
    if (ctx?.db) {
      for (const row of ctx.db.prepare(`SELECT DISTINCT scope FROM gma_memories`).all()) {
        registerKnownScope(row?.scope);
      }
    }
  } catch {
    // ignore if db unavailable
  }
  const shouldEnforceScope = Boolean(scope) || Array.isArray(strictScopes);

  const redactedQuery = redactRemoteQueryStr(ctx, query || "").replace(/\[REDACTED(?:_[A-Z0-9]+)*\]/gi, " ");
  const rawTokens = Array.isArray(tokens)
    ? tokens
    : redactedQuery.trim().toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const safeTokens = [];
  for (const tok of rawTokens) {
    const safeTok = redactRemoteQueryStr(ctx, tok).trim();
    if (
      !safeTok ||
      /\[REDACTED(?:_[A-Z0-9]+)*\]/i.test(safeTok) ||
      ctx?.vault?.isTrackedSecretInsensitive?.(safeTok)
    ) {
      continue;
    }
    safeTokens.push(safeTok);
  }
  const queries = [];
  for (const safeTok of safeTokens.slice(0, 4)) {
    queries.push(
      callRemoteTool(ctx, "memory_search", {
        query: safeTok,
        limit: Math.max(8, limit),
        hops: 2,
      }),
    );
  }
  queries.push(callRemoteTool(ctx, "memory_list", { scope: mappedScope || (includeGlobal !== false ? "global" : "default"), limit: 6 }));
  if (includeGlobal !== false) {
    queries.push(callRemoteTool(ctx, "memory_list", { scope: "default", limit: 6 }));
    if (mappedScope && mappedScope !== "global") {
      queries.push(callRemoteTool(ctx, "memory_list", { scope: "global", limit: 6 }));
    }
  }

  const results = await Promise.allSettled(queries);
  const recordsById = new Map();
  let anyFulfilled = false;
  for (const res of results) {
    if (res.status === "fulfilled") {
      anyFulfilled = true;
      const recs = Array.isArray(res.value?.records) ? res.value.records : [];
      for (const r of recs) {
        if (r?.id && !recordsById.has(r.id)) recordsById.set(r.id, r);
      }
    }
  }
  if (!anyFulfilled) {
    throw new Error("Remote GMA hub unreachable");
  }

  const mapped = [];
  for (const r of recordsById.values()) {
    const text = String(r?.text || "").trim();
    if (!text) continue;
    const recState = String(r?.state || "current");
    if (recState === "withdrawn" || recState === "superseded" || recState === "candidate") continue;
    const rScope = String(r?.context?.scope || r?.scope || "default");
    if (shouldEnforceScope && !allowedRemoteScopes.has(rScope)) continue;
    const cond = String(r?.context?.condition || r?.condition || "");
    const hay = `${text}\n${cond}`.toLowerCase();
    const matchedTokens = safeTokens.filter((tok) => hay.includes(tok.toLowerCase()));
    const kind = mapKindFromRemote(r.kind);
    const kindBoost = kind === "counterexample" ? 1.7 : kind === "rule" ? 1.2 : 0.9;
    const score = Number((1.8 + kindBoost + matchedTokens.length * 3.0).toFixed(2));
    const matchReason = redactRemoteQueryStr(
      ctx,
      matchedTokens.length > 0
        ? `gma-hub (${matchedTokens.slice(0, 2).map((t) => `'${t}'`).join(", ")} 일치)`
        : "gma-hub 공유 기억",
    );

    const ev = r?.evidence || {};
    const supportCount = Array.isArray(ev.support_groups) ? ev.support_groups.length : 0;
    const opposeCount = Array.isArray(ev.opposition_groups) ? ev.opposition_groups.length : 0;

    mapped.push({
      id: `remote:${r.id}`,
      remoteId: String(r.id),
      idempotencyKey: String(r.idempotencyKey || ""),
      kind,
      scope: unmapRemoteScope(rScope, remoteToLocal),
      text,
      condition: cond,
      provenance: "human",
      state: "active",
      origin: "gma-hub",
      syncStatus: "remote_shared",
      usageStats: {
        injected: Number(ev.usage_count || 0),
        approved: supportCount,
        edited: 0,
        rejected: opposeCount,
      },
      score,
      matchReason,
      createdAt: r.recorded_at || new Date().toISOString(),
      updatedAt: r.recorded_at || new Date().toISOString(),
      links: Array.isArray(r.links) ? r.links : [],
    });
  }
  return mapped;
}
