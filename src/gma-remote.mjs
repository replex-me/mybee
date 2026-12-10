import { recordAudit } from "./db.mjs";

/**
 * Remote `gma-hub` MCP JSON-RPC client and schema mapper for Grounded Memory Architecture.
 */

export function mapScopeToRemote(scope) {
  const s = String(scope || "global").replace(/[^a-zA-Z0-9_.-]/g, "-").slice(0, 64);
  return s || "default";
}

export function unmapRemoteScope(remoteScope) {
  if (remoteScope.startsWith("bot-")) return `bot:${remoteScope.slice(4)}`;
  return remoteScope;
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

export async function callRemoteTool({ gmaUrl, gmaToken, fetcher = globalThis.fetch }, toolName, args) {
  if (!gmaUrl || !gmaToken) return null;
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), 2000);
  try {
    const resp = await fetcher(gmaUrl, {
      method: "POST",
      redirect: "manual",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        Authorization: `Bearer ${gmaToken}`,
      },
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

export async function syncRecordToRemote(ctx, memId, { scope, kind, text, condition, source, actor }) {
  if (!ctx.gmaUrl || !ctx.gmaToken) return;
  try {
    const out = await callRemoteTool(ctx, "memory_record", {
      scope: mapScopeToRemote(scope),
      kind: mapKindToRemote(kind),
      text,
      condition: condition || undefined,
      source,
      actor,
    });
    const remoteId = out?.id ? String(out.id) : "";
    const cur = ctx.db.prepare(`SELECT state FROM gma_memories WHERE id = ?`).get(memId);
    if (cur?.state === "withdrawn" && remoteId) {
      ctx.db.prepare(`UPDATE gma_memories SET remote_id = ? WHERE id = ?`).run(remoteId, memId);
      await syncDeleteToRemote(ctx, memId, remoteId, "withdrawn_before_remote_sync");
      return;
    }
    ctx.db
      .prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = ? WHERE id = ? AND state != 'withdrawn'`)
      .run(remoteId, remoteId ? "synced" : "synced_no_id", memId);
  } catch (err) {
    try {
      ctx.db.prepare(`UPDATE gma_memories SET sync_status = 'sync_failed' WHERE id = ? AND state != 'withdrawn'`).run(memId);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", memId, {
        op: "record",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export async function syncCorrectionToRemote(ctx, nextId, prevRow, { text, condition, reason, actor }) {
  if (!ctx.gmaUrl || !ctx.gmaToken) return;
  try {
    if (prevRow.remote_id) {
      const out = await callRemoteTool(ctx, "memory_correct", {
        id: prevRow.remote_id,
        text,
        condition: condition || undefined,
        kind: mapKindToRemote(prevRow.kind),
        scope: mapScopeToRemote(prevRow.scope),
        reason,
        actor,
      });
      const remoteId = out?.id ? String(out.id) : prevRow.remote_id;
      const cur = ctx.db.prepare(`SELECT state FROM gma_memories WHERE id = ?`).get(nextId);
      if (cur?.state === "withdrawn" && remoteId) {
        ctx.db.prepare(`UPDATE gma_memories SET remote_id = ? WHERE id = ?`).run(remoteId, nextId);
        await syncDeleteToRemote(ctx, nextId, remoteId, "withdrawn_before_remote_sync");
        return;
      }
      ctx.db.prepare(`UPDATE gma_memories SET remote_id = ?, sync_status = 'synced' WHERE id = ? AND state != 'withdrawn'`).run(remoteId, nextId);
    } else {
      await syncRecordToRemote(ctx, nextId, {
        scope: prevRow.scope,
        kind: prevRow.kind,
        text,
        condition,
        source: "kernel_correction",
        actor,
      });
    }
  } catch (err) {
    try {
      ctx.db.prepare(`UPDATE gma_memories SET sync_status = 'sync_failed' WHERE id = ?`).run(nextId);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", nextId, {
        op: "correct",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export async function syncDeleteToRemote(ctx, memId, remoteId, reason) {
  if (!ctx.gmaUrl || !ctx.gmaToken || !remoteId) return;
  try {
    await callRemoteTool(ctx, "memory_delete", { id: remoteId, reason, actor: "human" });
    ctx.db.prepare(`UPDATE gma_memories SET sync_status = 'withdrawn_synced' WHERE id = ?`).run(memId);
  } catch (err) {
    try {
      ctx.db.prepare(`UPDATE gma_memories SET sync_status = 'sync_failed' WHERE id = ?`).run(memId);
      recordAudit(ctx.db, "system", "GMA_REMOTE_SYNC_FAILED", memId, {
        op: "withdraw",
        error: String(err?.message || err).slice(0, 240),
      });
    } catch {
      // ignore if DB already closed during forced shutdown
    }
  }
}

export async function recallFromRemote(ctx, { scope, query, tokens = [], limit }) {
  const allowedRemoteScopes = new Set(["global", "default"]);
  const mappedScope = scope ? mapScopeToRemote(scope) : "";
  if (mappedScope) allowedRemoteScopes.add(mappedScope);

  const cleanTokens = Array.isArray(tokens)
    ? tokens
    : String(query || "").trim().toLowerCase().split(/\s+/).filter(Boolean).slice(0, 8);
  const queries = [];
  for (const tok of cleanTokens.slice(0, 4)) {
    queries.push(
      callRemoteTool(ctx, "memory_search", {
        query: tok,
        limit: Math.max(8, limit),
        hops: 2,
      }),
    );
  }
  queries.push(callRemoteTool(ctx, "memory_list", { scope: mappedScope || "global", limit: 6 }));
  queries.push(callRemoteTool(ctx, "memory_list", { scope: "default", limit: 6 }));
  if (mappedScope && mappedScope !== "global") {
    queries.push(callRemoteTool(ctx, "memory_list", { scope: "global", limit: 6 }));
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
    if (scope && !allowedRemoteScopes.has(rScope)) continue;
    const cond = String(r?.context?.condition || r?.condition || "");
    const hay = `${text}\n${cond}`.toLowerCase();
    const matchedTokens = cleanTokens.filter((tok) => hay.includes(tok.toLowerCase()));
    const kind = mapKindFromRemote(r.kind);
    const kindBoost = kind === "counterexample" ? 1.7 : kind === "rule" ? 1.2 : 0.9;
    const score = Number((1.8 + kindBoost + matchedTokens.length * 3.0).toFixed(2));
    const matchReason =
      matchedTokens.length > 0
        ? `gma-hub (${matchedTokens.slice(0, 2).map((t) => `'${t}'`).join(", ")} 일치)`
        : "gma-hub 공유 기억";

    const ev = r?.evidence || {};
    const supportCount = Array.isArray(ev.support_groups) ? ev.support_groups.length : 0;
    const opposeCount = Array.isArray(ev.opposition_groups) ? ev.opposition_groups.length : 0;

    mapped.push({
      id: `remote:${r.id}`,
      remoteId: String(r.id),
      kind,
      scope: unmapRemoteScope(rScope),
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
