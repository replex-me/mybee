import crypto from "node:crypto";

/**
 * Grounded Memory Architecture (GMA) bridge.
 * Stores immutable experience originals, grounded rule/preference memories, and links
 * (supports / contradicts / refines) locally in SQLite, with optional async mirror to gma-hub MCP.
 */
export class GmaBridge {
  /**
   * @param {import('node:sqlite').DatabaseSync} db
   * @param {{ gmaUrl?: string, gmaToken?: string }} [opts]
   */
  constructor(db, opts = {}) {
    this.db = db;
    this.gmaUrl = opts.gmaUrl || "";
    this.gmaToken = opts.gmaToken || "";
  }

  /**
   * Record an immutable experience + linked grounded memory inside an immediate atomic transaction.
   * @param {{ scope: string, kind: string, text: string, condition?: string, source?: string, actor?: string, provenance?: 'human'|'agent', rawText?: string, meta?: object }} params
   * @returns {object}
   */
  record({ scope, kind = "rule", text, condition = "", source = "approval_inbox", actor = "human", provenance = "human", rawText = "", meta = {} }) {
    const cleanText = String(text || "").trim();
    if (!cleanText) throw statusError(400, "Memory text is required.");
    const normProv = actor === "human" || provenance === "human" ? "human" : "agent";
    const now = new Date().toISOString();
    const expId = crypto.randomUUID();
    const memId = crypto.randomUUID();
    const linkId = crypto.randomUUID();

    runInTx(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO gma_experiences (id, scope, source, actor, raw_text, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(expId, scope, source, actor, rawText || cleanText, JSON.stringify(meta), now);

      this.db
        .prepare(
          `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
        )
        .run(memId, kind, scope, cleanText, condition, normProv, now, now);

      this.db
        .prepare(`INSERT INTO gma_links (id, from_id, to_id, relation, reason, created_at) VALUES (?, ?, ?, 'supports', ?, ?)`)
        .run(linkId, expId, memId, `Recorded from ${source}`, now);
    });

    this._mirrorRemote("memory_record", {
      scope,
      kind,
      text: cleanText,
      condition: condition || undefined,
      source,
      actor,
    }).catch(() => {});

    return this.getMemory(memId);
  }

  /**
   * Atomically supersede an active memory with a refined or contradicted version.
   * Prevents fork races when two corrections target the same active memory ID.
   * @param {{ id: string, text: string, condition?: string, relation?: 'refines'|'contradicts', reason?: string, actor?: string }} params
   * @returns {object}
   */
  correct({ id, text, condition, relation = "refines", reason = "User correction", actor = "human" }) {
    const cleanText = String(text || "").trim();
    if (!cleanText) throw statusError(400, "Corrected memory text is required.");
    const nextId = crypto.randomUUID();
    const now = new Date().toISOString();
    let existingScope = "";
    let existingKind = "rule";
    let nextCond = "";

    runInTx(this.db, () => {
      const existing = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
      if (!existing) throw statusError(404, `Memory not found: ${id}`);
      if (existing.state !== "active") {
        throw statusError(409, `Memory ${id} is already '${existing.state}' and cannot be superseded again.`);
      }
      const upd = this.db
        .prepare(`UPDATE gma_memories SET state = 'superseded', updated_at = ? WHERE id = ? AND state = 'active'`)
        .run(now, id);
      if (upd.changes !== 1) {
        throw statusError(409, `Concurrent modification prevented correction of memory ${id}`);
      }
      nextCond = condition !== undefined ? String(condition) : existing.condition_text;
      existingScope = existing.scope;
      existingKind = existing.kind;
      const normProv = actor === "human" ? "human" : existing.provenance || "human";

      this.db
        .prepare(
          `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, state, supersedes_id, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
        )
        .run(nextId, existing.kind, existing.scope, cleanText, nextCond, normProv, id, now, now);

      this.db
        .prepare(`INSERT INTO gma_links (id, from_id, to_id, relation, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
        .run(crypto.randomUUID(), nextId, id, relation, reason, now);
    });

    this._mirrorRemote("memory_record", {
      scope: existingScope,
      kind: existingKind,
      text: cleanText,
      condition: nextCond || undefined,
      source: "kernel_correction",
      actor,
    }).catch(() => {});

    return this.getMemory(nextId);
  }

  /**
   * Withdraw (soft-delete) a memory cleanly inside an atomic transaction.
   * @param {string} id
   * @param {string} [reason]
   * @returns {object}
   */
  withdraw(id, reason = "User withdrew rule") {
    runInTx(this.db, () => {
      const existing = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
      if (!existing) throw statusError(404, `Memory not found: ${id}`);
      if (existing.state === "withdrawn") {
        throw statusError(409, `Memory ${id} is already withdrawn.`);
      }
      const now = new Date().toISOString();
      this.db.prepare(`UPDATE gma_memories SET state = 'withdrawn', updated_at = ? WHERE id = ?`).run(now, id);
      this.db
        .prepare(`INSERT INTO gma_links (id, from_id, to_id, relation, reason, created_at) VALUES (?, ?, ?, 'withdrawn', ?, ?)`)
        .run(crypto.randomUUID(), id, id, reason, now);
    });
    return this.getMemory(id);
  }

  /**
   * Capture a human decision (approve-with-edit or reject+reason) directly as grounded experience + memory.
   * Never interpolates untrusted agent-generated ticket titles into prompt-injected active rules.
   * @param {{ ticket: object, outcome: 'edited_approve'|'rejected', reason?: string }} params
   */
  recordTicketFeedback({ ticket, outcome, reason = "" }) {
    const scope = `bot:${ticket.botId}`;
    const cleanReason = String(reason || "").replace(/[\r\n]+/g, " ").trim().slice(0, 300);
    if (outcome === "rejected") {
      const text = cleanReason
        ? `[금지/예외] ${ticket.capability} 거절: ${cleanReason}`
        : `[금지/예외] ${ticket.capability} 작업 요청이 대표자에 의해 승인되지 않음`;
      return this.record({
        scope,
        kind: "counterexample",
        text,
        condition: `capability=${ticket.capability}`,
        source: "ticket_reject",
        actor: "human",
        provenance: "human",
        rawText: JSON.stringify({ ticketId: ticket.id, rawPayload: ticket.rawPayload, reason: cleanReason }),
        meta: { ticketId: ticket.id, capability: ticket.capability },
      });
    }

    // edited_approve: user edited the payload inline before executing
    const text = `[선호/교정] ${ticket.capability} 작성 시 대표 수정 반영: ${cleanReason || "직접 수정된 형식을 우선 따를 것"}`;
    return this.record({
      scope,
      kind: "preference",
      text,
      condition: `capability=${ticket.capability}`,
      source: "ticket_inline_edit",
      actor: "human",
      provenance: "human",
      rawText: JSON.stringify({
        ticketId: ticket.id,
        before: ticket.rawPayload,
        after: ticket.editedPayload,
      }),
      meta: { ticketId: ticket.id, capability: ticket.capability },
    });
  }

  /**
   * List memories with optional scope, query, and state filter.
   * @param {{ scope?: string, query?: string, includeInactive?: boolean, limit?: number }} [opts]
   * @returns {Array<object>}
   */
  list({ scope = "", query = "", includeInactive = false, limit = 50 } = {}) {
    const conds = [];
    const args = [];
    if (!includeInactive) {
      conds.push(`state = 'active'`);
    }
    if (scope) {
      conds.push(`(scope = ? OR scope = 'global')`);
      args.push(scope);
    }
    if (query) {
      const escaped = query.replace(/[\\%_]/g, "\\$&");
      conds.push(`(text LIKE ? ESCAPE '\\' OR condition_text LIKE ? ESCAPE '\\' OR scope LIKE ? ESCAPE '\\')`);
      const pat = `%${escaped}%`;
      args.push(pat, pat, pat);
    }
    const where = conds.length ? `WHERE ${conds.join(" AND ")}` : "";
    const rows = this.db
      .prepare(`SELECT * FROM gma_memories ${where} ORDER BY updated_at DESC LIMIT ?`)
      .all(...args, Math.min(200, Math.max(1, limit)));
    return rows.map((r) => this._hydrateRow(r));
  }

  /**
   * Build compact prompt context (<= topK rules) for CLI injection before each run.
   * @param {string} scope
   * @param {number} [topK]
   * @returns {Array<{ id: string, kind: string, text: string, condition: string }>}
   */
  getPromptContext(scope, topK = 8) {
    const rows = this.db
      .prepare(
        `SELECT id, kind, text, condition_text FROM gma_memories
         WHERE state = 'active' AND provenance = 'human' AND (scope = ? OR scope = 'global')
         ORDER BY CASE WHEN scope = ? THEN 0 ELSE 1 END, updated_at DESC
         LIMIT ?`,
      )
      .all(scope, scope, Math.max(1, Math.min(20, topK)));
    return rows.map((r) => ({
      id: r.id,
      kind: r.kind,
      text: r.text,
      condition: r.condition_text,
    }));
  }

  /**
   * Fetch single memory with link counts.
   * @param {string} id
   * @returns {object | null}
   */
  getMemory(id) {
    const row = this.db.prepare(`SELECT * FROM gma_memories WHERE id = ?`).get(id);
    return row ? this._hydrateRow(row) : null;
  }

  _hydrateRow(r) {
    const links = this.db
      .prepare(`SELECT id, from_id, to_id, relation, reason, created_at FROM gma_links WHERE to_id = ? OR from_id = ? ORDER BY created_at DESC LIMIT 10`)
      .all(r.id, r.id);
    return {
      id: r.id,
      kind: r.kind,
      scope: r.scope,
      text: r.text,
      condition: r.condition_text,
      state: r.state,
      supersedesId: r.supersedes_id,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      links,
    };
  }

  async _mirrorRemote(toolName, args) {
    if (!this.gmaUrl || !this.gmaToken) return;
    const mappedArgs = { ...args };
    if (mappedArgs.scope) {
      mappedArgs.scope = String(mappedArgs.scope).replace(/[^a-zA-Z0-9_.-]/g, "-").slice(0, 64) || "default";
    }
    if (mappedArgs.kind) {
      const kindMap = {
        rule: "principle",
        preference: "belief",
        counterexample: "observation",
      };
      mappedArgs.kind = kindMap[mappedArgs.kind] || (["observation", "belief", "principle", "goal", "procedure", "question"].includes(mappedArgs.kind) ? mappedArgs.kind : "observation");
    }
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 3000);
    try {
      const resp = await fetch(this.gmaUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          Authorization: `Bearer ${this.gmaToken}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: toolName, arguments: mappedArgs },
        }),
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`Remote GMA mirror HTTP ${resp.status}`);
      }
    } finally {
      clearTimeout(t);
    }
  }
}

function runInTx(db, fn) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const out = fn();
    db.exec("COMMIT");
    return out;
  } catch (err) {
    try {
      db.exec("ROLLBACK");
    } catch {
      // ignore rollback errors
    }
    throw err;
  }
}

function statusError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}
