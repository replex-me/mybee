import { httpError } from "../shared.mjs";

/**
 * Agent-accessible Memory & Situational Context Capabilities.
 * - `memory.recall` (L0): situation-aware active human GMA lookup (local + gma-hub) with attribution callback.
 * - `context.recent_activity` (L0): recent bot runs, L2 human decisions, and today's cross-bot digests.
 * - `memory.propose_candidate` (L1, Undoable): saves an isolated `candidate` (`provenance='agent'`) that NEVER enters active rules until human adoption.
 */
export function createMemoryContextCapabilities() {
  return [
    {
      name: "memory.recall",
      title: "GMA 상황 기억·반례 능동 조회",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["query"],
        properties: {
          query: { type: "string", description: "조회할 인물·도메인·주제·키워드" },
          scope: { type: "string", description: "특정 범위(예: bot:mail-triage, global). 생략 시 현재 봇 + global" },
          limit: { type: "integer", minimum: 1, maximum: 15, description: "최대 반환 건수" },
        },
      },
      execute: async (input, ctx) => {
        const botScope = ctx.bot?.memoryScope || `bot:${ctx.botId}`;
        const scope = input.scope ? String(input.scope).trim() : botScope;
        if (ctx.botId && scope !== botScope && scope !== "global") {
          throw httpError(403, `Bot '${ctx.botId}' cannot recall outside its own scope ('${botScope}') or 'global'.`);
        }
        const limit = Math.max(1, Math.min(15, Number(input.limit || 8)));
        const res = await ctx.gma.recallContext({
          scope,
          query: String(input.query || ""),
          topK: limit,
          hops: 2,
          includeRemote: true,
          includeCandidates: false,
          strictScopes: scope ? [scope] : null,
          includeGlobal: true,
        });
        const rawItems = (res.items || []).map((m) => ({
          id: m.id,
          kind: m.kind,
          scope: m.scope,
          origin: m.origin || "local",
          condition: m.condition || "",
          text: m.text,
          matchReason: m.matchReason || "",
        }));
        const safeItems = ctx.gma?.redactMemoriesForDisplay ? ctx.gma.redactMemoriesForDisplay(rawItems) : rawItems;
        const safeConflicts = ctx.gma?.redactMemoriesForDisplay
          ? ctx.gma.redactMemoriesForDisplay(res.conflicts || [])
          : (res.conflicts || []);
        if (typeof ctx.onMemoriesRecalled === "function" && safeItems.length > 0) {
          ctx.onMemoriesRecalled(safeItems);
        }
        const safeQuery = String(
          ctx.vault?.redactSearchQuery
            ? ctx.vault.redactSearchQuery(String(input.query || ""))
            : ctx.vault
              ? ctx.vault.redactOutput(String(input.query || ""))
              : String(input.query || ""),
        );
        const remoteItems = safeItems.filter((m) => m.origin && m.origin !== "local");
        const out = {
          data: {
            query: safeQuery,
            scope,
            remoteStatus: res.remoteStatus,
            memories: safeItems,
            conflicts: safeConflicts,
          },
          summary: `GMA 기억 조회("${safeQuery.slice(0, 40)}"): ${safeItems.length}건`,
        };
        if (remoteItems.length > 0) {
          out.tainted = true;
          out.taintExcerpt = remoteItems
            .map((m) => `[${m.origin}] ${m.condition ? `${m.condition} | ` : ""}${m.text}`)
            .join("\n")
            .slice(0, 16384);
        }
        return out;
      },
    },
    {
      name: "context.recent_activity",
      title: "최근 실행·결재 결정·공유 브리핑 조회",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: [],
        properties: {
          scope: { type: "string", enum: ["bot", "all"], description: "조회 범위 (bot=현재 봇 중심, all=전체 봇)" },
          limit: { type: "integer", minimum: 1, maximum: 15, description: "항목별 최대 건수" },
        },
      },
      execute: async (input, ctx) => {
        const limit = Math.max(1, Math.min(15, Number(input.limit || 6)));
        const allBots = input?.scope === "all";
        const rawRuns = allBots
          ? ctx.db
              .prepare(
                `SELECT id, bot_id, trigger_type, status, started_at, finished_at, summary, error
                 FROM runs
                 WHERE status != 'filtered_noop'
                   AND source_external_bot_id IS NULL
                   AND NOT EXISTS (
                     SELECT 1 FROM bots b WHERE b.id = runs.bot_id AND json_extract(b.config_json, '$.externalProxy') = 1
                   )
                 ORDER BY started_at DESC LIMIT ?`,
              )
              .all(limit)
          : ctx.db
              .prepare(
                `SELECT id, bot_id, trigger_type, status, started_at, finished_at, summary, error
                 FROM runs
                 WHERE bot_id = ?
                   AND status != 'filtered_noop'
                   AND source_external_bot_id IS NULL
                   AND NOT EXISTS (
                     SELECT 1 FROM bots b WHERE b.id = runs.bot_id AND json_extract(b.config_json, '$.externalProxy') = 1
                   )
                 ORDER BY started_at DESC LIMIT ?`,
              )
              .all(ctx.botId, limit);

        const rawDecisions = (
          allBots
            ? ctx.db
                .prepare(
                  `SELECT id, bot_id, capability, title, summary, display_title, display_summary, status, decision_reason, decided_at, created_at
                   FROM action_tickets
                   WHERE status IN ('executed', 'rejected')
                     AND external_bot_id IS NULL
                     AND NOT EXISTS (
                       SELECT 1 FROM bots b WHERE b.id = action_tickets.bot_id AND json_extract(b.config_json, '$.externalProxy') = 1
                     )
                   ORDER BY COALESCE(decided_at, created_at) DESC LIMIT ?`,
                )
                .all(limit)
            : ctx.db
                .prepare(
                  `SELECT id, bot_id, capability, title, summary, display_title, display_summary, status, decision_reason, decided_at, created_at
                   FROM action_tickets
                   WHERE bot_id = ?
                     AND status IN ('executed', 'rejected')
                     AND external_bot_id IS NULL
                     AND NOT EXISTS (
                       SELECT 1 FROM bots b WHERE b.id = action_tickets.bot_id AND json_extract(b.config_json, '$.externalProxy') = 1
                     )
                   ORDER BY COALESCE(decided_at, created_at) DESC LIMIT ?`,
                )
                .all(ctx.botId, limit)
        ).map((d) => ({
          id: d.id,
          bot_id: d.bot_id,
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
          decision_reason: d.decision_reason,
          decided_at: d.decided_at,
          created_at: d.created_at,
        }));

        const rawDigests = ctx.db
          .prepare(
            `SELECT id, bot_id, digest_slot, title, summary_md, source_kind, created_at
             FROM digest_items
             WHERE COALESCE(source_kind, 'local') NOT IN ('ext_bot', 'local_untrusted')
             ORDER BY created_at DESC LIMIT ?`,
          )
          .all(limit);

        const redact = (v) => (ctx.vault ? ctx.vault.redactOutput(v) : v);
        const runs = redact(rawRuns);
        const decisions = redact(rawDecisions);
        const digests = redact(rawDigests);

        return {
          data: { scope: allBots ? "all" : "bot", runs, decisions, digests },
          taintExcerpt: "",
          summary: `최근 맥락 조회 (${allBots ? "전체" : ctx.botId}): 실행 ${runs.length}건, 결정 ${decisions.length}건, 브리핑 ${digests.length}건`,
        };
      },
    },
    {
      name: "memory.propose_candidate",
      title: "GMA 학습 후보 제안 (승인 대기)",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: false,
      atomicDbL1: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: { type: "string", description: "제안할 기준·관찰·요약 문장 (인간 채택 전까지 활성 규칙으로 주입되지 않음)" },
          kind: { type: "string", enum: ["observation", "preference", "rule", "procedure", "question"], description: "기억 종류" },
          condition: { type: "string", description: "적용 조건 (선택)" },
          scope: { type: "string", description: "범위 (예: bot:file-janitor, global)" },
          reason: { type: "string", description: "제안 근거 요약" },
        },
      },
      executeSync: (input, ctx) => {
        const preRedact = (val) => {
          const s = String(val ?? "");
          if (!s || !ctx.vault) return s;
          return String(ctx.vault.redactSearchQuery ? ctx.vault.redactSearchQuery(s) : ctx.vault.redactOutput(s));
        };
        const safeText = preRedact(input.text).slice(0, 500);
        const safeCondition = preRedact(input.condition || "").slice(0, 160);
        const safeReason = preRedact(input.reason || "").slice(0, 300);
        const scope = input.scope ? String(input.scope).trim() : ctx.bot?.memoryScope || `bot:${ctx.botId}`;
        const mem = ctx.gma.proposeCandidate({
          scope,
          kind: input.kind || "observation",
          text: safeText,
          condition: safeCondition,
          source: `bot:${ctx.botId}`,
          actor: `bot:${ctx.botId}`,
          rawText: JSON.stringify({ runId: ctx.runId, botId: ctx.botId, reason: safeReason }),
          meta: { runId: ctx.runId, botId: ctx.botId },
        });
        return {
          data: { candidateId: mem.id, state: mem.state, provenance: mem.provenance, scope: mem.scope },
          summary: `GMA 후보 제안 저장(승인 대기): ${safeText.slice(0, 60)}`,
          undoBefore: { candidateId: mem.id },
          undoAfter: { state: "withdrawn" },
        };
      },
      execute: async function (input, ctx) {
        return this.executeSync(input, ctx);
      },
      undo: async (beforeState, _afterState, ctx) => {
        const cur = ctx.gma.getMemory(beforeState.candidateId);
        if (!cur || cur.state === "withdrawn") {
          return "이미 철회된 후보입니다.";
        }
        if (cur.state !== "candidate") {
          throw httpError(409, `Cannot undo candidate proposal: memory '${beforeState.candidateId}' is already '${cur.state}'.`);
        }
        ctx.gma.rejectCandidate(beforeState.candidateId, "L1 Undo로 봇 후보 제안 회수");
        return `제안된 기억 후보 회수: ${beforeState.candidateId}`;
      },
    },
  ];
}
