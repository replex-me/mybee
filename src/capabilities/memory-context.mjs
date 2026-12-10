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
        const limit = Math.max(1, Math.min(15, Number(input.limit || 8)));
        const res = await ctx.gma.recallContext({
          scope,
          query: String(input.query || ""),
          topK: limit,
          hops: 2,
          includeRemote: true,
          includeCandidates: false,
        });
        if (typeof ctx.onMemoriesRecalled === "function" && res.items.length > 0) {
          ctx.onMemoriesRecalled(res.items);
        }
        return {
          data: {
            query: input.query,
            scope,
            remoteStatus: res.remoteStatus,
            memories: res.items.map((m) => ({
              id: m.id,
              kind: m.kind,
              scope: m.scope,
              origin: m.origin || "local",
              condition: m.condition || "",
              text: m.text,
              matchReason: m.matchReason || "",
            })),
            conflicts: res.conflicts,
          },
          summary: `GMA 기억 조회("${String(input.query).slice(0, 40)}"): ${res.items.length}건`,
        };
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
        const runs = allBots
          ? ctx.db
              .prepare(
                `SELECT id, bot_id, trigger_type, status, started_at, finished_at, summary, error
                 FROM runs WHERE status != 'filtered_noop' ORDER BY started_at DESC LIMIT ?`,
              )
              .all(limit)
          : ctx.db
              .prepare(
                `SELECT id, bot_id, trigger_type, status, started_at, finished_at, summary, error
                 FROM runs WHERE bot_id = ? AND status != 'filtered_noop' ORDER BY started_at DESC LIMIT ?`,
              )
              .all(ctx.botId, limit);

        const decisions = allBots
          ? ctx.db
              .prepare(
                `SELECT id, bot_id, capability, title, summary, status, decision_reason, decided_at, created_at
                 FROM action_tickets WHERE status IN ('executed', 'rejected') ORDER BY COALESCE(decided_at, created_at) DESC LIMIT ?`,
              )
              .all(limit)
          : ctx.db
              .prepare(
                `SELECT id, bot_id, capability, title, summary, status, decision_reason, decided_at, created_at
                 FROM action_tickets WHERE bot_id = ? AND status IN ('executed', 'rejected') ORDER BY COALESCE(decided_at, created_at) DESC LIMIT ?`,
              )
              .all(ctx.botId, limit);

        const digests = ctx.db
          .prepare(
            `SELECT id, bot_id, digest_slot, title, summary_md, source_kind, created_at
             FROM digest_items
             WHERE COALESCE(source_kind, 'local') != 'ext_bot'
             ORDER BY created_at DESC LIMIT ?`,
          )
          .all(limit);

        const taintExcerpt = digests
          .filter((d) => d.source_kind === "local_untrusted" || d.source_kind === "ext_bot")
          .map((d) => `${d.title} ${d.summary_md}`)
          .join("\n")
          .slice(0, 16384);

        return {
          data: { scope: allBots ? "all" : "bot", runs, decisions, digests },
          taintExcerpt,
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
      execute: async (input, ctx) => {
        const scope = input.scope ? String(input.scope).trim() : ctx.bot?.memoryScope || `bot:${ctx.botId}`;
        const mem = ctx.gma.proposeCandidate({
          scope,
          kind: input.kind || "observation",
          text: String(input.text).slice(0, 500),
          condition: String(input.condition || "").slice(0, 160),
          source: `bot:${ctx.botId}`,
          actor: `bot:${ctx.botId}`,
          rawText: JSON.stringify({ runId: ctx.runId, botId: ctx.botId, reason: String(input.reason || "").slice(0, 300) }),
          meta: { runId: ctx.runId, botId: ctx.botId },
        });
        return {
          data: { candidateId: mem.id, state: mem.state, provenance: mem.provenance, scope: mem.scope },
          summary: `GMA 후보 제안 저장(승인 대기): ${String(input.text).slice(0, 60)}`,
          undoBefore: { candidateId: mem.id },
          undoAfter: { state: "withdrawn" },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        const cur = ctx.gma.getMemory(beforeState.candidateId);
        if (!cur || cur.state === "withdrawn") {
          return "이미 철회된 후보입니다.";
        }
        ctx.gma.rejectCandidate(beforeState.candidateId, "L1 Undo로 봇 후보 제안 회수");
        return `제안된 기억 후보 회수: ${beforeState.candidateId}`;
      },
    },
  ];
}
