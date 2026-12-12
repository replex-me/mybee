import crypto from "node:crypto";

/**
 * Create Scheduled Digest capability (L1 reversible addition to morning/evening briefing).
 */
export function createDigestCapabilities() {
  const addItemSync = (input, ctx) => {
    const slot = input.slot === "evening" ? "evening" : "morning";
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const rawTitle = String(input.title).slice(0, 140);
    const rawSummary = String(input.summary).slice(0, 4000);
    const safeTitle = ctx.vault ? String(ctx.vault.redactOutput(rawTitle)) : rawTitle;
    const safeSummary = ctx.vault ? String(ctx.vault.redactOutput(rawSummary)) : rawSummary;
    const sourceKind = ctx.tainted ? "local_untrusted" : "local";
    const suggestedActionJson = input.suggestedPrompt
      ? JSON.stringify({
          label: "후속 작업 시키기",
          prompt: ctx.vault ? String(ctx.vault.redactOutput(String(input.suggestedPrompt).slice(0, 400))) : String(input.suggestedPrompt).slice(0, 400),
        })
      : null;
    ctx.db
      .prepare(
        `INSERT INTO digest_items (id, run_id, bot_id, digest_slot, title, summary_md, source_kind, suggested_action_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, ctx.runId, ctx.botId, slot, safeTitle, safeSummary, sourceKind, suggestedActionJson, now);
    return {
      data: { digestId: id, slot, title: safeTitle },
      summary: `정시 브리핑(${slot}) 항목 추가: ${safeTitle}`,
      undoBefore: { digestId: id },
      undoAfter: { slot },
    };
  };
  return [
    {
      name: "digest.add_item",
      title: "정시 브리핑 항목 추가",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      atomicDbL1: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "summary"],
        properties: {
          title: { type: "string", maxLength: 140, description: "브리핑 항목 제목" },
          summary: { type: "string", maxLength: 4000, description: "브리핑 본문 요약" },
          slot: { type: "string", enum: ["morning", "evening"], description: "정시 브리핑 시간대" },
          suggestedPrompt: { type: "string", maxLength: 400, description: "브리핑에서 1탭 실행할 후속 지시문 (선택)" },
        },
      },
      executeSync: addItemSync,
      execute: async (input, ctx) => addItemSync(input, ctx),
      undo: async (beforeState, _afterState, ctx) => {
        ctx.db.prepare(`DELETE FROM digest_items WHERE id = ?`).run(beforeState.digestId);
        return `브리핑 항목 제거 복원`;
      },
    },
  ];
}
