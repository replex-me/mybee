import crypto from "node:crypto";

/**
 * Create Scheduled Digest capability (L1 reversible addition to morning/evening briefing).
 */
export function createDigestCapabilities() {
  return [
    {
      name: "digest.add_item",
      title: "정시 브리핑 항목 추가",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "summary"],
        properties: {
          title: { type: "string", description: "브리핑 항목 제목" },
          summary: { type: "string", description: "브리핑 본문 요약" },
          slot: { type: "string", enum: ["morning", "evening"], description: "정시 브리핑 시간대" },
        },
      },
      execute: async (input, ctx) => {
        const slot = input.slot === "evening" ? "evening" : "morning";
        const id = crypto.randomUUID();
        const now = new Date().toISOString();
        const rawTitle = String(input.title).slice(0, 140);
        const rawSummary = String(input.summary).slice(0, 4000);
        const safeTitle = ctx.vault ? String(ctx.vault.redactOutput(rawTitle)) : rawTitle;
        const safeSummary = ctx.vault ? String(ctx.vault.redactOutput(rawSummary)) : rawSummary;
        ctx.db
          .prepare(
            `INSERT INTO digest_items (id, run_id, bot_id, digest_slot, title, summary_md, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          )
          .run(id, ctx.runId, ctx.botId, slot, safeTitle, safeSummary, now);
        return {
          data: { digestId: id, slot, title: safeTitle },
          summary: `정시 브리핑(${slot}) 항목 추가: ${safeTitle}`,
          undoBefore: { digestId: id },
          undoAfter: { slot },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        ctx.db.prepare(`DELETE FROM digest_items WHERE id = ?`).run(beforeState.digestId);
        return `브리핑 항목 제거 복원`;
      },
    },
  ];
}
