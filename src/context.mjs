import { localDayStartIso } from "./config.mjs";
import { sanitizeLine } from "./shared.mjs";

const KO_WEEKDAYS = ["일", "월", "화", "수", "목", "금", "토"];

/**
 * ContextAssembler constructs a compact, situational working-memory brief for every CLI run.
 * Combines current local wall-clock time, situation-recalled GMA rules/counterexamples,
 * recent episodic runs/decisions for the bot, cross-bot today's digests, and continuation state.
 */
export class ContextAssembler {
  /**
   * @param {object} params
   * @param {import('node:sqlite').DatabaseSync} params.db
   * @param {import('./gma-bridge.mjs').GmaBridge} params.gma
   * @param {object} params.bot
   * @param {string} [params.runId]
   * @param {string} [params.filterOut]
   * @param {string} [params.userInstruction]
   * @param {object|null} [params.continuation]
   * @param {Date} [params.now]
   */
  async assembleForRun({
    db,
    gma,
    bot,
    runId = "",
    filterOut = "",
    userInstruction = "",
    continuation = null,
    now = new Date(),
  }) {
    const timeContext = buildTimeContext(now, bot.digestSlot);
    const situationQuery = [
      userInstruction || "",
      filterOut || "",
      continuation?.nextInstruction || "",
      continuation?.summary || "",
      bot.role || "",
    ]
      .filter(Boolean)
      .join(" ")
      .slice(0, 1200);

    const recall = await gma.recallContext({
      scope: bot.memoryScope,
      query: situationQuery,
      topK: bot.memoryTopK ?? 8,
      hops: 2,
      includeRemote: true,
      includeCandidates: false,
    });

    const recentRuns = db
      .prepare(
        `SELECT id, trigger_type, status, started_at, finished_at, summary, error, tainted_sources_json
         FROM runs
         WHERE bot_id = ? AND id != ? AND status != 'filtered_noop'
         ORDER BY started_at DESC
         LIMIT 5`,
      )
      .all(bot.id, runId || "")
      .map((r) => ({
        id: r.id,
        triggerType: r.trigger_type,
        status: r.status,
        at: r.finished_at || r.started_at,
        summary: sanitizeShort(r.error || r.summary || r.status, 140),
        hasTaintedSource: hasNonEmptyJsonArray(r.tainted_sources_json),
      }));

    const recentDecisions = db
      .prepare(
        `SELECT id, capability, title, summary, status, decision_reason, decided_at, created_at
         FROM action_tickets
         WHERE bot_id = ? AND status IN ('executed', 'rejected')
         ORDER BY COALESCE(decided_at, created_at) DESC
         LIMIT 5`,
      )
      .all(bot.id)
      .map((t) => ({
        id: t.id,
        capability: t.capability,
        status: t.status,
        at: t.decided_at || t.created_at,
        summary: sanitizeShort(t.summary || t.title, 110),
        reason: sanitizeShort(t.decision_reason || "", 110),
      }));

    const todayStart = localDayStartIso(now);
    const sharedDigests = db
      .prepare(
        `SELECT bot_id, digest_slot, title, summary_md, source_kind, created_at
         FROM digest_items
         WHERE created_at >= ? AND COALESCE(source_kind, 'local') != 'ext_bot'
         ORDER BY created_at DESC
         LIMIT 6`,
      )
      .all(todayStart)
      .map((d) => ({
        botId: d.bot_id,
        slot: d.digest_slot,
        title: sanitizeShort(d.title, 80),
        summary: sanitizeShort(d.summary_md, 110),
        sourceKind: d.source_kind || "local",
        rawText: `${d.title || ""}\n${d.summary_md || ""}`.trim(),
        at: d.created_at,
      }));

    const untrustedContexts = [];
    for (const d of sharedDigests) {
      if (d.sourceKind === "local_untrusted" || d.sourceKind === "ext_bot") {
        untrustedContexts.push({ source: `digest:${d.botId}`, text: d.rawText });
      }
    }
    if (continuation) {
      untrustedContexts.push({
        source: `continuation:${continuation.capability || "unknown"}`,
        text: [continuation.summary || "", continuation.data ? JSON.stringify(continuation.data) : ""].filter(Boolean).join("\n"),
      });
    }

    const pendingRow = db
      .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE status IN ('pending', 'countdown')`)
      .get();

    const assembled = {
      timeContext,
      recalledMemories: recall.items,
      conflicts: recall.conflicts,
      remoteStatus: recall.remoteStatus,
      recentRuns,
      recentDecisions,
      sharedDigests,
      untrustedContexts,
      pendingInboxCount: pendingRow?.cnt || 0,
      continuation: continuation || null,
    };

    return {
      ...assembled,
      brief: formatContextBrief(assembled),
      summaryMeta: {
        localNow: timeContext.formatted,
        recalledCount: recall.items.length,
        conflictCount: recall.conflicts.length,
        remoteStatus: recall.remoteStatus,
        recentRunsCount: recentRuns.length,
        recentDecisionsCount: recentDecisions.length,
        sharedDigestsCount: sharedDigests.length,
        pendingInboxCount: pendingRow?.cnt || 0,
      },
    };
  }
}

/**
 * Format assembled situational context into a bounded, readable Korean prompt brief (~2,400 chars max).
 * @param {object} assembled
 * @returns {string}
 */
export function formatContextBrief(assembled) {
  const sections = [];

  sections.push(
    `현재 시각·환경: ${assembled.timeContext.formatted} (${assembled.timeContext.tz}, 기본 브리핑 슬롯: ${assembled.timeContext.slot}, 대기 중인 결재 티켓: ${assembled.pendingInboxCount}건)`,
  );

  if (assembled.continuation) {
    const c = assembled.continuation;
    sections.push(
      [
        `승인 후 이어받기 컨텍스트 (단계 depth=${c.depth}):`,
        `- 이전 승인 티켓: ${c.capability} — ${sanitizeShort(c.summary, 140)}`,
        c.nextInstruction ? `- 후속 목표: ${sanitizeShort(c.nextInstruction, 240)}` : "",
        c.data ? `- 실행 결과 요약: ${sanitizeShort(JSON.stringify(c.data), 240)}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    );
  }

  const memLines = assembled.recalledMemories.length
    ? assembled.recalledMemories.map((m) => {
        const originTag = m.origin === "gma-hub" ? ", 출처:gma-hub" : "";
        const condTag = m.condition ? `, 조건:${m.condition}` : "";
        const reasonTag = m.matchReason ? ` [${m.matchReason}]` : "";
        return `- (${m.kind}${originTag}${condTag}) ${m.text}${reasonTag}`;
      })
    : ["- (상황에 일치하거나 등록된 인간 승인 GMA 기준 없음)"];
  sections.push(`GMA 기억(상황 회상 · 대표자 기준·반례·교정):\n${memLines.join("\n")}`);

  if (assembled.conflicts?.length) {
    const cLines = assembled.conflicts.slice(0, 3).map(
      (c) => `- [충돌 주의: ${c.relation}] "${sanitizeShort(c.aText, 60)}" <-> "${sanitizeShort(c.bText, 60)}"${c.reason ? ` (${c.reason})` : ""}`,
    );
    sections.push(`상충하는 활성 규칙 알림:\n${cLines.join("\n")}`);
  }

  if (assembled.recentDecisions?.length) {
    const dLines = assembled.recentDecisions.slice(0, 4).map(
      (d) =>
        `- [${d.status === "rejected" ? "거절됨" : "승인 실행"}] ${formatShortClock(d.at)} ${d.capability}: ${d.summary}${d.reason ? ` (사유: ${d.reason})` : ""}`,
    );
    sections.push(`최근 대표자 결재 결정 (중복·재실수 방지용):\n${dLines.join("\n")}`);
  }

  if (assembled.recentRuns?.length) {
    const rLines = assembled.recentRuns.slice(0, 4).map(
      (r) => `- [${r.status}] ${formatShortClock(r.at)}: ${r.summary}`,
    );
    sections.push(`이 봇의 최근 비침묵 실행 이력:\n${rLines.join("\n")}`);
  }

  if (assembled.sharedDigests?.length) {
    const sLines = assembled.sharedDigests.slice(0, 4).map(
      (d) => `- [${d.botId}/${d.slot}] ${d.title}: ${d.summary}`,
    );
    sections.push(`오늘 다른 봇들이 올린 브리핑(공유 맥락):\n${sLines.join("\n")}`);
  }

  const joined = sections.join("\n\n");
  return joined.length > 2600 ? `${joined.slice(0, 2580)}\n...(일부 컨텍스트 생략)` : joined;
}

function buildTimeContext(now, preferredSlot) {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Asia/Seoul";
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  const hh = String(now.getHours()).padStart(2, "0");
  const mm = String(now.getMinutes()).padStart(2, "0");
  const wd = KO_WEEKDAYS[now.getDay()];
  return {
    iso: now.toISOString(),
    tz,
    slot: preferredSlot || (now.getHours() < 14 ? "morning" : "evening"),
    formatted: `${y}-${m}-${d} (${wd}) ${hh}:${mm}`,
  };
}

function formatShortClock(iso) {
  if (!iso) return "";
  try {
    const d = new Date(iso);
    const m = String(d.getMonth() + 1).padStart(2, "0");
    const day = String(d.getDate()).padStart(2, "0");
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    return `${m}/${day} ${hh}:${mm}`;
  } catch {
    return String(iso).slice(0, 16);
  }
}

function sanitizeShort(raw, maxLen) {
  return sanitizeLine(raw, maxLen);
}

function hasNonEmptyJsonArray(raw) {
  if (!raw) return false;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0;
  } catch {
    return false;
  }
}
