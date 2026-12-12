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
    const rawSituationQuery = [
      userInstruction || "",
      filterOut || "",
      continuation?.nextInstruction || "",
      continuation?.summary || "",
      bot.role || "",
    ]
      .filter(Boolean)
      .join(" ");
    const redactedSituationQuery = gma?.vault?.redactSearchQuery
      ? gma.vault.redactSearchQuery(rawSituationQuery)
      : (gma?.vault?.redactOutput ? gma.vault.redactOutput(rawSituationQuery) : rawSituationQuery);
    const situationQuery = String(redactedSituationQuery || "").slice(0, 1200);

    const effScope = bot.memoryScope || `bot:${bot.id}`;
    const recall = await gma.recallContext({
      scope: effScope,
      query: situationQuery,
      topK: bot.memoryTopK ?? 8,
      hops: 2,
      includeRemote: true,
      includeCandidates: false,
      strictScopes: [effScope],
      includeGlobal: true,
    });

    const safeRecallItems = gma?.redactMemoriesForDisplay ? gma.redactMemoriesForDisplay(recall.items || []) : (recall.items || []);
    const safeRecallConflicts = gma?.redactMemoriesForDisplay ? gma.redactMemoriesForDisplay(recall.conflicts || []) : (recall.conflicts || []);

    const preRedact = (val) => {
      const s = String(val ?? "");
      if (!s || !gma?.vault) return s;
      return gma.vault.redactSearchQuery
        ? String(gma.vault.redactSearchQuery(s))
        : String(gma.vault.redactOutput(s));
    };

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
        summary: sanitizeShort(preRedact(r.error || r.summary || r.status), 140),
        hasTaintedSource: hasNonEmptyJsonArray(r.tainted_sources_json),
      }));

    const recentDecisions = db
      .prepare(
        `SELECT id, capability, title, summary, display_title, display_summary, status, decision_reason, decided_at, created_at
         FROM action_tickets
         WHERE bot_id = ? AND status IN ('executed', 'rejected')
         ORDER BY COALESCE(decided_at, created_at) DESC
         LIMIT 5`,
      )
      .all(bot.id)
      .map((t) => {
        const hasDisplaySummary = t.display_summary !== null && t.display_summary !== undefined;
        const hasDisplayTitle = t.display_title !== null && t.display_title !== undefined;
        const safeDecisionText = hasDisplaySummary
          ? preRedact(t.display_summary || (hasDisplayTitle ? t.display_title : ""))
          : hasDisplayTitle
            ? preRedact(t.display_title)
            : (t.summary || t.title)
              ? "[REDACTED_LEGACY_UNVERIFIED]"
              : "";
        return {
          id: t.id,
          capability: t.capability,
          status: t.status,
          at: t.decided_at || t.created_at,
          summary: sanitizeShort(safeDecisionText, 110),
          reason: sanitizeShort(preRedact(t.decision_reason || ""), 110),
        };
      });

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
        title: sanitizeShort(preRedact(d.title), 80),
        summary: sanitizeShort(preRedact(d.summary_md), 110),
        sourceKind: d.source_kind || "local",
        rawText: preRedact(`${d.title || ""}\n${d.summary_md || ""}`.trim()),
        at: d.created_at,
      }));

    const untrustedContexts = [];
    for (const m of safeRecallItems || []) {
      if (m?.origin && m.origin !== "local") {
        untrustedContexts.push({
          source: `memory.recall:${m.origin}`,
          text: `${m.condition ? `${m.condition} | ` : ""}${m.text || ""}`.trim(),
        });
      }
    }
    for (const d of sharedDigests) {
      if (d.sourceKind === "local_untrusted" || d.sourceKind === "ext_bot") {
        untrustedContexts.push({ source: `digest:${d.botId}`, text: d.rawText });
      }
    }
    if (continuation) {
      untrustedContexts.push({
        source: `continuation:${continuation.capability || "unknown"}`,
        text: preRedact([continuation.summary || "", continuation.data ? JSON.stringify(continuation.data) : ""].filter(Boolean).join("\n")),
      });
    }

    const pendingRow = db
      .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE status IN ('pending', 'countdown')`)
      .get();

    const assembled = {
      timeContext,
      recalledMemories: safeRecallItems,
      conflicts: safeRecallConflicts,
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
      brief: formatContextBrief(assembled, preRedact),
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
export function formatContextBrief(assembled, redact = null) {
  const applyRedact = (v) => (typeof redact === "function" ? String(redact(String(v ?? ""))) : String(v ?? ""));
  const safeShort = (v, n) => sanitizeShort(applyRedact(v), n);
  const sections = [];

  sections.push(
    `현재 시각·환경: ${assembled.timeContext.formatted} (${assembled.timeContext.tz}, 기본 브리핑 슬롯: ${assembled.timeContext.slot}, 대기 중인 결재 티켓: ${assembled.pendingInboxCount}건)`,
  );

  if (assembled.continuation) {
    const c = assembled.continuation;
    sections.push(
      [
        `승인 후 이어받기 컨텍스트 (단계 depth=${c.depth}):`,
        `- 이전 승인 티켓: ${c.capability} — ${safeShort(c.summary, 140)}`,
        c.nextInstruction ? `- 후속 목표: ${safeShort(c.nextInstruction, 240)}` : "",
        c.data ? `- 실행 결과 요약: ${safeShort(JSON.stringify(c.data), 240)}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
    );
  }

  const memLines = assembled.recalledMemories.length
    ? assembled.recalledMemories.map((m) => {
        const originTag = m.origin === "gma-hub" ? ", 출처:gma-hub" : "";
        const safeCond = applyRedact(m.condition || "");
        const condTag = safeCond ? `, 조건:${safeCond}` : "";
        const safeReason = applyRedact(m.matchReason || "");
        const reasonTag = safeReason ? ` [${safeReason}]` : "";
        return `- (${m.kind}${originTag}${condTag}) ${applyRedact(m.text || "")}${reasonTag}`;
      })
    : ["- (상황에 일치하거나 등록된 인간 승인 GMA 기준 없음)"];
  sections.push(`GMA 기억(상황 회상 · 대표자 기준·반례·교정):\n${memLines.join("\n")}`);

  if (assembled.conflicts?.length) {
    const cLines = assembled.conflicts.slice(0, 3).map(
      (c) => `- [충돌 주의: ${c.relation}] "${safeShort(c.aText, 60)}" <-> "${safeShort(c.bText, 60)}"${c.reason ? ` (${applyRedact(c.reason)})` : ""}`,
    );
    sections.push(`상충하는 활성 규칙 알림:\n${cLines.join("\n")}`);
  }

  if (assembled.recentDecisions?.length) {
    const dLines = assembled.recentDecisions.slice(0, 4).map(
      (d) =>
        `- [${d.status === "rejected" ? "거절됨" : "승인 실행"}] ${formatShortClock(d.at)} ${d.capability}: ${applyRedact(d.summary)}${d.reason ? ` (사유: ${applyRedact(d.reason)})` : ""}`,
    );
    sections.push(`최근 대표자 결재 결정 (중복·재실수 방지용):\n${dLines.join("\n")}`);
  }

  if (assembled.recentRuns?.length) {
    const rLines = assembled.recentRuns.slice(0, 4).map(
      (r) => `- [${r.status}] ${formatShortClock(r.at)}: ${applyRedact(r.summary)}`,
    );
    sections.push(`이 봇의 최근 비침묵 실행 이력:\n${rLines.join("\n")}`);
  }

  if (assembled.sharedDigests?.length) {
    const sLines = assembled.sharedDigests.slice(0, 4).map(
      (d) => `- [${d.botId}/${d.slot}] ${applyRedact(d.title)}: ${applyRedact(d.summary)}`,
    );
    sections.push(`오늘 다른 봇들이 올린 브리핑(공유 맥락):\n${sLines.join("\n")}`);
  }

  const joined = sections.join("\n\n");
  const safeJoined = applyRedact(joined);
  return safeJoined.length > 2600 ? `${safeJoined.slice(0, 2580)}\n...(일부 컨텍스트 생략)` : safeJoined;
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
