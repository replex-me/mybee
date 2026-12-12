import { listBots } from "./bot-loader.mjs";
import { detectClisAsync } from "./cli-runner.mjs";
import { localDayKey, localDayStartIso } from "./config.mjs";
import { isGlobalKillActive } from "./db.mjs";

/**
 * Dashboard overview, bot UI enrichment, filtered-run funnel summary, undo & GMA count helpers.
 */

export async function buildOverview({ db, cfg, broker, adapterRegistry, gma = null, vault = null, listenPort = null, extHubPort = null }) {
  const effectiveVault = vault || broker?.vault || null;
  const inboxPending = typeof broker.countInboxTickets === "function"
    ? broker.countInboxTickets()
    : broker.listInboxTickets().length;
  const bots = listBots(db);
  const now = new Date();
  const day = localDayKey(now);
  const todayStart = localDayStartIso(now);
  const nowIso = now.toISOString();
  const budgetSum = db
    .prepare(`SELECT COALESCE(SUM(cli_runs),0) AS cliRuns, COALESCE(SUM(tool_calls),0) AS toolCalls FROM budget_ledger WHERE day = ?`)
    .get(day);
  const digestCount = db.prepare(`SELECT COUNT(*) AS cnt FROM digest_items WHERE created_at >= ?`).get(todayStart);
  const filteredNoopCount = db.prepare(`SELECT COUNT(*) AS cnt FROM runs WHERE status = 'filtered_noop' AND dry_run = 0 AND started_at >= ?`).get(todayStart);
  const completedCount = db.prepare(`SELECT COUNT(*) AS cnt FROM runs WHERE status = 'completed' AND dry_run = 0 AND started_at >= ?`).get(todayStart);
  const undoAvailable = db.prepare(`SELECT COUNT(*) AS cnt FROM undo_log WHERE reverted_at IS NULL`).get();
  const activeRules = db
    .prepare(`SELECT COUNT(*) AS cnt FROM policy_rules WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?)`)
    .get(nowIso);
  const conflictCount = gma ? gma.listConflicts().length : 0;
  const memCounts = buildMemoryCounts(db, conflictCount);
  const [clis, adapters] = await Promise.all([
    detectClisAsync(cfg),
    adapterRegistry ? adapterRegistry.detectAllAsync(cfg) : Promise.resolve(null),
  ]);

  const hasGlobalKill = isGlobalKillActive(db);
  const topActiveRulesRaw = gma
    ? gma
        .list({ state: "active", limit: 5, offset: 0 })
        .map((m) => ({ id: m.id, scope: m.scope, kind: m.kind, text: m.text }))
    : [];
  const topActiveRules = gma
    ? gma.redactMemoriesForDisplay(topActiveRulesRaw)
    : effectiveVault
      ? effectiveVault.redactOutput(topActiveRulesRaw)
      : topActiveRulesRaw;
  const effectiveExtPort = extHubPort ?? cfg.extHubPort ?? 0;
  const externalBotsActive =
    db.prepare(`SELECT COUNT(*) AS cnt FROM external_bots WHERE enabled = 1 AND revoked_at IS NULL`).get()?.cnt || 0;

  return {
    ok: true,
    quiet: inboxPending === 0,
    globalKilled: hasGlobalKill,
    countdownMs: cfg.countdownMs,
    sessionCookieDays: cfg.sessionCookieDays,
    node: { host: cfg.host, port: listenPort ?? cfg.port },
    extHub: {
      enabled: Boolean(effectiveExtPort > 0 || cfg.extHubPort > 0),
      host: cfg.extHubHost || "127.0.0.1",
      port: effectiveExtPort,
      publicUrl: cfg.extHubPublicUrl || "",
    },
    topActiveRules,
    counts: {
      inboxPending,
      botsEnabled: bots.filter((b) => b.enabled && !b.killed).length,
      botsKilled: bots.filter((b) => b.killed).length,
      botsTotal: bots.length,
      externalBotsActive,
      todayCliRuns: budgetSum?.cliRuns || 0,
      todayFilteredNoop: filteredNoopCount?.cnt || 0,
      todayCompleted: completedCount?.cnt || 0,
      todayDigests: digestCount?.cnt || 0,
      undoAvailable: undoAvailable?.cnt || 0,
      memoriesActive: memCounts.active,
      memoriesCandidate: memCounts.candidate,
      memoriesConflict: memCounts.conflict,
      activePolicyRules: activeRules?.cnt || 0,
    },
    clis,
    adapters,
  };
}

export function redactRunRow(vault, row) {
  if (!row || typeof row !== "object") return row;
  const out = { ...row };
  for (const field of ["summary", "filter_output", "filterOutput", "error"]) {
    if (typeof out[field] === "string") {
      out[field] = vault.redactOutput(out[field]);
    }
  }
  if (out.taintedSources !== undefined) {
    out.taintedSources = vault.redactOutput(out.taintedSources);
  }
  return out;
}

export function enrichBotsForUi(db, bots, registry, vault) {
  const recentStmt = db.prepare(
    `SELECT id, status, trigger_type, dry_run, cli_used, started_at, finished_at, summary
     FROM runs WHERE bot_id = ? ORDER BY started_at DESC LIMIT 7`,
  );
  const levelOrder = { L0: 0, L1: 1, L2: 2, L3: 3 };
  return bots.map((b) => {
    const rawRuns = recentStmt.all(b.id);
    const recentRuns = rawRuns
      .slice()
      .reverse()
      .map((r) =>
        redactRunRow(vault, {
          id: r.id,
          status: r.status,
          triggerType: r.trigger_type,
          dryRun: Boolean(r.dry_run),
          cliUsed: r.cli_used,
          startedAt: r.started_at,
          finishedAt: r.finished_at,
          summary: r.summary,
        }),
      );
    const capEntries = Object.entries(b.config?.capabilityLevels || {}).sort(
      (a, b2) => (levelOrder[a[1]] ?? 9) - (levelOrder[b2[1]] ?? 9),
    );
    const stepsSummary = [];
    if (b.filterCmd) {
      stepsSummary.push({ label: "0원 1차 필터", capability: "stage1_filter", level: "FILTER" });
    }
    for (const [capName, lvl] of capEntries) {
      const capMeta = registry.get(capName);
      stepsSummary.push({
        label: capMeta?.title || capName,
        capability: capName,
        level: lvl,
      });
    }
    return {
      ...b,
      recentRuns,
      stepsSummary,
    };
  });
}

export function buildFilteredSummary(db) {
  const todayStart = localDayStartIso();
  const sevenDaysAgo = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
  const todayRows = db
    .prepare(`SELECT status, dry_run FROM runs WHERE started_at >= ? AND source_external_bot_id IS NULL`)
    .all(todayStart);
  let todayFiltered = 0;
  let todayLlm = 0;
  let todayChecks = 0;
  for (const r of todayRows) {
    if (r.dry_run) continue;
    todayChecks += 1;
    if (r.status === "filtered_noop") todayFiltered += 1;
    else if (r.status !== "budget_halted") todayLlm += 1;
  }
  const byBotRows = db
    .prepare(
      `SELECT bot_id,
              COUNT(*) AS total_checks,
              SUM(CASE WHEN status = 'filtered_noop' THEN 1 ELSE 0 END) AS filtered_noop,
              SUM(CASE WHEN status NOT IN ('filtered_noop', 'budget_halted') THEN 1 ELSE 0 END) AS llm_runs,
              MAX(started_at) AS last_run_at
       FROM runs WHERE started_at >= ? AND dry_run = 0 AND source_external_bot_id IS NULL GROUP BY bot_id ORDER BY total_checks DESC`,
    )
    .all(sevenDaysAgo);

  return {
    today: {
      totalChecks: todayChecks,
      filteredNoop: todayFiltered,
      llmRuns: todayLlm,
    },
    byBot: byBotRows.map((r) => ({
      botId: r.bot_id,
      totalChecks: r.total_checks || 0,
      filteredNoop: r.filtered_noop || 0,
      llmRuns: r.llm_runs || 0,
      lastRunAt: r.last_run_at || null,
    })),
  };
}

export function buildUndoStats(db) {
  const row = db
    .prepare(
      `SELECT SUM(CASE WHEN reverted_at IS NULL THEN 1 ELSE 0 END) AS available,
              SUM(CASE WHEN reverted_at IS NOT NULL AND reverted_at NOT IN ('reverting', 'revert_unknown') THEN 1 ELSE 0 END) AS reverted
       FROM undo_log`,
    )
    .get();
  return {
    available: row?.available || 0,
    reverted: row?.reverted || 0,
  };
}

export function buildMemoryCounts(db, conflictCount) {
  const total = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories`).get()?.cnt || 0;
  const active = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'active'`).get()?.cnt || 0;
  const candidate = db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE state = 'candidate'`).get()?.cnt || 0;
  return {
    total,
    active,
    candidate,
    conflict: conflictCount,
  };
}

export function listCapabilitiesSummary(registry) {
  const arr = [];
  for (const cap of registry.values()) {
    arr.push({
      name: cap.name,
      title: cap.title,
      defaultLevel: cap.defaultLevel,
      hardLocked: Boolean(cap.hardLocked),
      irreversible: Boolean(cap.irreversible),
      externalEffect: Boolean(cap.externalEffect),
    });
  }
  return arr;
}
