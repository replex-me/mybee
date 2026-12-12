import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { localDayKey } from "./config.mjs";
import { isGlobalKillActive, recordAudit, runInTx } from "./db.mjs";
import { LEVELS } from "./policy.mjs";

const BOT_ID_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;

/**
 * Load declarative bot definitions (`*.yaml`, `*.yml`, `*.json` or `<bot>/bot.yaml`) into SQLite `bots` table.
 * Rejects duplicate IDs, prototype pollution, non-integer budgets, and invalid capability levels.
 * Logs audit events when declarative bot config hashes change on disk.
 *
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} botsDir
 * @param {{ workspaceRoot?: string }} [opts]
 * @returns {Array<object>}
 */
export function loadBotsFromDir(db, botsDir, opts = {}) {
  if (!botsDir || !fs.existsSync(botsDir)) return [];
  const entries = fs.readdirSync(botsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  const resolvedBotsDir = path.resolve(botsDir);
  const loaded = [];
  const seenIds = new Set();
  const skippedPaths = new Set();

  const haltMatchingBotsOnInvalidLocalOnly = (filePath, spec, rawText) => {
    const resolvedFile = path.resolve(filePath);
    const fileDir = path.dirname(resolvedFile);
    let candId = spec && typeof spec.id === "string" ? spec.id.trim().toLowerCase() : "";
    if (!candId && rawText) {
      const idMatch = String(rawText).match(/(?:^|[\s{,])["']?id["']?[ \t]*:[ \t]*["']?([a-z0-9][a-z0-9._-]{0,63})["']?/im);
      if (idMatch) candId = idMatch[1].trim().toLowerCase();
    }
    const reqAllowCloud =
      spec?.cli?.allow_cloud !== undefined
        ? spec.cli.allow_cloud
        : spec?.cli?.allowCloud !== undefined
          ? spec.cli.allowCloud
          : spec?.allow_cloud !== undefined
            ? spec.allow_cloud
            : spec?.allowCloud;
    const rawHasInvalidLocalOnly = (() => {
      const lines = String(rawText || "").split(/\r?\n/);
      for (const rawLine of lines) {
        const cleanLine = stripComment(rawLine).trim();
        if (!cleanLine) continue;
        if (/["']?allow_?[Cc]loud["']?/i.test(cleanLine)) {
          if (!/(?:^|[\s{,])["']?allow_?[Cc]loud["']?[ \t]*:[ \t]*true(?=[ \t]*(?:[,}]|$))/i.test(cleanLine)) {
            return true;
          }
        }
      }
      return false;
    })();
    const requestedLocalOnly =
      (reqAllowCloud !== undefined && reqAllowCloud !== true) ||
      ((!spec || reqAllowCloud === undefined) && rawHasInvalidLocalOnly);
    const nowIso = new Date().toISOString();
    const haltStmt = db.prepare(
      `UPDATE bots
       SET enabled = 0,
           killed = 1,
           killed_by = CASE WHEN killed = 1 AND killed_by IN ('global', 'individual') THEN killed_by ELSE 'invalid_config' END,
           was_enabled_before_kill = CASE WHEN killed = 1 AND killed_by IN ('global', 'individual') THEN was_enabled_before_kill ELSE 0 END,
           cli_primary = 'ollama',
           cli_fallback = '',
           config_json = ?,
           updated_at = ?
       WHERE id = ?`,
    );
    for (const r of db.prepare(`SELECT id, enabled, killed, killed_by, was_enabled_before_kill, config_json FROM bots`).all()) {
      if (seenIds.has(r.id)) continue;
      let cfg = {};
      try {
        cfg = JSON.parse(r.config_json || "{}");
      } catch {
        cfg = {};
      }
      if (cfg?.externalProxy === true) continue;
      if (r.id.startsWith("ext-")) {
        const extId = r.id.slice(4);
        let hasExtRow = null;
        try {
          hasExtRow = db.prepare(`SELECT id FROM external_bots WHERE id = ?`).get(extId);
        } catch (err) {
          if (!String(err?.message || "").includes("no such table")) throw err;
        }
        if (hasExtRow) continue;
      }
      const src = cfg?.sourcePath ? path.resolve(cfg.sourcePath) : "";
      const sameBotSubdir = Boolean(src && fileDir !== resolvedBotsDir && path.dirname(src) === fileDir);
      const ownedByOtherLiveFile = Boolean(src && src !== resolvedFile && !sameBotSubdir && fs.existsSync(src));
      const ownsThisFile = Boolean((src && src === resolvedFile) || sameBotSubdir);
      const matchesById = Boolean(candId && r.id === candId && !ownedByOtherLiveFile && requestedLocalOnly);
      if (ownsThisFile || matchesById) {
        const preInvalidState = cfg?.invalidLocalOnlyConfig
          ? cfg.preInvalidState || null
          : {
              enabled: r.enabled ? 1 : 0,
              killed: r.killed ? 1 : 0,
              killedBy: String(r.killed_by || ""),
              wasEnabledBeforeKill: r.was_enabled_before_kill ? 1 : 0,
            };
        const nextCfg = {
          ...cfg,
          allowCloud: false,
          invalidLocalOnlyConfig: true,
          ...(preInvalidState ? { preInvalidState } : {}),
          runtime:
            cfg?.runtime && typeof cfg.runtime === "object"
              ? { ...cfg.runtime, adapter: "native", provider: "ollama" }
              : cfg?.runtime || null,
        };
        haltStmt.run(JSON.stringify(nextCfg), nowIso, r.id);
        try {
          recordAudit(db, "system", "BOT_LOCAL_ONLY_HALTED_ON_INVALID_CONFIG", r.id, { filePath });
        } catch {
          // ignore audit errors if minimal test DB
        }
      }
    }
  };

  for (const ent of entries) {
    if (ent.isSymbolicLink()) continue;
    let filePath = null;
    if (ent.isFile() && /\.(ya?ml|json)$/i.test(ent.name)) {
      filePath = path.join(botsDir, ent.name);
    } else if (ent.isDirectory()) {
      for (const cand of ["bot.yaml", "bot.yml", "bot.json", "config.yaml"]) {
        const p = path.join(botsDir, ent.name, cand);
        if (fs.existsSync(p)) {
          filePath = p;
          break;
        }
      }
    }
    if (!filePath) continue;

    let rawText = "";
    let parsedSpec = null;
    try {
      rawText = fs.readFileSync(filePath, "utf8");
      parsedSpec = filePath.endsWith(".json") ? JSON.parse(rawText) : parseSimpleYaml(rawText);
      const bot = normalizeBotSpec(parsedSpec, filePath, opts.workspaceRoot);
      if (seenIds.has(bot.id)) {
        throw new Error(`Duplicate bot id '${bot.id}' in ${filePath}`);
      }
      upsertBotDefinition(db, bot);
      seenIds.add(bot.id);
      loaded.push(getBot(db, bot.id));
    } catch (err) {
      haltMatchingBotsOnInvalidLocalOnly(filePath, parsedSpec, rawText);
      const msg = err instanceof Error ? err.message : String(err);
      const isSecurityViolation =
        err?.code === "BOT_SECURITY_VIOLATION" ||
        msg.includes("allow_cloud=false") ||
        msg.includes("must not reside inside workspaceRoot");
      if (!isSecurityViolation) {
        skippedPaths.add(path.resolve(filePath));
        console.error(`[mybee] skipping bot file '${filePath}': ${msg}`);
        try {
          recordAudit(db, "system", "BOT_LOAD_SKIPPED", path.basename(filePath), {
            filePath,
            reason: msg,
          });
        } catch {
          // ignore audit errors if minimal test DB
        }
        continue;
      }
      throw err;
    }
  }

  const existingRows = db.prepare(`SELECT id, enabled, config_json FROM bots`).all();
  const nowIso = new Date().toISOString();
  const disableStmt = db.prepare(
    `UPDATE bots SET enabled = 0, was_enabled_before_kill = 0, updated_at = ? WHERE id = ? AND (enabled = 1 OR was_enabled_before_kill = 1)`,
  );
  for (const r of existingRows) {
    if (seenIds.has(r.id)) continue;
    let cfg = {};
    try {
      cfg = JSON.parse(r.config_json || "{}");
    } catch {
      cfg = {};
    }
    if (cfg?.externalProxy === true) continue;
    const src = cfg?.sourcePath ? path.resolve(cfg.sourcePath) : "";
    if (src && !skippedPaths.has(src) && (src === resolvedBotsDir || src.startsWith(resolvedBotsDir + path.sep))) {
      disableStmt.run(nowIso, r.id);
    }
  }

  return loaded;
}

/**
 * Upsert declarative fields of a bot definition into SQLite without clobbering user runtime enabled/killed switches.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {object} bot
 */
export function upsertBotDefinition(db, bot) {
  runInTx(db, () => {
    const existing = db.prepare(`SELECT id, enabled, killed, killed_by, config_sha256, config_json FROM bots WHERE id = ?`).get(bot.id);
    let existingCfg = null;
    if (existing?.config_json) {
      try {
        existingCfg = JSON.parse(existing.config_json);
        if (existingCfg?.externalProxy === true) {
          const conflictErr = new Error(`Cannot overwrite external bot proxy '${bot.id}' with a local bot definition.`);
          conflictErr.code = "EXT_PROXY_CONFLICT";
          throw conflictErr;
        }
      } catch (err) {
        if (err?.code === "EXT_PROXY_CONFLICT" || (err instanceof Error && err.message.startsWith("Cannot overwrite external bot proxy"))) {
          throw err;
        }
      }
    }
    if (!bot.config?.externalProxy && bot.id.startsWith("ext-")) {
      const extId = bot.id.slice(4);
      let hasExtRow = null;
      try {
        hasExtRow = db.prepare(`SELECT id FROM external_bots WHERE id = ?`).get(extId);
      } catch (err) {
        if (!String(err?.message || "").includes("no such table")) throw err;
      }
      if (hasExtRow) {
        const conflictErr = new Error(`Cannot overwrite external bot proxy '${bot.id}' with a local bot definition.`);
        conflictErr.code = "EXT_PROXY_CONFLICT";
        throw conflictErr;
      }
    }
    const now = new Date().toISOString();
    const recoverInvalidLocalOnly = Boolean(existing && existingCfg?.invalidLocalOnlyConfig === true);
    let globalKilled = isGlobalKillActive(db);
    if (recoverInvalidLocalOnly && globalKilled) {
      let kvVal = null;
      try {
        kvVal = db.prepare(`SELECT value FROM kv_meta WHERE key = 'global_kill_active'`).get()?.value ?? null;
      } catch {
        kvVal = null;
      }
      if (kvVal === "0") {
        const otherRealGlobal = db
          .prepare(`SELECT config_json FROM bots WHERE killed = 1 AND killed_by = 'global' AND id != ?`)
          .all(bot.id)
          .some((r) => {
            try {
              return JSON.parse(r.config_json || "{}")?.invalidLocalOnlyConfig !== true;
            } catch {
              return true;
            }
          });
        if (!otherRealGlobal) {
          globalKilled = false;
        }
      }
    }
    const preState = recoverInvalidLocalOnly && existingCfg?.preInvalidState && typeof existingCfg.preInvalidState === "object"
      ? existingCfg.preInvalidState
      : null;
    const liveIndividualKill = Boolean(
      existing?.killed === 1 && existing?.killed_by && !["global", "invalid_config"].includes(existing.killed_by),
    );
    const keepIndividualKill =
      liveIndividualKill || Boolean(preState?.killed && preState.killedBy && preState.killedBy !== "global");
    const keptKilledBy = liveIndividualKill ? existing.killed_by : preState?.killedBy || "individual";
    const enabledVal = existing
      ? recoverInvalidLocalOnly
        ? keepIndividualKill || globalKilled
          ? 0
          : preState
            ? (preState.killedBy === "global" ? preState.wasEnabledBeforeKill : preState.enabled)
              ? 1
              : 0
            : bot.enabled
              ? 1
              : 0
        : existing.enabled
      : globalKilled
        ? 0
        : bot.enabled
          ? 1
          : 0;
    const killedVal = existing
      ? recoverInvalidLocalOnly
        ? keepIndividualKill || globalKilled
          ? 1
          : 0
        : existing.killed
      : globalKilled
        ? 1
        : 0;
    const killedByVal = existing
      ? recoverInvalidLocalOnly
        ? keepIndividualKill
          ? keptKilledBy
          : globalKilled
            ? "global"
            : ""
        : existing.killed_by || ""
      : globalKilled
        ? "global"
        : "";
    const wasEnabledVal =
      recoverInvalidLocalOnly && globalKilled
        ? keepIndividualKill
          ? 0
          : preState
            ? (preState.killed ? preState.wasEnabledBeforeKill : preState.enabled)
              ? 1
              : 0
            : bot.enabled
              ? 1
              : 0
        : globalKilled && bot.enabled
          ? 1
          : 0;

    if (existing && existing.config_sha256 && existing.config_sha256 !== bot.configSha256) {
      recordAudit(db, "system", "BOT_CONFIG_CHANGED", bot.id, {
        prevSha256: existing.config_sha256,
        nextSha256: bot.configSha256,
      });
    }

    const mergedConfig = {
      ...bot.config,
      capabilityLevels: applyCapabilityOverrides(db, bot.id, { ...(bot.config?.capabilityLevels || {}) }),
    };
    delete mergedConfig.invalidLocalOnlyConfig;
    delete mergedConfig.preInvalidState;

    db.prepare(
      `INSERT INTO bots (
        id, name, role, cli_primary, cli_fallback, schedule, filter_cmd,
        daily_run_cap, max_tool_calls, max_consecutive_errors,
        memory_scope, memory_top_k, output_mode, digest_slot,
        enabled, killed, killed_by, was_enabled_before_kill, prerequisite, config_json, config_sha256, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        name = excluded.name,
        role = excluded.role,
        cli_primary = excluded.cli_primary,
        cli_fallback = excluded.cli_fallback,
        schedule = excluded.schedule,
        filter_cmd = excluded.filter_cmd,
        daily_run_cap = excluded.daily_run_cap,
        max_tool_calls = excluded.max_tool_calls,
        max_consecutive_errors = excluded.max_consecutive_errors,
        memory_scope = excluded.memory_scope,
        memory_top_k = excluded.memory_top_k,
        output_mode = excluded.output_mode,
        digest_slot = excluded.digest_slot,
        enabled = CASE WHEN ? = 1 THEN excluded.enabled ELSE bots.enabled END,
        killed = CASE WHEN ? = 1 THEN excluded.killed ELSE bots.killed END,
        killed_by = CASE WHEN ? = 1 THEN excluded.killed_by ELSE bots.killed_by END,
        was_enabled_before_kill = CASE WHEN ? = 1 THEN excluded.was_enabled_before_kill ELSE bots.was_enabled_before_kill END,
        prerequisite = excluded.prerequisite,
        config_json = excluded.config_json,
        config_sha256 = excluded.config_sha256,
        updated_at = excluded.updated_at`,
    ).run(
      bot.id,
      bot.name,
      bot.role,
      bot.cliPrimary,
      bot.cliFallback,
      bot.schedule,
      bot.filterCmd,
      bot.dailyRunCap,
      bot.maxToolCalls,
      bot.maxConsecutiveErrors,
      bot.memoryScope,
      bot.memoryTopK,
      bot.outputMode,
      bot.digestSlot,
      enabledVal,
      killedVal,
      killedByVal,
      wasEnabledVal,
      bot.prerequisite,
      JSON.stringify(mergedConfig),
      bot.configSha256,
      now,
      recoverInvalidLocalOnly ? 1 : 0,
      recoverInvalidLocalOnly ? 1 : 0,
      recoverInvalidLocalOnly ? 1 : 0,
      recoverInvalidLocalOnly ? 1 : 0,
    );
  });
}

/**
 * Apply persistent operator capability tightenings monotonically over declared bot capabilities.
 * Never introduces capabilities absent from `capLevels` (fail-closed allowlist).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} botId
 * @param {Record<string, string>} capLevels
 * @returns {Record<string, string>}
 */
export function applyCapabilityOverrides(db, botId, capLevels) {
  const out = { ...(capLevels || {}) };
  try {
    const rows = db.prepare(`SELECT capability, level FROM bot_capability_overrides WHERE bot_id = ?`).all(botId);
    for (const ov of rows) {
      if (!Object.hasOwn(out, ov.capability)) continue;
      const curIdx = LEVELS.indexOf(String(out[ov.capability]).toUpperCase());
      const ovIdx = LEVELS.indexOf(String(ov.level).toUpperCase());
      if (ovIdx > curIdx && ovIdx !== -1) {
        out[ov.capability] = LEVELS[ovIdx];
      }
    }
  } catch {
    // Graceful fallback if overrides table is not initialized yet
  }
  return out;
}

/**
 * Fetch hydrated bot record by id.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} id
 */
export function getBot(db, id) {
  const r = db.prepare(`SELECT * FROM bots WHERE id = ?`).get(id);
  if (!r) return null;
  const day = localDayKey();
  const ledger = db.prepare(`SELECT cli_runs, tool_calls, consecutive_errors FROM budget_ledger WHERE bot_id = ? AND day = ?`).get(id, day);
  const parsedCfg = JSON.parse(r.config_json || "{}");
  parsedCfg.capabilityLevels = applyCapabilityOverrides(db, id, parsedCfg.capabilityLevels || {});
  return {
    id: r.id,
    name: r.name,
    role: r.role,
    cliPrimary: r.cli_primary,
    cliFallback: r.cli_fallback,
    schedule: r.schedule,
    filterCmd: r.filter_cmd,
    dailyRunCap: r.daily_run_cap,
    maxToolCalls: r.max_tool_calls,
    maxConsecutiveErrors: r.max_consecutive_errors,
    memoryScope: r.memory_scope,
    memoryTopK: r.memory_top_k,
    outputMode: r.output_mode,
    digestSlot: r.digest_slot,
    enabled: Boolean(r.enabled),
    killed: Boolean(r.killed),
    prerequisite: r.prerequisite,
    config: parsedCfg,
    todayUsage: {
      cliRuns: ledger?.cli_runs || 0,
      toolCalls: ledger?.tool_calls || 0,
      consecutiveErrors: Math.max(r.consecutive_errors || 0, ledger?.consecutive_errors || 0),
    },
    updatedAt: r.updated_at,
  };
}

/**
 * List all bots ordered cleanly.
 * @param {import('node:sqlite').DatabaseSync} db
 */
export function listBots(db, opts = {}) {
  const includeExternalProxies = Boolean(opts?.includeExternalProxies);
  const all = db
    .prepare(`SELECT id FROM bots ORDER BY enabled DESC, id ASC`)
    .all()
    .map((r) => getBot(db, r.id))
    .filter(Boolean);
  return includeExternalProxies ? all : all.filter((b) => !b.config?.externalProxy);
}

function normalizeBotSpec(spec, sourcePath, workspaceRoot = "") {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
    const invalidErr = new Error(`Bot specification in ${sourcePath} must be an object/mapping.`);
    invalidErr.code = "BOT_SPEC_INVALID";
    throw invalidErr;
  }
  const id = String(spec.id || spec.name || path.basename(sourcePath).replace(/\.(ya?ml|json)$/i, ""))
    .trim()
    .toLowerCase();
  if (!BOT_ID_RE.test(id)) {
    throw new Error(`Invalid bot id '${id}' in ${sourcePath} (must match ${BOT_ID_RE})`);
  }
  if ((spec.externalProxy || spec.external_proxy) && id.startsWith("ext-")) {
    const conflictErr = new Error(`Cannot overwrite external bot proxy '${id}' via local bot YAML in ${sourcePath}`);
    conflictErr.code = "EXT_PROXY_CONFLICT";
    throw conflictErr;
  }
  const baseDir = path.dirname(sourcePath);

  let filterCmd = spec.trigger?.filter || spec.stage1Filter || spec.filter_cmd || "";
  if (filterCmd && filterCmd.startsWith("./")) {
    filterCmd = path.resolve(baseDir, filterCmd);
  } else if (filterCmd) {
    filterCmd = path.resolve(filterCmd);
  }

  if (filterCmd && workspaceRoot && fs.existsSync(workspaceRoot)) {
    const wsReal = fs.realpathSync(workspaceRoot);
    const fReal = fs.existsSync(filterCmd) ? fs.realpathSync(filterCmd) : filterCmd;
    if (fReal === wsReal || fReal.startsWith(wsReal + path.sep)) {
      const secErr = new Error(`Filter script for '${id}' must not reside inside workspaceRoot.`);
      secErr.code = "BOT_SECURITY_VIOLATION";
      throw secErr;
    }
  }

  for (const secName of ["cli", "runtime", "trigger", "memory", "output", "budget"]) {
    const secVal = spec[secName];
    if (secVal !== undefined && secVal !== null && (typeof secVal !== "object" || Array.isArray(secVal))) {
      const secErr = new Error(
        `Invalid non-object '${secName}' configuration for '${id}' in ${sourcePath} (expected mapping object)`,
      );
      secErr.code = "BOT_SECURITY_VIOLATION";
      throw secErr;
    }
  }
  const rawAllowCloud =
    spec.cli?.allow_cloud !== undefined
      ? spec.cli.allow_cloud
      : spec.cli?.allowCloud !== undefined
        ? spec.cli.allowCloud
        : spec.allow_cloud !== undefined
          ? spec.allow_cloud
          : spec.allowCloud;
  if (rawAllowCloud !== undefined && typeof rawAllowCloud !== "boolean") {
    const secErr = new Error(
      `Invalid non-boolean allow_cloud '${rawAllowCloud}' for '${id}' in ${sourcePath} (expected boolean true/false)`,
    );
    secErr.code = "BOT_SECURITY_VIOLATION";
    throw secErr;
  }
  const allowCloud = rawAllowCloud !== undefined ? rawAllowCloud : true;
  const cliPrimary = String(spec.cli?.primary || spec.cliPrimary || (allowCloud ? "claude" : "ollama"))
    .trim()
    .toLowerCase();
  const hasExplicitFallback = spec.cli?.fallback !== undefined || spec.cliFallback !== undefined;
  const cliFallback = String(
    hasExplicitFallback ? (spec.cli?.fallback ?? spec.cliFallback ?? "") : allowCloud ? "codex" : "",
  )
    .trim()
    .toLowerCase();
  const rawRuntimeAdapter =
    spec.runtime && typeof spec.runtime === "object"
      ? String(spec.runtime.adapter || "native").trim().toLowerCase()
      : "";

  if (!allowCloud) {
    if (cliPrimary !== "ollama" && cliPrimary !== "auto") {
      const secErr = new Error(`Local-only bot '${id}' (allow_cloud=false) cannot use cloud CLI '${cliPrimary}' in ${sourcePath}`);
      secErr.code = "BOT_SECURITY_VIOLATION";
      throw secErr;
    }
    if (cliFallback && cliFallback !== "ollama") {
      const secErr = new Error(`Local-only bot '${id}' (allow_cloud=false) cannot configure cloud fallback '${cliFallback}' in ${sourcePath}`);
      secErr.code = "BOT_SECURITY_VIOLATION";
      throw secErr;
    }
    if (rawRuntimeAdapter === "paseo") {
      const secErr = new Error(`Local-only bot '${id}' (allow_cloud=false) cannot use Paseo adapter in ${sourcePath}`);
      secErr.code = "BOT_SECURITY_VIOLATION";
      throw secErr;
    }
  }

  const capLevels = {};
  if (Array.isArray(spec.capabilities)) {
    for (const c of spec.capabilities) {
      if (!c || typeof c.name !== "string" || typeof c.level !== "string") {
        throw new Error(`Invalid capability entry in ${sourcePath}`);
      }
      const lvl = String(c.level).toUpperCase();
      if (!LEVELS.includes(lvl)) throw new Error(`Invalid capability level '${lvl}' for ${c.name} in ${sourcePath}`);
      capLevels[c.name] = lvl;
    }
  } else if (spec.capabilities && typeof spec.capabilities === "object") {
    for (const [k, v] of Object.entries(spec.capabilities)) {
      const lvl = String(v).toUpperCase();
      if (!LEVELS.includes(lvl)) throw new Error(`Invalid capability level '${lvl}' for ${k} in ${sourcePath}`);
      capLevels[k] = lvl;
    }
  }

  const dailyRunCap = assertBoundInt(
    spec.budget?.max_cli_runs_per_day ?? spec.dailyRunCap ?? 24,
    1,
    500,
    "budget.max_cli_runs_per_day",
    sourcePath,
  );
  const maxToolCalls = assertBoundInt(
    spec.budget?.max_tool_calls_per_run ?? spec.maxToolCalls ?? 8,
    1,
    50,
    "budget.max_tool_calls_per_run",
    sourcePath,
  );
  const maxConsecutiveErrors = assertBoundInt(
    spec.budget?.max_consecutive_errors ?? spec.maxConsecutiveErrors ?? 3,
    1,
    20,
    "budget.max_consecutive_errors",
    sourcePath,
  );
  const memoryTopK = assertBoundInt(
    spec.memory?.inject_top_k ?? 8,
    0,
    20,
    "memory.inject_top_k",
    sourcePath,
  );

  const allowedFeedUrls = Array.isArray(spec.trigger?.allowed_feeds || spec.allowedFeedUrls)
    ? (spec.trigger?.allowed_feeds || spec.allowedFeedUrls).map(String)
    : [];
  const allowedFeedDomains = Array.isArray(spec.trigger?.allowed_domains || spec.allowedFeedDomains)
    ? (spec.trigger?.allowed_domains || spec.allowedFeedDomains).map((d) => String(d).toLowerCase())
    : [];

  let runtimeSpec = null;
  if (spec.runtime && typeof spec.runtime === "object") {
    const adapter = String(spec.runtime.adapter || "native").trim().toLowerCase();
    if (!["native", "paseo", "hermes", "auto"].includes(adapter)) {
      throw new Error(`Invalid runtime.adapter '${adapter}' in ${sourcePath}`);
    }
    runtimeSpec = {
      adapter,
      provider: spec.runtime.provider ? String(spec.runtime.provider).trim() : "",
      model: spec.runtime.model ? String(spec.runtime.model).trim() : "",
      workspace: spec.runtime.workspace ? String(spec.runtime.workspace).trim() : "",
      host: spec.runtime.host ? String(spec.runtime.host).trim() : "",
      interactive: Boolean(spec.runtime.interactive),
    };
  }

  const config = {
    promptTemplate: String(spec.prompt || spec.promptTemplate || ""),
    filterArgs: Array.isArray(spec.trigger?.args) ? spec.trigger.args : [],
    capabilityLevels: capLevels,
    allowedFeedUrls,
    allowedFeedDomains,
    continueOnApprove: spec.continue_on_approve || spec.continueOnApprove || null,
    dryRunSample: spec.dryRunSample || null,
    allowCloud,
    runtime: runtimeSpec,
    sourcePath,
  };

  const hash = crypto.createHash("sha256").update(JSON.stringify({ id, filterCmd, config }));
  if (filterCmd && fs.existsSync(filterCmd)) {
    try {
      hash.update(fs.readFileSync(filterCmd));
    } catch {
      // ignore unreadable hash
    }
  }

  return {
    id,
    name: String(spec.displayName || spec.name || id),
    role: String(spec.role || ""),
    cliPrimary,
    cliFallback,
    schedule: String(spec.trigger?.cron || spec.schedule || ""),
    filterCmd: String(filterCmd),
    dailyRunCap,
    maxToolCalls,
    maxConsecutiveErrors,
    memoryScope: String(spec.memory?.scope || `bot:${id}`),
    memoryTopK,
    outputMode: String(spec.output?.mode || spec.outputMode || "inbox"),
    digestSlot: String(spec.output?.digest_slot || spec.digestSlot || "morning"),
    enabled: Boolean(spec.enabled),
    prerequisite: String(spec.prerequisite || ""),
    config,
    configSha256: hash.digest("hex"),
  };
}

function assertBoundInt(raw, min, max, label, sourcePath) {
  const num = Number(raw);
  if (!Number.isInteger(num) || num < min || num > max) {
    throw new Error(`Invalid integer for ${label} (${raw}, expected ${min}..${max}) in ${sourcePath}`);
  }
  return num;
}

/**
 * Minimal zero-dependency YAML parser supporting scalars, nested maps, and lists of scalars/objects.
 * Designed specifically for declarative `bot.yaml` definitions.
 * @param {string} text
 * @returns {object}
 */
export function parseSimpleYaml(text) {
  const lines = String(text || "").split(/\r?\n/);
  const root = {};
  const stack = [{ indent: -1, container: root, parent: null, key: null }];

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = stripComment(raw).trim();
    if (!trimmed) continue;
    const indent = raw.search(/\S/);
    if (indent > 0 && raw.slice(0, indent).includes("\t")) {
      throw new Error(`Invalid YAML tab indentation at line ${i + 1}: ${trimmed}`);
    }
    const isListItem = trimmed === "-" || trimmed.startsWith("- ");

    while (stack.length > 1) {
      const top = stack[stack.length - 1];
      if (isListItem && top.key && (top.container === null || Array.isArray(top.container)) && indent >= top.indent) {
        break;
      }
      if (indent < top.indent || (indent === top.indent && !(isListItem && top.container === null))) {
        const popped = stack.pop();
        if (popped && popped.container === null && popped.parent && popped.key) {
          popped.parent[popped.key] = null;
        }
      } else {
        break;
      }
    }

    const frame = stack[stack.length - 1];

    if (isListItem) {
      if (frame.container === null && frame.parent && frame.key) {
        frame.container = [];
        frame.parent[frame.key] = frame.container;
      }
      if (!Array.isArray(frame.container)) {
        throw new Error(`Invalid YAML list indentation at line ${i + 1}: ${trimmed}`);
      }
      const itemBody = trimmed.slice(2).trim();
      const colonIdx = findColon(itemBody);
      if (colonIdx !== -1) {
        const obj = {};
        const k = assertSafeYamlKey(itemBody.slice(0, colonIdx).trim(), i + 1);
        const v = itemBody.slice(colonIdx + 1).trim();
        frame.container.push(obj);
        if (v === "") {
          stack.push({ indent, container: obj });
          stack.push({ indent: indent + 1, container: null, parent: obj, key: k });
        } else {
          obj[k] = parseScalar(v);
          stack.push({ indent, container: obj });
        }
      } else if (itemBody === "") {
        const obj = {};
        frame.container.push(obj);
        stack.push({ indent, container: obj });
      } else {
        frame.container.push(parseScalar(itemBody));
      }
      continue;
    }

    if (frame.container === null && frame.parent && frame.key) {
      frame.container = {};
      frame.parent[frame.key] = frame.container;
    }

    const colonIdx = findColon(trimmed);
    if (colonIdx === -1) {
      throw new Error(`Malformed YAML mapping entry at line ${i + 1}: ${trimmed}`);
    }
    const key = assertSafeYamlKey(trimmed.slice(0, colonIdx).trim(), i + 1);
    const rest = trimmed.slice(colonIdx + 1).trim();

    if (rest === "|" || rest === ">") {
      const baseIndent = indent;
      const block = [];
      while (i + 1 < lines.length) {
        const next = lines[i + 1];
        const nextIndent = next.search(/\S/);
        if (next.trim() === "") {
          block.push("");
          i++;
          continue;
        }
        if (nextIndent > baseIndent) {
          block.push(next.slice(baseIndent + 2));
          i++;
        } else {
          break;
        }
      }
      frame.container[key] = block.join(rest === ">" ? " " : "\n").trim();
    } else if (rest === "") {
      stack.push({ indent, container: null, parent: frame.container, key });
    } else if (rest.startsWith("[") && rest.endsWith("]")) {
      try {
        const parsedArr = JSON.parse(rest);
        assertSafeYamlObjectKeys(parsedArr, i + 1);
        frame.container[key] = parsedArr;
      } catch (jsonErr) {
        if (String(jsonErr?.message || "").includes("Forbidden YAML key")) throw jsonErr;
        const inner = rest.slice(1, -1).trim();
        frame.container[key] = inner ? inner.split(",").map((s) => parseScalar(s.trim())) : [];
      }
    } else if (rest.startsWith("{") && rest.endsWith("}")) {
      try {
        const parsedMap = JSON.parse(rest);
        assertSafeYamlObjectKeys(parsedMap, i + 1);
        frame.container[key] = parsedMap;
      } catch (jsonErr) {
        if (String(jsonErr?.message || "").includes("Forbidden YAML key")) throw jsonErr;
        throw new Error(`Unsupported inline YAML mapping at line ${i + 1}: ${rest}`);
      }
    } else {
      frame.container[key] = parseScalar(rest);
    }
  }
  while (stack.length > 1) {
    const popped = stack.pop();
    if (popped && popped.container === null && popped.parent && popped.key) {
      popped.parent[popped.key] = null;
    }
  }
  return root;
}

function assertSafeYamlObjectKeys(val, lineNo) {
  if (!val || typeof val !== "object") return;
  if (Array.isArray(val)) {
    for (const item of val) assertSafeYamlObjectKeys(item, lineNo);
    return;
  }
  for (const k of Object.getOwnPropertyNames(val)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") {
      throw new Error(`Forbidden YAML key '${k}' at line ${lineNo}`);
    }
    assertSafeYamlObjectKeys(val[k], lineNo);
  }
}

function assertSafeYamlKey(key, lineNo) {
  let clean = String(key || "").trim();
  if (clean.startsWith('"') || clean.startsWith("'")) {
    if (clean.length < 2 || clean[clean.length - 1] !== clean[0]) {
      throw new Error(`Malformed quoted YAML key '${key}' at line ${lineNo}`);
    }
    if (clean[0] === '"') {
      try {
        clean = JSON.parse(clean);
      } catch {
        throw new Error(`Malformed double-quoted YAML key '${key}' at line ${lineNo}`);
      }
    } else {
      clean = clean.slice(1, -1).replace(/''/g, "'");
    }
  }
  if (!clean || clean === "__proto__" || clean === "constructor" || clean === "prototype") {
    throw new Error(`Forbidden YAML key '${key}' at line ${lineNo}`);
  }
  return clean;
}

function stripComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === "#" && !inSingle && !inDouble) {
      if (i === 0 || /\s/.test(line[i - 1])) return line.slice(0, i);
    }
  }
  return line;
}

function findColon(str) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === ":" && !inSingle && !inDouble && (i + 1 === str.length || str[i + 1] === " " || str[i + 1] === "\t")) return i;
  }
  return -1;
}

function parseScalar(raw) {
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    return raw.slice(1, -1);
  }
  if (raw.startsWith("{")) {
    throw new Error(`Unsupported unquoted YAML flow brace syntax: ${raw}`);
  }
  if (raw === "true") return true;
  if (raw === "false") return false;
  if (raw === "null") return null;
  if (/^-?\d+(\.\d+)?$/.test(raw)) return Number(raw);
  return raw;
}
