import crypto from "node:crypto";
import path from "node:path";
import { normalizeSingleEmail } from "./capabilities/mail.mjs";
import { recordAudit, runInTx } from "./db.mjs";
import { rememberTrustedDomains } from "./risk.mjs";
import { httpError, normalizeKey, safeParseJson } from "./shared.mjs";

export const LEVELS = Object.freeze(["L0", "L1", "L2", "L3"]);
const DOMAIN_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;
const SERVICE_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,80}$/;

/**
 * Evaluate effective execution policy level (L0~L3) fail-closed for a bot + capability + payload.
 * L3 hard blocks cannot be overridden by promoted rules or bot overrides.
 * Bot overrides can only tighten restriction (>= defaultLevel).
 * Unlisted feed URLs and tainted external targets escalate unconditionally to L2.
 *
 * @param {object} params
 * @param {import('node:sqlite').DatabaseSync} params.db
 * @param {object} params.bot
 * @param {object} params.capabilityMeta
 * @param {object} params.payload
 * @param {Array<object>} [params.riskSignals]
 * @param {Array<object>} [params.taintedSources]
 * @returns {{ level: 'L0'|'L1'|'L2'|'L3', reason: string, ruleId: string|null }}
 */
export function evaluatePolicy({ db, bot, capabilityMeta, payload, riskSignals = [], taintedSources = [] }) {
  // 1. Immutable L3 baseline
  if (capabilityMeta.defaultLevel === "L3" || capabilityMeta.hardLocked) {
    return { level: "L3", reason: "Capability is permanently hard-locked (L3)", ruleId: null };
  }

  // 2. Fail-closed per-bot allowlist: bot MUST explicitly declare this capability
  const botCapLevels = bot?.config?.capabilityLevels;
  if (!botCapLevels || typeof botCapLevels !== "object" || !Object.hasOwn(botCapLevels, capabilityMeta.name)) {
    return { level: "L3", reason: `Capability '${capabilityMeta.name}' not explicitly allowed on bot`, ruleId: null };
  }

  // Bot override can ONLY tighten policy (>= defaultLevel), never downgrade L2 -> L1 or L1 -> L0
  let level = capabilityMeta.defaultLevel;
  let reason = `Default capability policy (${level})`;
  const configured = botCapLevels[capabilityMeta.name];
  if (configured && LEVELS.includes(configured) && LEVELS.indexOf(configured) >= LEVELS.indexOf(capabilityMeta.defaultLevel)) {
    level = configured;
    reason = configured === capabilityMeta.defaultLevel ? reason : `Bot policy tightened (${level})`;
  }

  // 3. Unlisted web feed URLs must require human L2 approval (prevents L0 HTTP query exfiltration)
  const hasUnlistedFeed = riskSignals.some((s) => s.code === "unlisted_feed_url");
  if (hasUnlistedFeed && (level === "L0" || level === "L1")) {
    return {
      level: "L2",
      reason: "Escalated to L2 because URL is outside bot/host feed allowlist",
      ruleId: null,
    };
  }

  // 4. Unconditionally block L0/L1 external mutations when target came from untrusted input.
  // Read-only allowlisted web.fetch_feed is permitted at L0 ONLY when it is allowlisted,
  // no non-feed untrusted sources were read in the session, and the URL came directly from stage1_filter.
  const hasTaintHigh = riskSignals.some((s) => s.code === "tainted_recipient_or_url");
  if (hasTaintHigh && (level === "L0" || level === "L1")) {
    if (capabilityMeta.externalEffect) {
      return {
        level: "L2",
        reason: "Escalated to L2 because recipient/URL originated from untrusted external content",
        ruleId: null,
      };
    }
    if (capabilityMeta.name === "web.fetch_feed") {
      const onlyFeedSources = taintedSources.every(
        (s) => s.capability === "stage1_filter" || s.capability === "web.fetch_feed",
      );
      const stage1Blob = normalizeMatchText(
        taintedSources.filter((s) => s.capability === "stage1_filter").map((s) => s.excerpt || "").join("\n"),
      );
      const targetUrl = normalizeMatchText(payload?.url || "");
      const fromStage1 = Boolean(targetUrl && stage1Blob && stage1Blob.includes(targetUrl));
      if (hasUnlistedFeed || !onlyFeedSources || !fromStage1) {
        return {
          level: "L2",
          reason: "Escalated to L2 because URL originated from untrusted external content outside stage1 allowlisted feed",
          ruleId: null,
        };
      }
    }
  }

  // 5. Narrow promoted rules (only promote L2 -> L1, never downgrade L3; domain wildcards disabled after untrusted read)
  const hasExternalUntrustedRead = taintedSources.some((s) => s.capability !== "stage1_filter");
  if (level === "L2" && !hasTaintHigh && !hasUnlistedFeed) {
    const now = new Date().toISOString();
    const rows = db
      .prepare(
        `SELECT id, level, match_condition_json FROM policy_rules
         WHERE enabled = 1 AND capability = ? AND bot_id = ?
           AND (expires_at IS NULL OR expires_at > ?)
         ORDER BY created_at DESC`,
      )
      .all(capabilityMeta.name, bot.id, now);

    for (const row of rows) {
      if (row.level !== "L1") continue;
      const cond = safeJson(row.match_condition_json, {});
      // Prevent broad domain rules from firing during an externally tainted run unless exact email was promoted
      if (hasExternalUntrustedRead && cond.toDomain && !cond.toEmail) continue;
      if (matchesCondition(cond, payload)) {
        return {
          level: "L1",
          reason: "Promoted to L1 by explicit user trust condition",
          ruleId: row.id,
        };
      }
    }
  }

  return { level, reason, ruleId: null };
}

/**
 * Validate optional L1 trust-promotion lease duration in hours (1..8760 = 1 year max).
 * Rejects non-finite, zero/negative, or >8760 values consistently with HTTP 400.
 * @param {unknown} rawHours
 * @returns {number | undefined}
 */
export function normalizePromoteHours(rawHours) {
  if (rawHours === undefined || rawHours === null || rawHours === "") return undefined;
  const hrs = Number(rawHours);
  if (!Number.isFinite(hrs) || hrs <= 0 || hrs > 8760) {
    throw policyErr(400, `Invalid promoteHours/expiresInHours (must be 1..8760): ${rawHours}`);
  }
  return Math.max(1, Math.round(hrs));
}

/**
 * Validate narrow trust promotion conditions and expiry cleanly BEFORE countdown or side-effect execution.
 * Throws policy errors with explicit HTTP 400/403 status codes.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ botId: string, capability: string, condition: object, ticketId?: string|null, payloadOverride?: object|null, capabilityMeta: object, expiresInDays?: number, expiresInHours?: number }} params
 * @returns {{ sanitized: object, expiresAt: string }}
 */
export function validatePromoteSpec(
  db,
  {
    botId,
    capability,
    condition,
    ticketId = null,
    payloadOverride = null,
    capabilityMeta,
    expiresInDays = 30,
    expiresInHours = undefined,
    requireBotExists = false,
  },
) {
  if (!botId || botId === "*") {
    throw policyErr(400, "Trust promotion must target a specific botId (wildcard '*' is forbidden).");
  }
  const existingBotRow = db.prepare(`SELECT id, config_json FROM bots WHERE id = ?`).get(botId);
  if (requireBotExists && !existingBotRow) {
    throw policyErr(404, `Bot not found: ${botId}`);
  }
  if (existingBotRow?.config_json) {
    const parsedBotCfg = safeJson(existingBotRow.config_json, {});
    if (parsedBotCfg?.externalProxy === true || botId.startsWith("ext-") && parsedBotCfg?.externalBotId) {
      throw policyErr(403, "External bot proxies cannot be promoted to automatic L1 rules.");
    }
  }
  if (!capabilityMeta || capabilityMeta.defaultLevel === "L3" || capabilityMeta.hardLocked) {
    throw policyErr(403, `Cannot promote trust rule for hard-locked capability: ${capability}`);
  }
  if (capabilityMeta.name === "files.delete") {
    throw policyErr(403, "Irreversible file deletion cannot be promoted to automatic L1.");
  }
  if (!condition || typeof condition !== "object" || Object.keys(condition).length === 0) {
    throw policyErr(400, "Trust promotion requires a concrete narrow condition.");
  }

  const normHours = normalizePromoteHours(expiresInHours);

  const sanitized = {};
  if (capability === "mail.send") {
    if (typeof condition.toEmail === "string" && condition.toEmail.trim()) {
      try {
        sanitized.toEmail = normalizeSingleEmail(condition.toEmail);
      } catch (err) {
        throw policyErr(400, err.message);
      }
    } else if (typeof condition.toDomain === "string" && condition.toDomain.trim()) {
      const dom = condition.toDomain.trim().toLowerCase();
      if (!DOMAIN_RE.test(dom)) throw policyErr(400, `Invalid toDomain condition: ${condition.toDomain}`);
      sanitized.toDomain = dom;
    } else {
      throw policyErr(400, "mail.send trust promotion requires toEmail or toDomain.");
    }
  } else if (capability.startsWith("files.")) {
    try {
      if (typeof condition.pathPrefix === "string" && condition.pathPrefix.trim()) {
        sanitized.pathPrefix = normalizeRelPrefix(condition.pathPrefix);
      }
      if (typeof condition.toPrefix === "string" && condition.toPrefix.trim()) {
        sanitized.toPrefix = normalizeRelPrefix(condition.toPrefix);
      }
    } catch (err) {
      throw policyErr(400, err.message);
    }
    if (Object.keys(sanitized).length === 0) {
      throw policyErr(400, "files.* trust promotion requires normalized pathPrefix/toPrefix.");
    }
  } else if (capability === "system.restart_service") {
    if (typeof condition.kind === "string" && SERVICE_NAME_RE.test(condition.kind.trim())) {
      sanitized.kind = condition.kind.trim();
    } else {
      throw policyErr(400, "system.restart_service trust promotion requires a valid service name in 'kind'.");
    }
  } else {
    throw policyErr(403, `Trust promotion is not supported for capability: ${capability}`);
  }

  let targetPayload = payloadOverride && typeof payloadOverride === "object" ? payloadOverride : null;
  if (ticketId) {
    const tRow = db
      .prepare(`SELECT id, bot_id, capability, raw_payload_json, edited_payload_json FROM action_tickets WHERE id = ?`)
      .get(ticketId);
    if (!tRow || tRow.bot_id !== botId || tRow.capability !== capability) {
      throw policyErr(400, "ticketId does not match promoted botId/capability.");
    }
    if (!targetPayload) {
      targetPayload = safeJson(tRow.edited_payload_json || tRow.raw_payload_json, {});
    }
  }
  if (targetPayload && !matchesCondition(sanitized, targetPayload)) {
    throw policyErr(400, "Promoted trust condition does not match the ticket payload.");
  }

  let expiresAt;
  if (normHours !== undefined) {
    expiresAt = new Date(Date.now() + normHours * 3600 * 1000).toISOString();
  } else {
    const days = Math.max(1, Math.min(365, Number(expiresInDays) || 30));
    expiresAt = new Date(Date.now() + days * 86400 * 1000).toISOString();
  }

  return { sanitized, expiresAt };
}

/**
 * Promote a narrow per-bot L1 trust rule after user explicit approval on an L2 ticket.
 * Refuses wildcards (`*`), L3/destructive local delete, empty conditions, and untrusted inputs.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ botId: string, capability: string, condition: object, ticketId?: string|null, capabilityMeta: object, expiresInDays?: number, expiresInHours?: number }} params
 * @returns {object}
 */
export function promoteTrustRule(
  db,
  {
    botId,
    capability,
    condition,
    ticketId = null,
    payloadOverride = null,
    capabilityMeta,
    expiresInDays = 30,
    expiresInHours = undefined,
    requireBotExists = false,
  },
) {
  const { sanitized, expiresAt } = validatePromoteSpec(db, {
    botId,
    capability,
    condition,
    ticketId,
    payloadOverride,
    capabilityMeta,
    expiresInDays,
    expiresInHours,
    requireBotExists,
  });

  const id = crypto.randomUUID();
  const now = new Date().toISOString();

  runInTx(db, () => {
    db.prepare(
      `INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, promoted_from_ticket_id, enabled, created_at, expires_at)
       VALUES (?, ?, ?, 'L1', ?, ?, 1, ?, ?)`,
    ).run(id, botId, capability, JSON.stringify(sanitized), ticketId || null, now, expiresAt);

    if (sanitized.toDomain) rememberTrustedDomains(db, [sanitized.toDomain], "promoted");
    if (sanitized.toEmail) rememberTrustedDomains(db, [sanitized.toEmail.split("@")[1]], "promoted");
  });

  return { id, botId, capability, level: "L1", condition: sanitized, createdAt: now, expiresAt };
}

/**
 * Suggest a narrow promotion condition based on an L2 payload for optional checkbox UX.
 * @param {string} capability
 * @param {object} payload
 * @returns {object | null}
 */
export function inferSuggestedCondition(capability, payload) {
  if (!payload || typeof payload !== "object") return null;
  if (capability === "mail.send" && typeof payload.to === "string") {
    try {
      const cleanEmail = normalizeSingleEmail(payload.to);
      return { toDomain: cleanEmail.split("@")[1] };
    } catch {
      return null;
    }
  }
  if (capability === "files.move" && typeof payload.toPath === "string" && payload.toPath.includes("/")) {
    try {
      const prefix = normalizeRelPrefix(payload.toPath.split("/").slice(0, -1).join("/"));
      if (prefix) return { toPrefix: prefix };
    } catch {
      return null;
    }
  }
  if (capability.startsWith("files.") && capability !== "files.delete" && capability !== "files.move") {
    const rawRel = typeof payload.path === "string" ? payload.path : typeof payload.toPath === "string" ? payload.toPath : "";
    if (rawRel.includes("/")) {
      try {
        const prefix = normalizeRelPrefix(rawRel.split("/").slice(0, -1).join("/"));
        if (prefix) return { pathPrefix: prefix };
      } catch {
        return null;
      }
    }
  }
  if (capability === "system.restart_service" && typeof payload.service === "string" && SERVICE_NAME_RE.test(payload.service.trim())) {
    return { kind: payload.service.trim() };
  }
  return null;
}

function matchesCondition(cond, payload) {
  if (!cond || Object.keys(cond).length === 0) return false;
  if (cond.toEmail) {
    try {
      if (normalizeSingleEmail(payload?.to) !== cond.toEmail) return false;
    } catch {
      return false;
    }
  }
  if (cond.toDomain) {
    try {
      const email = normalizeSingleEmail(payload?.to);
      if (email.split("@")[1] !== cond.toDomain) return false;
    } catch {
      return false;
    }
  }
  if (cond.pathPrefix) {
    const rawP = String(payload?.fromPath || payload?.path || "");
    try {
      const normP = normalizeRelPrefix(rawP);
      if (normP !== cond.pathPrefix && !normP.startsWith(`${cond.pathPrefix}/`)) return false;
    } catch {
      return false;
    }
  }
  if (cond.toPrefix) {
    const rawTo = String(payload?.toPath || "");
    try {
      const normTo = normalizeRelPrefix(rawTo);
      if (normTo !== cond.toPrefix && !normTo.startsWith(`${cond.toPrefix}/`)) return false;
    } catch {
      return false;
    }
  }
  if (cond.kind) {
    const k = String(payload?.service || payload?.kind || "").trim();
    if (k !== cond.kind) return false;
  }
  return true;
}

function normalizeRelPrefix(raw) {
  const cleaned = path.posix.normalize(String(raw || "").trim().replace(/^\/+|\/+$/g, ""));
  if (!cleaned || cleaned === "." || cleaned.startsWith("..") || cleaned.includes("\0") || cleaned.includes("\\")) {
    throw new Error(`Invalid relative prefix: ${raw}`);
  }
  return cleaned;
}

function safeJson(raw, fallback) {
  return safeParseJson(raw, fallback);
}

function normalizeMatchText(s) {
  return normalizeKey(s);
}

/**
 * List active (enabled) L1 promoted trust rules for governance review.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ includeDisabled?: boolean }} [opts]
 */
export function listPolicyRules(db, opts = {}) {
  const nowIso = new Date().toISOString();
  const rows = opts.includeDisabled
    ? db
        .prepare(
          `SELECT id, bot_id, capability, level, match_condition_json, promoted_from_ticket_id, enabled, created_at, expires_at
           FROM policy_rules ORDER BY created_at DESC LIMIT 100`,
        )
        .all()
    : db
        .prepare(
          `SELECT id, bot_id, capability, level, match_condition_json, promoted_from_ticket_id, enabled, created_at, expires_at
           FROM policy_rules WHERE enabled = 1 AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at DESC LIMIT 100`,
        )
        .all(nowIso);
  return rows.map((r) => ({
    id: r.id,
    botId: r.bot_id,
    capability: r.capability,
    level: r.level,
    condition: safeJson(r.match_condition_json, {}),
    promotedFromTicketId: r.promoted_from_ticket_id,
    enabled: Boolean(r.enabled),
    createdAt: r.created_at,
    expiresAt: r.expires_at,
  }));
}

/**
 * Revoke (disable) a previously promoted L1 trust rule immediately with audit logging.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} ruleId
 * @param {string} [actor]
 */
export function revokePolicyRule(db, ruleId, actor = "human") {
  return runInTx(db, () => {
    const existing = db.prepare(`SELECT * FROM policy_rules WHERE id = ?`).get(ruleId);
    if (!existing) throw policyErr(404, `Policy rule not found: ${ruleId}`);
    if (!existing.enabled) throw policyErr(409, `Policy rule ${ruleId} is already revoked.`);
    const upd = db.prepare(`UPDATE policy_rules SET enabled = 0 WHERE id = ? AND enabled = 1`).run(ruleId);
    if (upd.changes !== 1) throw policyErr(409, `Concurrent modification prevented revoking rule ${ruleId}`);
    recordAudit(db, actor, "POLICY_RULE_REVOKED", ruleId, {
      botId: existing.bot_id,
      capability: existing.capability,
    });
    return {
      id: existing.id,
      botId: existing.bot_id,
      capability: existing.capability,
      enabled: false,
      condition: safeJson(existing.match_condition_json, {}),
    };
  });
}

/**
 * Revoke (disable) all active L1 promoted trust rules atomically with audit logging.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} [actor]
 * @returns {{ revokedCount: number }}
 */
export function revokeAllPolicyRules(db, actor = "human") {
  return runInTx(db, () => {
    const upd = db.prepare(`UPDATE policy_rules SET enabled = 0 WHERE enabled = 1`).run();
    recordAudit(db, actor, "POLICY_ALL_RULES_REVOKED", "all", { revokedCount: upd.changes });
    return { revokedCount: upd.changes };
  });
}

/**
 * Adjust a bot's per-capability policy level (`L0`..`L3`) strictly monotonically:
 * refuses unlocking L3 capabilities or downgrading below `capabilityMeta.defaultLevel`,
 * and refuses adding capabilities that were not declared on the bot (fail-closed allowlist).
 *
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {{ botId: string, capability: string, level: string, registry: Map<string, object>, actor?: string }} params
 */
export function updateBotCapabilityLevel(db, { botId, capability, level, registry, actor = "human" }) {
  const targetLevel = String(level || "").toUpperCase();
  if (!LEVELS.includes(targetLevel)) {
    throw policyErr(400, `Invalid policy level '${level}' (expected L0..L3).`);
  }
  const capMeta = registry.get(capability);
  if (!capMeta) {
    throw policyErr(404, `Unknown capability: ${capability}`);
  }
  if (capMeta.defaultLevel === "L3" || capMeta.hardLocked) {
    throw policyErr(403, `Capability '${capability}' is hard-locked (L3) and cannot be modified.`);
  }
  if (LEVELS.indexOf(targetLevel) < LEVELS.indexOf(capMeta.defaultLevel)) {
    throw policyErr(
      403,
      `Cannot weaken '${capability}' below default policy ${capMeta.defaultLevel} (requested ${targetLevel}). Use narrow L1 trust rules instead.`,
    );
  }

  return runInTx(db, () => {
    const botRow = db.prepare(`SELECT id, config_json FROM bots WHERE id = ?`).get(botId);
    if (!botRow) throw policyErr(404, `Bot not found: ${botId}`);
    const cfg = safeJson(botRow.config_json, {});
    const capLevels = cfg.capabilityLevels || {};
    if (!Object.hasOwn(capLevels, capability)) {
      throw policyErr(403, `Capability '${capability}' is not in bot '${botId}' allowlist.`);
    }
    const prevLevel = capLevels[capability];
    capLevels[capability] = targetLevel;
    cfg.capabilityLevels = capLevels;

    const nowIso = new Date().toISOString();
    db.prepare(`UPDATE bots SET config_json = ?, updated_at = ? WHERE id = ?`).run(
      JSON.stringify(cfg),
      nowIso,
      botId,
    );
    db.prepare(
      `INSERT INTO bot_capability_overrides (bot_id, capability, level, actor, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(bot_id, capability) DO UPDATE SET
         level = excluded.level,
         actor = excluded.actor,
         updated_at = excluded.updated_at`,
    ).run(botId, capability, targetLevel, actor, nowIso);
    recordAudit(db, actor, "BOT_CAPABILITY_LEVEL_UPDATED", botId, {
      capability,
      prevLevel,
      nextLevel: targetLevel,
    });
    return { botId, capability, prevLevel, level: targetLevel };
  });
}

function policyErr(statusCode, message) {
  return httpError(statusCode, message);
}
