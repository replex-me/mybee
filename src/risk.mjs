import { normalizeSingleEmail } from "./capabilities/mail.mjs";
import { MML_DIRECTIVE_RE } from "./capabilities/mail-drivers.mjs";

const EMAIL_FIND_RE = /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+/gi;
const URL_FIND_RE = /https?:\/\/[^\s"'<>]+/gi;
const CTRL_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;

/**
 * Analyze concrete risk factors before evaluating policy or presenting an L2 approval ticket.
 * @param {object} params
 * @param {import('node:sqlite').DatabaseSync} params.db
 * @param {string} params.botId
 * @param {object} [params.bot]
 * @param {object} [params.cfg]
 * @param {object} params.capabilityMeta
 * @param {object} params.rawPayload
 * @param {Array<object>} [params.taintedSources]
 * @param {{ usedRuns?: number, maxRuns?: number }} [params.budgetState]
 * @returns {Array<{ code: string, severity: 'high'|'medium'|'info', label: string, detail: string }>}
 */
export function analyzeRiskSignals({ db, botId, bot, cfg, capabilityMeta, rawPayload, taintedSources = [], budgetState }) {
  const signals = [];

  if (capabilityMeta.irreversible) {
    signals.push({
      code: "irreversible",
      severity: "high",
      label: "되돌릴 수 없음",
      detail: "실행 후 자동 Undo 복구가 불가능한 외부/파괴 작업입니다.",
    });
  }

  if (capabilityMeta.externalEffect) {
    signals.push({
      code: "external_effect",
      severity: "medium",
      label: "외부 전파·영향",
      detail: "로컬 저장소를 넘어 외부 수신자나 시스템 상태를 변경합니다.",
    });
  }

  // First time this bot executes this capability
  const prevCountRow = db
    .prepare(`SELECT COUNT(*) AS cnt FROM action_tickets WHERE bot_id = ? AND capability = ? AND status = 'executed'`)
    .get(botId, capabilityMeta.name);
  if ((prevCountRow?.cnt || 0) === 0) {
    signals.push({
      code: "first_time_capability",
      severity: "info",
      label: "이 봇의 첫 실행 유형",
      detail: `${botId}가 ${capabilityMeta.name} 작업을 아직 성공 실행한 이력이 없습니다.`,
    });
  }

  // Check feed URL allowlist for web.fetch_feed to block L0 DNS/query-string exfiltration
  if (capabilityMeta.name === "web.fetch_feed" && rawPayload?.url) {
    const allowed = isFeedUrlAllowed(String(rawPayload.url), bot, cfg);
    if (!allowed) {
      signals.push({
        code: "unlisted_feed_url",
        severity: "high",
        label: "미등록 외부 URL 조회",
        detail: `허용 피드 목록에 없는 URL(${String(rawPayload.url).slice(0, 120)}) 조회는 L2 확인이 필요합니다.`,
      });
    }
  }

  // Extract external addresses/domains from rawPayload
  const targetValues = collectTargetStrings(rawPayload, capabilityMeta?.targetFields);
  const domains = extractDomains(targetValues);
  const taintBlob = normalizeForMatch(taintedSources.map((s) => String(s.excerpt || "")).join("\n"));

  for (const domain of domains) {
    const known = db.prepare(`SELECT domain FROM known_domains WHERE domain = ?`).get(domain);
    if (!known) {
      signals.push({
        code: "new_external_domain",
        severity: "high",
        label: `처음 보는 외부 도메인 (${domain})`,
        detail: `기존 신뢰 이력에 없는 도메인 ${domain} 으로 전송/연결합니다.`,
      });
    }
  }

  // Check if recipient email/URL originated from untrusted external content read in this run
  for (const candidate of extractRecipientsAndUrls(targetValues)) {
    const normCand = normalizeForMatch(candidate);
    if (taintBlob && normCand && taintBlob.includes(normCand)) {
      signals.push({
        code: "tainted_recipient_or_url",
        severity: "high",
        label: "외부 본문에서 추출된 대상",
        detail: `방금 읽은 비신뢰 외부 데이터(untrusted)에 있던 대상(${candidate})이 포함되었습니다.`,
      });
      break;
    }
  }

  if (Array.isArray(rawPayload?.targets) && rawPayload.targets.length > 3) {
    signals.push({
      code: "bulk_target",
      severity: "high",
      label: `다건 대상 (${rawPayload.targets.length}건)`,
      detail: "4건 이상의 대상에 한 번에 적용됩니다.",
    });
  }

  if (typeof rawPayload?.body === "string" && MML_DIRECTIVE_RE.test(rawPayload.body)) {
    signals.push({
      code: "suspicious_mml_attachment",
      severity: "high",
      label: "본문 내 첨부 지시문(<#part) 감지",
      detail: "메일 본문에 파일 첨부로 오작동할 수 있는 MML 지시문(<#part / <#multipart)이 포함되어 있습니다.",
    });
  }

  if (budgetState && budgetState.maxRuns > 0 && budgetState.usedRuns / budgetState.maxRuns >= 0.8) {
    signals.push({
      code: "budget_near_limit",
      severity: "medium",
      label: "일일 한도 80% 초과",
      detail: `오늘 실행 횟수 ${budgetState.usedRuns}/${budgetState.maxRuns}에 도달했습니다.`,
    });
  }

  return signals;
}

/**
 * Record domains as explicitly trusted (called when operator promotes a trust rule).
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string[]} domains
 * @param {string} [source]
 */
export function rememberTrustedDomains(db, domains, source = "promoted") {
  const stmt = db.prepare(`INSERT OR IGNORE INTO known_domains (domain, first_seen_at, source) VALUES (?, ?, ?)`);
  const now = new Date().toISOString();
  for (const d of domains) {
    if (d) stmt.run(String(d).toLowerCase(), now, source);
  }
}

/**
 * Backwards-compatible alias that records domains from a payload cleanly.
 */
export function rememberApprovedDomains(db, payload) {
  rememberTrustedDomains(db, extractDomains(collectTargetStrings(payload)), "approved");
}

function isFeedUrlAllowed(rawUrl, bot, cfg) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  const allowedUrls = [
    ...(bot?.config?.allowedFeedUrls || []),
    ...(cfg?.allowedFeedUrls || []),
  ];
  const allowedDomains = [
    ...(bot?.config?.allowedFeedDomains || []),
    ...(cfg?.allowedFeedDomains || []),
  ];
  // Check exact match or prefix without extra arbitrary query params
  for (const uStr of allowedUrls) {
    try {
      const a = new URL(uStr);
      if (a.origin === parsed.origin && a.pathname === parsed.pathname && a.search === parsed.search) {
        return true;
      }
    } catch {
      // ignore invalid config url
    }
  }
  const host = parsed.hostname.toLowerCase();
  if (allowedDomains.some((d) => host === d || host.endsWith(`.${d}`))) {
    // Allow domain match only when query string is absent/simple (prevent giant base64 query exfiltration)
    if (parsed.search.length <= 64) return true;
  }
  return false;
}

function collectTargetStrings(payload, extraFields = []) {
  const out = [];
  if (!payload || typeof payload !== "object") return out;
  const fields = new Set(["to", "cc", "bcc", "url", "target", "endpoint", "recipient", "attendees", "targets", ...(Array.isArray(extraFields) ? extraFields : [])]);
  for (const key of fields) {
    const val = payload[key];
    if (typeof val === "string") out.push(val);
    else if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string") out.push(item);
      }
    }
  }
  return out;
}

function extractDomains(targetStrings) {
  const domains = new Set();
  for (const raw of targetStrings) {
    try {
      const cleanEmail = normalizeSingleEmail(raw);
      domains.add(cleanEmail.split("@")[1]);
      continue;
    } catch {
      // not a single bare email; check URL/embedded matches
    }
    try {
      const u = new URL(raw);
      const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (host) domains.add(host);
      continue;
    } catch {
      // check substring matches below
    }
    for (const m of raw.matchAll(EMAIL_FIND_RE)) {
      const domain = m[0].split("@")[1]?.toLowerCase();
      if (domain) domains.add(domain);
    }
    for (const m of raw.matchAll(URL_FIND_RE)) {
      try {
        const u = new URL(m[0]);
        const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
        if (host) domains.add(host);
      } catch {
        // ignore invalid url match
      }
    }
  }
  return [...domains];
}

function extractRecipientsAndUrls(targetStrings) {
  const out = new Set();
  for (const raw of targetStrings) {
    for (const m of raw.matchAll(EMAIL_FIND_RE)) out.add(m[0]);
    for (const m of raw.matchAll(URL_FIND_RE)) out.add(m[0]);
  }
  return [...out];
}

function normalizeForMatch(s) {
  return String(s || "").normalize("NFKC").replace(CTRL_BIDI_RE, "").toLowerCase();
}
