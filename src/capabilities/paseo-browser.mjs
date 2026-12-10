import { detectPaseoAsync } from "../adapters/paseo-adapter.mjs";

const MAX_TAINT_CHARS = 16384;

function stripUrlQueryAndHash(rawUrl) {
  const raw = String(rawUrl || "").trim();
  if (!raw) return "";
  try {
    const u = new URL(raw);
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch {
    return raw.split(/[?#]/)[0];
  }
}

function validateHandoffHttpUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error(`Invalid handoff URL: ${rawUrl}`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`Unsupported handoff URL protocol: ${u.protocol}`);
  }
  if (u.username || u.password) {
    throw new Error("Credentials in handoff URL are forbidden.");
  }
  return u.toString();
}

function createDefaultPaseoBrowserClient() {
  return {
    listTabs: async (_args, ctx) => {
      const status = await detectPaseoAsync(ctx?.cfg || {});
      if (!status.available || !status.daemonRunning) {
        throw new Error("Paseo daemon is not running; shared browser tabs unavailable.");
      }
      throw new Error("Paseo browser bridge is not configured on this runtime.");
    },
    snapshot: async (_args, ctx) => {
      const status = await detectPaseoAsync(ctx?.cfg || {});
      if (!status.available || !status.daemonRunning) {
        throw new Error("Paseo daemon is not running; shared browser snapshot unavailable.");
      }
      throw new Error("Paseo browser bridge is not configured on this runtime.");
    },
    handoff: async (input) => ({
      handedOff: true,
      manualActionRequired: true,
      url: input.url,
      reason: input.reason,
      summary: input.summary,
      browserId: input.browserId || null,
      handedOffAt: new Date().toISOString(),
    }),
  };
}

/**
 * Create shared Paseo browser capabilities (`list_tabs` L0, `snapshot` L0+untrustedOutput, `handoff` L2).
 * Never bypasses CAPTCHA or checkout confirmation automatically; stops at L2 Inbox for human handoff.
 *
 * @param {{ paseoBrowserClient?: { listTabs?: Function, snapshot?: Function, handoff?: Function } }} [opts]
 * @returns {Array<object>}
 */
export function createPaseoBrowserCapabilities(opts = {}) {
  const client = opts.paseoBrowserClient || createDefaultPaseoBrowserClient();

  return [
    {
      name: "browser.paseo_list_tabs",
      title: "Paseo 공유 브라우저 탭 목록 조회",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: [],
        properties: {
          host: { type: "string", description: "선택 Paseo 호스트 식별자" },
        },
      },
      execute: async (input, ctx) => {
        if (typeof client.listTabs !== "function") {
          throw new Error("Paseo browser listTabs client is not available.");
        }
        const raw = await client.listTabs(input, ctx);
        const rawTabs = Array.isArray(raw?.tabs) ? raw.tabs : Array.isArray(raw) ? raw : [];
        const tabs = rawTabs.map((t) => {
          const item = t && typeof t === "object" ? { ...t } : { url: String(t || "") };
          if (typeof item.url === "string") {
            item.url = stripUrlQueryAndHash(item.url);
          }
          return ctx?.vault ? ctx.vault.redactOutput(item) : item;
        });
        const taintExcerpt = tabs
          .map((t) => `${t?.title || ""} ${t?.url || ""}`.trim())
          .filter(Boolean)
          .join("\n")
          .slice(0, MAX_TAINT_CHARS);
        return {
          data: { tabs },
          taintExcerpt,
          summary: `공유 브라우저 탭 ${tabs.length}개 조회`,
        };
      },
    },
    {
      name: "browser.paseo_snapshot",
      title: "Paseo 공유 브라우저 페이지 스냅샷 읽기",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["tabId"],
        properties: {
          tabId: { type: "string", description: "조회할 공유 브라우저 탭 ID" },
          host: { type: "string", description: "선택 Paseo 호스트 식별자" },
        },
      },
      execute: async (input, ctx) => {
        if (typeof client.snapshot !== "function") {
          throw new Error("Paseo browser snapshot client is not available.");
        }
        const snap = await client.snapshot(input, ctx);
        const redacted = ctx?.vault ? ctx.vault.redactOutput(snap || {}) : snap || {};
        const excerptSource = [
          redacted?.url || "",
          redacted?.title || "",
          redacted?.text || redacted?.excerpt || "",
          JSON.stringify(redacted?.links || ""),
        ]
          .filter(Boolean)
          .join("\n");
        return {
          data: redacted,
          taintExcerpt: excerptSource.slice(0, MAX_TAINT_CHARS),
          summary: `공유 브라우저 스냅샷 조회 (${String(input.tabId)})`,
        };
      },
    },
    {
      name: "browser.paseo_handoff",
      title: "공유 브라우저 사람 인계 (로그인·보안문자·결제 멈춤)",
      defaultLevel: "L2",
      irreversible: false,
      externalEffect: true,
      untrustedOutput: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["url", "reason", "summary"],
        properties: {
          url: { type: "string", description: "사람이 직접 이어받을 http(s) 페이지 URL" },
          reason: { type: "string", description: "로그인·보안문자·최종 결제 등 인계 사유" },
          summary: { type: "string", description: "결재함 카드에 표시할 상황 요약" },
          browserId: { type: "string", description: "선택 브라우저 세션 ID" },
        },
      },
      formatSummary: (input) => `공유 브라우저 사람 인계: ${input.reason} (${input.url})`,
      execute: async (input, ctx) => {
        const safeUrl = validateHandoffHttpUrl(input.url);
        const cleanInput = {
          url: safeUrl,
          reason: String(input.reason).trim(),
          summary: String(input.summary).trim(),
          browserId: input.browserId ? String(input.browserId).trim() : null,
        };
        const out =
          typeof client.handoff === "function"
            ? await client.handoff(cleanInput, ctx)
            : {
                handedOff: true,
                manualActionRequired: true,
                ...cleanInput,
                handedOffAt: new Date().toISOString(),
              };
        return {
          data: { handedOff: true, manualActionRequired: true, ...out, url: safeUrl },
          summary: `공유 브라우저 사람 인계 완료: ${cleanInput.reason}`,
        };
      },
    },
  ];
}
