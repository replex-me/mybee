import { CTRL_BIDI_TEST_RE, sanitizeLine } from "../shared.mjs";

const MULTILINE_UNSAFE_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;

export const ALLOWED_HANDOFF_APPS = [
  "meta_muse",
  "pickle",
  "claude_duet",
  "chatgpt_dots",
  "gemini_bot",
  "grok_bot",
  "browser",
  "other",
];

/**
 * Validate an external app handoff URL strictly requiring HTTPS without embedded credentials or control chars.
 * Blocks `shortcuts:`, `file:`, `javascript:`, `sms:`, `data:`, and plain `http:`.
 *
 * @param {unknown} rawUrl
 * @returns {string}
 */
export function validateHandoffHttpsUrl(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  if (CTRL_BIDI_TEST_RE.test(s)) {
    throw new Error("Handoff URL contains forbidden control or bidi characters.");
  }
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error(`Invalid handoff URL: ${s}`);
  }
  if (u.protocol !== "https:") {
    throw new Error(`Handoff app_action requires https:// URL (got ${u.protocol})`);
  }
  if (u.username || u.password) {
    throw new Error("Credentials in handoff URL are forbidden.");
  }
  return u.toString();
}

/**
 * Sanitize multi-line handoff prompt instructions while stripping bidi overrides and control bytes (keeping \n/\r/\t).
 * @param {unknown} raw
 * @param {number} [maxLen]
 * @returns {string}
 */
export function sanitizeMultilineInstruction(raw, maxLen = 2000) {
  return String(raw || "")
    .replace(/\r\n/g, "\n")
    .replace(MULTILINE_UNSAFE_RE, " ")
    .trim()
    .slice(0, maxLen);
}

/**
 * Create the L2 Human Handoff capability for closed consumer apps (Meta Muse, Pickle, etc.).
 * Displays instruction + optional HTTPS URL in the Action Inbox for human copy/open & completion sign-off.
 */
export function createHandoffCapabilities() {
  return [
    {
      name: "handoff.app_action",
      title: "외부 앱 작업 인계 (복사 · 열기 · 완료 확인)",
      defaultLevel: "L2",
      irreversible: false,
      externalEffect: true,
      untrustedOutput: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["app", "title", "instruction"],
        properties: {
          app: {
            type: "string",
            enum: ALLOWED_HANDOFF_APPS,
            description: "대상 외부 앱 식별자",
          },
          title: {
            type: "string",
            maxLength: 140,
            description: "결재함에 표시할 작업 제목",
          },
          instruction: {
            type: "string",
            maxLength: 2000,
            description: "사용자가 외부 앱에 복사해 전달할 지시문 전문",
          },
          url: {
            type: "string",
            maxLength: 500,
            pattern: "^https://",
            description: "사용자가 직접 열 https:// URL (선택)",
          },
          reason: {
            type: "string",
            maxLength: 400,
            description: "사람 확인이 필요한 이유 (선택)",
          },
        },
      },
      validate: (input) => {
        if (input?.url) validateHandoffHttpsUrl(input.url);
        if (!sanitizeLine(input?.title, 140) || !sanitizeMultilineInstruction(input?.instruction, 2000)) {
          throw new Error("handoff.app_action requires non-empty sanitized title and instruction.");
        }
      },
      formatSummary: (input) => `외부 앱 인계(${sanitizeLine(input?.app, 32)}): ${sanitizeLine(input?.title, 100)}`,
      execute: async (input) => {
        const app = ALLOWED_HANDOFF_APPS.includes(input?.app) ? input.app : "other";
        const title = sanitizeLine(input?.title, 140);
        const instruction = sanitizeMultilineInstruction(input?.instruction, 2000);
        const reason = sanitizeLine(input?.reason || "", 400);
        const safeUrl = input?.url ? validateHandoffHttpsUrl(input.url) : "";
        if (!title || !instruction) {
          throw new Error("handoff.app_action requires non-empty title and instruction.");
        }
        return {
          data: {
            ok: true,
            acknowledgedByHuman: true,
            app,
            title,
            url: safeUrl || null,
            reason: reason || null,
            instructionLength: instruction.length,
            confirmedAt: new Date().toISOString(),
          },
          summary: `사용자가 외부 앱(${app}) 작업 완료를 확인함: ${title}`,
        };
      },
    },
  ];
}
