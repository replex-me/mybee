import fs from "node:fs";
import { readBoundedFileNoFollow, resolveConfinedPath, writeFileNoFollow } from "./files.mjs";
import {
  listUnreadViaGws,
  listUnreadViaHimalaya,
  sanitizeHeaderSingleLine,
  selectMailDriver,
  sendMailViaGws,
  sendMailViaHimalaya,
} from "./mail-drivers.mjs";

const STRICT_EMAIL_RE =
  /^[A-Za-z0-9][A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]*@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;
const DISALLOWED_CTRL_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;

/**
 * Strictly parse and normalize a single plain email address (zero display names, commas, angle brackets, or bidi tricks).
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeSingleEmail(raw) {
  if (typeof raw !== "string") {
    throw new Error("Email address must be a string.");
  }
  if (DISALLOWED_CTRL_BIDI_RE.test(raw)) {
    throw new Error("Email address contains forbidden control or bidi characters.");
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 254 || /[<>,"\s;\\]/.test(trimmed)) {
    throw new Error(`Invalid single email address: ${raw}`);
  }
  if (!STRICT_EMAIL_RE.test(trimmed)) {
    throw new Error(`Invalid email format: ${raw}`);
  }
  const at = trimmed.lastIndexOf("@");
  const local = trimmed.slice(0, at);
  const domain = trimmed.slice(at + 1).toLowerCase();
  if (local.length > 64 || domain.length > 253) {
    throw new Error(`Email exceeds length constraints: ${raw}`);
  }
  return `${local}@${domain}`;
}

/**
 * Create Mail capabilities with explicit L0/L1/L2/L3 policy tiers.
 * Supports `gws` (Gmail), `himalaya` (IMAP/SMTP), Resend API, or local workspace queue/outbox fallback.
 * @param {{ execFileFn?: Function, resolveBinFn?: Function }} [opts]
 */
export function createMailCapabilities(opts = {}) {
  const queuePath = (ctx) =>
    resolveConfinedPath(ctx.cfg.workspaceRoot, "inbox/mail-queue.json", {
      mustExist: false,
      excludedRoots: [ctx.cfg.botsDir],
    });
  const labelsPath = (ctx) =>
    resolveConfinedPath(ctx.cfg.workspaceRoot, "inbox/mail-labels.json", {
      mustExist: false,
      excludedRoots: [ctx.cfg.botsDir],
    });
  const draftFile = (ctx, safeId) =>
    resolveConfinedPath(ctx.cfg.workspaceRoot, `outbox/drafts/${safeId}.json`, {
      mustExist: false,
      excludedRoots: [ctx.cfg.botsDir],
    });
  const sentFile = (ctx, receiptId) =>
    resolveConfinedPath(ctx.cfg.workspaceRoot, `outbox/sent/${receiptId}.json`, {
      mustExist: false,
      excludedRoots: [ctx.cfg.botsDir],
    });

  return [
    {
      name: "mail.list_unread",
      title: "미열람 메일 목록 조회",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: [],
        properties: { limit: { type: "integer", minimum: 1, maximum: 25, description: "최대 조회 건수" } },
      },
      execute: async (input, ctx) => {
        const limit = Math.max(1, Math.min(25, Number(input?.limit || 10)));
        if (!ctx.disableLiveMail) {
          const drv = selectMailDriver(ctx.cfg, opts);
          if (drv === "gws") {
            const rawMsgs = await listUnreadViaGws({ cfg: ctx.cfg, limit, ...opts });
            const messages = ctx.vault ? ctx.vault.redactOutput(rawMsgs) : rawMsgs;
            return {
              data: { driver: "gws", count: messages.length, messages },
              taintExcerpt: messages.map((m) => `${m.from || ""} ${m.subject || ""} ${m.snippet || ""}`).join("\n").slice(0, 16384),
              summary: `Gmail(gws) 미열람 메일 ${messages.length}건 조회`,
            };
          }
          if (drv === "himalaya") {
            const rawMsgs = await listUnreadViaHimalaya({ cfg: ctx.cfg, limit, ...opts });
            const messages = ctx.vault ? ctx.vault.redactOutput(rawMsgs) : rawMsgs;
            return {
              data: { driver: "himalaya", count: messages.length, messages },
              taintExcerpt: messages.map((m) => `${m.from || ""} ${m.subject || ""}`).join("\n").slice(0, 16384),
              summary: `Himalaya(IMAP) 메일 ${messages.length}건 조회`,
            };
          }
        }
        const qp = queuePath(ctx);
        const items = fs.lstatSync(qp, { throwIfNoEntry: false }) ? JSON.parse(readBoundedFileNoFollow(qp, 262144).text) : [];
        const subset = Array.isArray(items) ? items.slice(0, limit) : [];
        return {
          data: { driver: "local", count: subset.length, messages: subset },
          taintExcerpt: subset.map((m) => `${m.from || ""} ${m.subject || ""} ${m.body || ""}`).join("\n").slice(0, 16384),
          summary: `미열람 메일 ${subset.length}건 조회`,
        };
      },
    },
    {
      name: "mail.label",
      title: "메일 분류·라벨 지정",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["messageId", "label"],
        properties: {
          messageId: { type: "string", description: "분류할 메일 ID" },
          label: { type: "string", description: "부여할 라벨 이름" },
        },
      },
      execute: async (input, ctx) => {
        const msgId = sanitizeId(input.messageId);
        const lp = labelsPath(ctx);
        const rawCur = fs.lstatSync(lp, { throwIfNoEntry: false }) ? JSON.parse(readBoundedFileNoFollow(lp, 131072).text) : {};
        const cur = Object.assign(Object.create(null), rawCur);
        const prevLabel = Object.hasOwn(cur, msgId) ? cur[msgId] : null;
        cur[msgId] = String(input.label).slice(0, 60);
        writeFileNoFollow(lp, JSON.stringify(cur, null, 2));
        return {
          data: { messageId: msgId, label: cur[msgId] },
          summary: `메일 분류(${msgId} → ${cur[msgId]})`,
          undoBefore: { messageId: msgId, prevLabel },
          undoAfter: { messageId: msgId, label: cur[msgId] },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        const lp = labelsPath(ctx);
        const rawCur = fs.lstatSync(lp, { throwIfNoEntry: false }) ? JSON.parse(readBoundedFileNoFollow(lp, 131072).text) : {};
        const cur = Object.assign(Object.create(null), rawCur);
        if (beforeState.prevLabel === null) delete cur[beforeState.messageId];
        else cur[beforeState.messageId] = beforeState.prevLabel;
        writeFileNoFollow(lp, JSON.stringify(cur, null, 2));
        return `메일 라벨 복원 (${beforeState.messageId})`;
      },
    },
    {
      name: "mail.save_draft",
      title: "회신 초안 저장",
      defaultLevel: "L1",
      irreversible: false,
      externalEffect: false,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["draftId", "to", "subject", "body"],
        properties: {
          draftId: { type: "string", description: "초안 식별자" },
          to: { type: "string", description: "수신자 이메일 주소" },
          subject: { type: "string", description: "제목" },
          body: { type: "string", description: "본문" },
        },
      },
      execute: async (input, ctx) => {
        const safeTo = normalizeSingleEmail(input.to);
        const safeId = sanitizeId(input.draftId);
        const file = draftFile(ctx, safeId);
        const existed = Boolean(fs.lstatSync(file, { throwIfNoEntry: false }));
        const prev = existed ? readBoundedFileNoFollow(file, 131072).text : null;
        const draftObj = {
          draftId: safeId,
          to: safeTo,
          subject: String(input.subject),
          body: String(input.body),
          savedAt: new Date().toISOString(),
        };
        writeFileNoFollow(file, JSON.stringify(draftObj, null, 2));
        return {
          data: { saved: true, draftId: safeId, to: draftObj.to },
          summary: `회신 초안 저장: ${draftObj.subject}`,
          undoBefore: { draftId: safeId, existed, prev },
          undoAfter: { draftId: safeId },
        };
      },
      undo: async (beforeState, _afterState, ctx) => {
        const file = draftFile(ctx, sanitizeId(beforeState.draftId));
        if (!beforeState.existed) {
          if (fs.lstatSync(file, { throwIfNoEntry: false })) fs.unlinkSync(file);
          return `저장된 초안 삭제 복원`;
        }
        writeFileNoFollow(file, String(beforeState.prev));
        return `이전 초안으로 복원`;
      },
    },
    {
      name: "mail.send",
      title: "외부 이메일 발송",
      defaultLevel: "L2",
      irreversible: true,
      externalEffect: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["to", "subject", "body"],
        properties: {
          to: { type: "string", description: "단일 수신자 이메일 주소" },
          subject: { type: "string", description: "메일 제목" },
          body: { type: "string", description: "메일 본문" },
        },
      },
      execute: async (input, ctx) => {
        const safeTo = normalizeSingleEmail(input.to);
        const safeSubject = sanitizeHeaderSingleLine(input.subject, "subject");
        const resendKey = ctx.vault.getSecret("mail.resend_api_key");
        const fromAddrRaw = ctx.vault.getSecret("mail.from_address") || "noreply@localhost.invalid";
        const fromAddr = fromAddrRaw === "noreply@localhost.invalid" ? fromAddrRaw : normalizeSingleEmail(fromAddrRaw);
        const activeDriver = ctx.disableLiveMail ? "local" : selectMailDriver(ctx.cfg, opts);
        let sent = false;
        let deliveryMode = "local_outbox_only";
        let remoteId = null;

        if (resendKey && ctx.mailTransport) {
          const resp = await ctx.mailTransport({ resendKey, from: fromAddr, to: safeTo, subject: safeSubject, body: input.body });
          sent = true;
          deliveryMode = "remote_api";
          remoteId = resp?.id || "sent";
        } else if (activeDriver === "gws") {
          const gwsOut = await sendMailViaGws({ cfg: ctx.cfg, to: safeTo, subject: safeSubject, body: input.body, ...opts });
          sent = true;
          deliveryMode = "gws_cli";
          remoteId = gwsOut.remoteId;
        } else if (activeDriver === "himalaya") {
          const himOut = await sendMailViaHimalaya({ cfg: ctx.cfg, from: fromAddr, to: safeTo, subject: safeSubject, body: input.body, ...opts });
          sent = true;
          deliveryMode = "himalaya_cli";
          remoteId = himOut.remoteId;
        } else if (resendKey && !ctx.disableLiveMail) {
          const resp = await fetch("https://api.resend.com/emails", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${resendKey}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({
              from: fromAddr,
              to: [safeTo],
              subject: safeSubject,
              text: String(input.body),
            }),
            signal: AbortSignal.timeout(8000),
          });
          if (!resp.ok) {
            throw new Error(`Mail provider returned HTTP ${resp.status}`);
          }
          const json = await resp.json().catch(() => ({}));
          sent = true;
          deliveryMode = "resend_api";
          remoteId = json.id || "sent";
        }

        const receiptId = `${Date.now()}-${sanitizeId(safeTo)}`;
        const receiptFile = sentFile(ctx, receiptId);
        writeFileNoFollow(
          receiptFile,
          JSON.stringify(
            {
              to: safeTo,
              subject: safeSubject,
              body: input.body,
              sent,
              deliveryMode,
              remoteId,
              sentAt: new Date().toISOString(),
            },
            null,
            2,
          ),
        );

        return {
          data: { sent, deliveryMode, remoteId, to: safeTo, subject: safeSubject },
          summary: sent
            ? `메일 발송 (${deliveryMode}): ${safeTo} — ${safeSubject}`
            : `로컬 발송 기록 저장 (외부 메일 미연결 — 실제 미발송): ${safeTo} — ${safeSubject}`,
        };
      },
    },
    {
      name: "mail.delete_forever",
      title: "메일 영구 삭제 (영구 차단)",
      defaultLevel: "L3",
      hardLocked: true,
      irreversible: true,
      externalEffect: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["messageId"],
        properties: { messageId: { type: "string", description: "영구 삭제 대상 메일 ID" } },
      },
      execute: async () => {
        throw new Error("Blocked by immutable L3 safety policy.");
      },
    },
  ];
}

function sanitizeId(v) {
  return String(v || "item")
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "-")
    .replace(/-+/g, "-")
    .slice(0, 64);
}
