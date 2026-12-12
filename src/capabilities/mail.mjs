import crypto from "node:crypto";
import fs from "node:fs";
import { CTRL_BIDI_TEST_RE, httpError } from "../shared.mjs";
import { getProtectedFileTargets, runConfinedFsHelperAsync } from "./files.mjs";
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

/**
 * Strictly parse and normalize a single plain email address (zero display names, commas, angle brackets, or bidi tricks).
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeSingleEmail(raw) {
  if (typeof raw !== "string") {
    throw new Error("Email address must be a string.");
  }
  if (CTRL_BIDI_TEST_RE.test(raw)) {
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
  const mailExcludedRoots = (ctx) => getProtectedFileTargets(ctx.cfg);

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
        let items = [];
        try {
          const h = await runConfinedFsHelperAsync({
            op: "read_bounded",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["inbox", "mail-queue.json"],
            maxBytes: 262144,
          });
          const rawTxt = Buffer.from(h.base64 || "", "base64").toString("utf8");
          items = rawTxt.trim() ? JSON.parse(rawTxt) : [];
        } catch (err) {
          if (!String(err?.message || "").includes("does not exist")) throw err;
        }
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
      prepareUndoBefore: async (input, ctx) => {
        const msgId = sanitizeId(input.messageId);
        const label = String(input.label).slice(0, 60);
        let prevLabel = null;
        const snap = await runConfinedFsHelperAsync(
          {
            op: "read_optional_snapshot",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["inbox", "mail-labels.json"],
            maxBytes: 1048576,
          },
          { signal: ctx?.abortSignal },
        );
        if (snap?.existed && snap.contentBase64) {
          const rawTxt = Buffer.from(snap.contentBase64, "base64").toString("utf8");
          const curData = rawTxt.trim() ? JSON.parse(rawTxt) : {};
          if (curData && typeof curData === "object" && !Array.isArray(curData) && Object.hasOwn(curData, msgId)) {
            prevLabel = curData[msgId] ?? null;
          }
        }
        return {
          undoBefore: { messageId: msgId, prevLabel },
          undoAfter: { messageId: msgId, label },
        };
      },
      execute: async (input, ctx) => {
        const msgId = sanitizeId(input.messageId);
        const label = String(input.label).slice(0, 60);
        const res = await runConfinedFsHelperAsync(
          {
            op: "flock_json_update",
            action: "mail_label_set",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["inbox", "mail-labels.json"],
            messageId: msgId,
            label,
            maxBytes: 1048576,
          },
          { signal: ctx?.abortSignal },
        );
        return {
          data: { messageId: msgId, label: res.label },
          summary: `메일 분류(${msgId} → ${res.label})`,
          undoBefore: { messageId: msgId, prevLabel: res.prevLabel ?? null },
          undoAfter: { messageId: msgId, label: res.label },
        };
      },
      undo: async (beforeState, afterState, ctx) => {
        if (!afterState || !Object.hasOwn(afterState, "label")) {
          throw httpError(409, "Cannot safely undo mail label: missing post-execution label state.");
        }
        try {
          await runConfinedFsHelperAsync({
            op: "flock_json_update",
            action: "mail_label_undo",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["inbox", "mail-labels.json"],
            messageId: beforeState.messageId,
            expectedLabel: afterState.label,
            prevLabel: beforeState.prevLabel ?? null,
            maxBytes: 1048576,
          });
          return `메일 라벨 복원 (${beforeState.messageId})`;
        } catch (err) {
          if (err?.statusCode === 409) throw err;
          throw httpError(409, `Cannot undo mail label: label store unreadable or changed (${err?.message || err}).`);
        }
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
      prepareUndoBefore: async (input, ctx) => {
        const safeTo = normalizeSingleEmail(input.to);
        const safeId = sanitizeId(input.draftId);
        const draftObj = {
          draftId: safeId,
          to: safeTo,
          subject: String(input.subject),
          body: String(input.body),
          savedAt: new Date().toISOString(),
        };
        const nextBuf = Buffer.from(JSON.stringify(draftObj, null, 2), "utf8");
        if (nextBuf.length > 262144) {
          throw httpError(400, "Draft content exceeds maximum allowed size (262144 bytes).");
        }
        const snap = await runConfinedFsHelperAsync(
          {
            op: "read_optional_snapshot",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["outbox", "drafts", `${safeId}.json`],
            maxBytes: 262144,
          },
          { signal: ctx?.abortSignal },
        );
        const afterSha256 = crypto.createHash("sha256").update(nextBuf).digest("hex");
        ctx.preparedUndoState = {
          draftId: safeId,
          draftObj,
          nextBuf,
          afterSha256,
          expectedPrevExisted: Boolean(snap?.existed),
          expectedPrevSha256: snap?.existed ? String(snap.sha256 || "") : null,
        };
        return {
          undoBefore: {
            draftId: safeId,
            existed: Boolean(snap?.existed),
            prevBase64: snap?.existed ? (snap.contentBase64 ?? "") : null,
          },
          undoAfter: { draftId: safeId, afterSha256 },
        };
      },
      execute: async (input, ctx) => {
        const safeTo = normalizeSingleEmail(input.to);
        const safeId = sanitizeId(input.draftId);
        const prepared =
          ctx?.preparedUndoState?.draftId === safeId ? ctx.preparedUndoState : null;
        const draftObj = prepared?.draftObj || {
          draftId: safeId,
          to: safeTo,
          subject: String(input.subject),
          body: String(input.body),
          savedAt: new Date().toISOString(),
        };
        const nextBuf = prepared?.nextBuf || Buffer.from(JSON.stringify(draftObj, null, 2), "utf8");
        if (nextBuf.length > 262144) {
          throw httpError(400, "Draft content exceeds maximum allowed size (262144 bytes).");
        }
        const h = await runConfinedFsHelperAsync(
          {
            op: "write_note",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["outbox", "drafts", `${safeId}.json`],
            contentBase64: nextBuf.toString("base64"),
            ...(prepared
              ? {
                  expectedPrevExisted: Boolean(prepared.expectedPrevExisted),
                  expectedPrevSha256: prepared.expectedPrevSha256 ?? null,
                }
              : {}),
          },
          { signal: ctx?.abortSignal },
        );
        return {
          data: { saved: true, draftId: safeId, to: draftObj.to },
          summary: `회신 초안 저장: ${draftObj.subject}`,
          undoBefore: {
            draftId: safeId,
            existed: Boolean(h.existed),
            prevBase64: h.existed ? (h.previousBase64 ?? "") : null,
          },
          undoAfter: { draftId: safeId, afterSha256: h.afterSha256 },
        };
      },
      undo: async (beforeState, afterState, ctx) => {
        if (!afterState?.afterSha256) {
          throw httpError(409, "Cannot safely undo mail draft: missing post-execution checksum.");
        }
        if (beforeState.existed && typeof beforeState.prevBase64 !== "string") {
          throw httpError(409, "Cannot safely undo mail draft: missing lossless binary snapshot.");
        }
        const safeId = sanitizeId(beforeState.draftId);
        try {
          await runConfinedFsHelperAsync({
            op: "undo_write_note",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: mailExcludedRoots(ctx),
            parts: ["outbox", "drafts", `${safeId}.json`],
            existed: Boolean(beforeState.existed),
            expectedSha256: afterState.afterSha256,
            previousBase64: beforeState.existed ? (beforeState.prevBase64 ?? "") : null,
          });
          return beforeState.existed ? `이전 초안으로 복원` : `저장된 초안 삭제 복원`;
        } catch (err) {
          if (err?.statusCode === 409) throw err;
          throw httpError(409, `Cannot undo mail draft: target draft changed (${err?.message || err}).`);
        }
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
        } else if (resendKey && !ctx.disableLiveMail && ctx.cfg?.mail?.driver !== "local") {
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
        let receiptWarning = null;
        try {
          const receiptBuf = Buffer.from(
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
            "utf8",
          );
          if (receiptBuf.length > 262144) {
            throw httpError(400, "Mail receipt exceeds maximum allowed size (262144 bytes).");
          }
          await runConfinedFsHelperAsync(
            {
              op: "write_note",
              rootDir: ctx.cfg.workspaceRoot,
              excludedRoots: mailExcludedRoots(ctx),
              parts: ["outbox", "sent", `${receiptId}.json`],
              contentBase64: receiptBuf.toString("base64"),
            },
            { signal: ctx?.abortSignal },
          );
        } catch (err) {
          if (!sent) throw err;
          receiptWarning = String(err?.message || err);
        }

        const data = { sent, deliveryMode, remoteId, to: safeTo, subject: safeSubject };
        if (receiptWarning) data.receiptWarning = receiptWarning;
        return {
          data,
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
