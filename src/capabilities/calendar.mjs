import { httpError } from "../shared.mjs";
import { getProtectedFileTargets, runConfinedFsHelperAsync } from "./files.mjs";
import { normalizeSingleEmail } from "./mail.mjs";
import {
  insertCalendarViaGws,
  listCalendarViaGws,
  sanitizeHeaderSingleLine,
  selectCalendarDriver,
} from "./mail-drivers.mjs";

/**
 * Create local & Google Workspace (`gws`) calendar inspection and event proposal capabilities.
 * @param {{ execFileFn?: Function, resolveBinFn?: Function }} [opts]
 */
export function createCalendarCapabilities(opts = {}) {
  const calExcludedRoots = (ctx) => getProtectedFileTargets(ctx.cfg);

  return [
    {
      name: "calendar.list_events",
      title: "일정 조회 및 충돌 점검",
      defaultLevel: "L0",
      irreversible: false,
      externalEffect: false,
      untrustedOutput: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: [],
        properties: { date: { type: "string", description: "조회 날짜 접두사 (YYYY-MM-DD)" } },
      },
      execute: async (input, ctx) => {
        if (!ctx.disableLiveCalendar && selectCalendarDriver(ctx.cfg, opts) === "gws") {
          const rawEvents = await listCalendarViaGws({ cfg: ctx.cfg, date: input?.date || "", ...opts });
          const events = (ctx.vault ? ctx.vault.redactOutput(rawEvents) : rawEvents).slice(0, 30);
          return {
            data: { driver: "gws", events },
            taintExcerpt: events
              .map((e) => `${e.title || ""} ${e.start || ""} ${Array.isArray(e.attendees) ? e.attendees.join(",") : ""}`)
              .join("\n")
              .slice(0, 16384),
            summary: `Google Calendar(gws) 일정 ${events.length}건 조회`,
          };
        }
        let events = [];
        try {
          const h = await runConfinedFsHelperAsync({
            op: "read_bounded",
            rootDir: ctx.cfg.workspaceRoot,
            excludedRoots: calExcludedRoots(ctx),
            parts: ["inbox", "calendar.json"],
            maxBytes: 262144,
          });
          const rawTxt = Buffer.from(h.base64 || "", "base64").toString("utf8");
          events = rawTxt.trim() ? JSON.parse(rawTxt) : [];
        } catch (err) {
          if (!String(err?.message || "").includes("does not exist")) throw err;
        }
        const filtered = input?.date
          ? events.filter((e) => String(e.start || "").startsWith(String(input.date)))
          : events;
        const subset = filtered.slice(0, 30);
        return {
          data: { driver: "local", events: subset },
          taintExcerpt: subset.map((e) => `${e.title || ""} ${e.start || ""} ${Array.isArray(e.attendees) ? e.attendees.join(",") : ""}`).join("\n").slice(0, 16384),
          summary: `일정 ${filtered.length}건 조회`,
        };
      },
    },
    {
      name: "calendar.propose_event",
      title: "일정 등록·외부 초대 제안",
      defaultLevel: "L2",
      irreversible: false,
      externalEffect: true,
      schema: {
        type: "object",
        additionalProperties: false,
        required: ["title", "start", "end"],
        properties: {
          title: { type: "string", description: "일정 제목" },
          start: { type: "string", description: "시작 시각 ISO 문자열" },
          end: { type: "string", description: "종료 시각 ISO 문자열" },
          attendees: { type: "array", items: { type: "string" }, description: "초대 참석자 목록" },
        },
      },
      validate: (clean) => {
        const checkIsoDate = (raw) => {
          const str = String(raw || "").trim();
          const m = str.match(/^(\d{4})-(\d{2})-(\d{2})(?:$|[T\s].*)$/);
          if (!m) return Number.NaN;
          const y = Number(m[1]);
          const mo = Number(m[2]);
          const d = Number(m[3]);
          const checkDt = new Date(0);
          checkDt.setUTCFullYear(y, mo - 1, d);
          if (checkDt.getUTCFullYear() !== y || checkDt.getUTCMonth() + 1 !== mo || checkDt.getUTCDate() !== d) {
            return Number.NaN;
          }
          return Date.parse(str);
        };
        const sMs = checkIsoDate(clean.start);
        const eMs = checkIsoDate(clean.end);
        if (!Number.isFinite(sMs) || !Number.isFinite(eMs)) {
          throw httpError(400, "Calendar event 'start' and 'end' must be valid ISO date/time strings.");
        }
        if (eMs < sMs) {
          throw httpError(400, "Calendar event 'end' must not be earlier than 'start'.");
        }
      },
      execute: async (input, ctx) => {
        const safeTitle = sanitizeHeaderSingleLine(input.title, "title");
        const safeStart = sanitizeHeaderSingleLine(input.start, "start");
        const safeEnd = sanitizeHeaderSingleLine(input.end, "end");
        const safeAttendees = Array.isArray(input.attendees)
          ? input.attendees.map((a) => normalizeSingleEmail(String(a)))
          : [];

        let deliveryMode = "local_calendar_only";
        let remoteId = null;
        if (!ctx.disableLiveCalendar && selectCalendarDriver(ctx.cfg, opts) === "gws") {
          const gwsRes = await insertCalendarViaGws({
            cfg: ctx.cfg,
            title: safeTitle,
            start: safeStart,
            end: safeEnd,
            attendees: safeAttendees,
            ...opts,
          });
          deliveryMode = "gws_cli";
          remoteId = gwsRes.remoteId;
        }

        let mirrorWarning = null;
        try {
          const item = {
            id: remoteId || `evt-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`,
            title: safeTitle,
            start: safeStart,
            end: safeEnd,
            attendees: safeAttendees,
            deliveryMode,
            remoteId,
            createdAt: new Date().toISOString(),
          };
          await runConfinedFsHelperAsync(
            {
              op: "flock_json_update",
              action: "calendar_append",
              rootDir: ctx.cfg.workspaceRoot,
              excludedRoots: calExcludedRoots(ctx),
              parts: ["inbox", "calendar.json"],
              eventItem: item,
              maxBytes: 2097152,
            },
            { signal: ctx?.abortSignal },
          );
          return {
            data: { created: true, deliveryMode, remoteId, event: item },
            summary:
              deliveryMode === "gws_cli"
                ? `일정 등록 (gws_cli): ${item.title} (${item.start})`
                : `일정 등록: ${item.title} (${item.start})`,
          };
        } catch (err) {
          if (deliveryMode !== "gws_cli") throw err;
          mirrorWarning = String(err?.message || err);
        }
        const fallbackItem = {
          id: remoteId || `evt-${Date.now()}`,
          title: safeTitle,
          start: safeStart,
          end: safeEnd,
          attendees: safeAttendees,
          deliveryMode,
          remoteId,
          createdAt: new Date().toISOString(),
        };
        return {
          data: { created: true, deliveryMode, remoteId, event: fallbackItem, mirrorWarning },
          summary: `일정 등록 (gws_cli): ${fallbackItem.title} (${fallbackItem.start})`,
        };
      },
    },
  ];
}
