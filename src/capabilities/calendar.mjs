import fs from "node:fs";
import { readBoundedFileNoFollow, resolveConfinedPath, writeFileNoFollow } from "./files.mjs";

/**
 * Create local calendar inspection and event proposal capabilities.
 */
export function createCalendarCapabilities() {
  const calPath = (ctx) =>
    resolveConfinedPath(ctx.cfg.workspaceRoot, "inbox/calendar.json", {
      mustExist: false,
      excludedRoots: [ctx.cfg.botsDir],
    });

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
        const p = calPath(ctx);
        const events = fs.lstatSync(p, { throwIfNoEntry: false }) ? JSON.parse(readBoundedFileNoFollow(p, 131072).text) : [];
        const filtered = input?.date
          ? events.filter((e) => String(e.start || "").startsWith(String(input.date)))
          : events;
        const subset = filtered.slice(0, 30);
        return {
          data: { events: subset },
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
      execute: async (input, ctx) => {
        const p = calPath(ctx);
        const events = fs.lstatSync(p, { throwIfNoEntry: false }) ? JSON.parse(readBoundedFileNoFollow(p, 131072).text) : [];
        const item = {
          id: `evt-${Date.now()}`,
          title: String(input.title),
          start: String(input.start),
          end: String(input.end),
          attendees: Array.isArray(input.attendees) ? input.attendees.map(String) : [],
          createdAt: new Date().toISOString(),
        };
        events.push(item);
        writeFileNoFollow(p, JSON.stringify(events, null, 2));
        return {
          data: { created: true, event: item },
          summary: `일정 등록: ${item.title} (${item.start})`,
        };
      },
    },
  ];
}
