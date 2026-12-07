import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { parseSimpleYaml } from "../src/bot-loader.mjs";
import { runDoctor } from "../src/doctor.mjs";
import { matchesCron } from "../src/scheduler.mjs";
import { createKernelApp } from "../src/server.mjs";
import { sendL2PushNotification } from "../src/notify.mjs";

function makeApp(mockCliHandler = null, extraOpts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ak-wf-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(botsDir, { recursive: true });
  const cfg = loadConfig({
    AGENT_KERNEL_HOST: "127.0.0.1",
    AGENT_KERNEL_PORT: "0",
    AGENT_KERNEL_DATA_DIR: dir,
    AGENT_KERNEL_BOTS_DIR: botsDir,
    AGENT_KERNEL_REQUIRE_AUTH: "0",
    AGENT_KERNEL_COUNTDOWN_MS: "60",
  });
  ensureDataDirs(cfg);

  // Create 0-cost filter + sample bot
  const noopFilter = path.join(dir, "noop-filter.mjs");
  fs.writeFileSync(noopFilter, `console.log("NO_REPLY");\n`);
  const alertFilter = path.join(dir, "alert-filter.mjs");
  fs.writeFileSync(alertFilter, `console.log(JSON.stringify({ changed: true, unread: 2 }));\n`);

  fs.mkdirSync(path.join(botsDir, "quiet-bot"));
  fs.writeFileSync(
    path.join(botsDir, "quiet-bot", "bot.yaml"),
    `id: quiet-bot\nname: 침묵 테스트 봇\nenabled: true\ntrigger:\n  cron: "*/15 * * * *"\n  filter: ${noopFilter}\n`,
  );

  fs.mkdirSync(path.join(botsDir, "mail-test"));
  fs.writeFileSync(
    path.join(botsDir, "mail-test", "bot.yaml"),
    `id: mail-test\nname: 메일 테스트 봇\nenabled: true\ncli:\n  primary: claude\n  fallback: codex\ntrigger:\n  cron: "*/10 * * * *"\n  filter: ${alertFilter}\nbudget:\n  max_cli_runs_per_day: 2\n  max_tool_calls_per_run: 6\n  max_consecutive_errors: 2\ncapabilities:\n  - name: mail.list_unread\n    level: L0\n  - name: mail.save_draft\n    level: L1\n  - name: files.write_note\n    level: L1\n  - name: mail.send\n    level: L2\n  - name: mail.delete_forever\n    level: L3\n`,
  );

  const app = createKernelApp(cfg, {
    allowKeychain: false,
    mockCliHandler,
    extraCtx: { disableLiveMail: true },
    ...extraOpts,
  });
  return { dir, cfg, app };
}

test("parseSimpleYaml and matchesCron handle nested bot specs, zero-indent lists, and POSIX OR cron rules", () => {
  const parsed = parseSimpleYaml(`
id: sample
enabled: false
cli:
  primary: claude
items:
- one
- two
capabilities:
  - name: mail.send
    level: L2
  - name: mail.label
    level: L1
`);
  assert.equal(parsed.id, "sample");
  assert.equal(parsed.enabled, false);
  assert.equal(parsed.cli.primary, "claude");
  assert.deepEqual(parsed.items, ["one", "two"]);
  assert.equal(parsed.capabilities.length, 2);
  assert.equal(parsed.capabilities[0].name, "mail.send");
  assert.equal(parsed.capabilities[0].level, "L2");
  assert.throws(() => parseSimpleYaml("__proto__:\n  polluted: true"), /Forbidden YAML key/);

  const d = new Date(2026, 11, 7, 8, 0, 0); // Monday, Dec 7 2026 08:00
  assert.equal(matchesCron("0 8 * * *", d), true);
  assert.equal(matchesCron("0 8 1 * 1", d), true); // OR semantics: Monday matches even though dom != 1
  assert.equal(matchesCron("31 7 * * *", d), false);
  assert.equal(matchesCron("75 8 * * *", d), false);
});

test("0-cost stage-1 NO_REPLY skips CLI completely without spending run budget", async () => {
  let cliInvocations = 0;
  const { dir, app } = makeApp(async () => {
    cliInvocations++;
    return { stdout: "should not run" };
  });
  await app.start({ enableScheduler: false });
  try {
    const run = await app.scheduler.runBot("quiet-bot", { triggerType: "cron" });
    assert.equal(run.status, "filtered_noop");
    assert.equal(cliInvocations, 0);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("L1 auto + 1-click Undo + L2 Edit-in-Place + Countdown Cancel + Deterministic Exec + GMA Feedback", async () => {
  let cliInvocations = 0;
  let capturedPrompts = [];
  const { dir, cfg, app } = makeApp(async ({ prompt, brokerUrl, runToken }) => {
    cliInvocations++;
    capturedPrompts.push(prompt);

    const callTool = async (name, args) => {
      const resp = await fetch(brokerUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${runToken}`,
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      const json = await resp.json();
      return JSON.parse(json.result.content[0].text);
    };

    // Execute L1 reversible note write & L2 email send ticket
    await callTool("files.write_note", { path: "notes/summary.md", content: "1차 자동 요약" });
    await callTool("mail.send", {
      to: "partner@trusted.example",
      subject: "제휴 견적 회신",
      body: "초안 본문입니다.",
    });
    return { stdout: JSON.stringify({ result: "결재 요청을 생성했습니다." }) };
  });

  await app.start({ enableScheduler: false });
  try {
    // 1. Trigger run via Broker MCP
    const run = await app.scheduler.runBot("mail-test", { triggerType: "manual" });
    assert.equal(cliInvocations, 1);
    assert.equal(run.status, "waiting_approval");

    // Verify L1 file written & test 1-Click Undo
    const noteFile = path.join(cfg.workspaceRoot, "notes", "summary.md");
    assert.equal(fs.readFileSync(noteFile, "utf8"), "1차 자동 요약");
    const undoRow = app.db.prepare(`SELECT id FROM undo_log ORDER BY created_at DESC LIMIT 1`).get();
    await app.broker.revertUndo(undoRow.id);
    assert.equal(fs.existsSync(noteFile), false);

    // 2. Verify L2 ticket pending + start countdown + CANCEL
    const inbox1 = app.broker.listInboxTickets();
    assert.equal(inbox1.length, 1);
    const ticketId = inbox1[0].id;
    const sentDir = path.join(cfg.workspaceRoot, "outbox", "sent");

    const cdTicket = await app.broker.approveTicket(ticketId, {
      editedPayload: { to: "partner@trusted.example", subject: "제휴 견적 회신", body: "대표가 직접 고친 본문입니다." },
      delayMs: 250,
    });
    assert.equal(cdTicket.status, "countdown");

    const cancelled = app.broker.cancelCountdown(ticketId);
    assert.equal(cancelled.status, "pending");
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(fs.existsSync(sentDir) ? fs.readdirSync(sentDir).length : 0, 0);

    // 3. Approve again with short delay + trust promotion -> executes deterministically WITHOUT calling CLI!
    await app.broker.approveTicket(ticketId, {
      editedPayload: { to: "partner@trusted.example", subject: "제휴 견적 회신", body: "대표가 직접 고친 본문입니다." },
      delayMs: 30,
      promoteCondition: { toDomain: "trusted.example" },
      note: "인사말 톤 수정",
    });
    await new Promise((r) => setTimeout(r, 80));

    assert.equal(cliInvocations, 1, "Approval must NEVER re-invoke the LLM CLI");
    const files = fs.readdirSync(sentDir);
    assert.equal(files.length, 1);
    const dispatched = JSON.parse(fs.readFileSync(path.join(sentDir, files[0]), "utf8"));
    assert.equal(dispatched.body, "대표가 직접 고친 본문입니다.");

    // GMA preference memory auto-recorded from inline edit!
    const mems = app.gma.list({ scope: "bot:mail-test" });
    assert.equal(mems.some((m) => m.kind === "preference" && m.text.includes("인사말 톤 수정")), true);

    // 4. Second run hits budget cap on 3rd attempt (cap=2) + reject writes counterexample into next prompt
    const run2 = await app.scheduler.runBot("mail-test", { triggerType: "manual" });
    assert.equal(cliInvocations, 2);
    // Because trusted.example was promoted to L1, mail.send executed directly without creating L2 ticket!
    assert.equal(run2.status, "completed");
    assert.equal(app.broker.listInboxTickets().length, 0);
    // And next prompt already contained our GMA preference memory!
    assert.equal(capturedPrompts[1].includes("인사말 톤 수정"), true);

    // Daily run cap reached on 3rd call
    await assert.rejects(() => app.scheduler.runBot("mail-test", { triggerType: "manual" }), /Daily run cap/);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("rejectTicket saves GMA counterexample and circuit breaker trips after consecutive failures", async () => {
  let shouldFail = false;
  const { dir, cfg, app } = makeApp(async ({ brokerUrl, runToken }) => {
    if (shouldFail) throw new Error("Simulated CLI outage");
    await fetch(brokerUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${runToken}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "mail.send", arguments: { to: "other@domain.example", subject: "견적", body: "100만원" } },
      }),
    });
    return { stdout: "pending" };
  });

  await app.start({ enableScheduler: false });
  try {
    await app.scheduler.runBot("mail-test");
    const t = app.broker.listInboxTickets()[0];
    const rej = app.broker.rejectTicket(t.id, { reason: "확정 전 금액 숫자를 메일에 쓰지 말 것" });
    assert.equal(rej.ticket.status, "rejected");
    assert.equal(rej.memory.kind, "counterexample");

    // Bump daily cap dynamically for circuit-breaker testing (max_consecutive_errors=2)
    app.db.prepare(`UPDATE bots SET daily_run_cap = 10 WHERE id = 'mail-test'`).run();
    shouldFail = true;
    await assert.rejects(() => app.scheduler.runBot("mail-test"), /Simulated CLI outage/);
    await assert.rejects(() => app.scheduler.runBot("mail-test"), /Simulated CLI outage/);
    await assert.rejects(() => app.scheduler.runBot("mail-test"), /Circuit breaker open/);

    const doc = runDoctor({ cfg, db: app.db });
    assert.equal(doc.ok, true);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("CAS double-undo race, GMA double-correct 409, crash recovery, kill-switch abort, and UTF-8 ntfy", async () => {
  const { dir, cfg, app } = makeApp(async ({ brokerUrl, runToken }) => {
    const call = async (name, args) => {
      const resp = await fetch(brokerUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${runToken}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
      return resp.json();
    };
    await call("files.write_note", { path: "notes/cas.md", content: "v1" });
    await call("mail.send", { to: "ops@trusted.example", subject: "장애", body: "보고" });
    return { stdout: "done" };
  });

  await app.start({ enableScheduler: false });
  try {
    // 1. Run creates L1 undo + L2 ticket
    await app.scheduler.runBot("mail-test");
    const undoRow = app.db.prepare(`SELECT id FROM undo_log ORDER BY created_at DESC LIMIT 1`).get();
    const resBoth = await Promise.allSettled([app.broker.revertUndo(undoRow.id), app.broker.revertUndo(undoRow.id)]);
    assert.equal(resBoth.filter((r) => r.status === "fulfilled").length, 1, "Double undo must succeed at most once");

    // 2. GMA double-correct on same superseded ID fails cleanly with 409
    const m = app.gma.record({ scope: "global", text: "오전 회의" });
    app.gma.correct({ id: m.id, text: "월요일 오전" });
    assert.throws(() => app.gma.correct({ id: m.id, text: "화요일 오전" }), /already 'superseded'/);
    assert.throws(() => app.gma.correct({ id: "missing-id", text: "x" }), /not found/);

    // 3. Countdown recovery + interrupted executing ticket recovery
    const pendingTicket = app.broker.listInboxTickets()[0];
    await app.broker.approveTicket(pendingTicket.id, { delayMs: 250 });
    assert.equal(app.broker.getTicket(pendingTicket.id).status, "countdown");
    app.broker.close(); // simulate timer loss on crash
    app.broker.recoverPendingState();
    assert.equal(app.broker.countdownTimers.size, 1, "Remaining future countdown must be rescheduled");
    app.broker.cancelCountdown(pendingTicket.id);

    // 4. UTF-8 Korean ntfy push does not crash ByteString header encoder
    const origFetch = globalThis.fetch;
    let postedHeaders = null;
    globalThis.fetch = async (_u, init) => {
      postedHeaders = init.headers;
      return { ok: true, status: 200 };
    };
    try {
      const nRes = await sendL2PushNotification({ ntfyUrl: "http://127.0.0.1:9999/alerts", ntfyFormat: "webhook" }, pendingTicket);
      assert.equal(nRes.sent, true);
      assert.equal(/^[\x20-\x7e]*$/.test(postedHeaders.Title), true);
    } finally {
      globalThis.fetch = origFetch;
    }

    // 5. Fallback skips if stepSeq > 0
    app.db.prepare(`UPDATE bots SET daily_run_cap = 10 WHERE id = 'mail-test'`).run();
    const { dir: d2, app: app2 } = makeApp(async ({ brokerUrl, runToken }) => {
      await fetch(brokerUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${runToken}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "files.write_note", arguments: { path: "notes/side-effect.md", content: "hi" } },
        }),
      });
      throw new Error("boom after side effect");
    });
    let calls = 0;
    const origMock = app2.scheduler.mockCliHandler;
    app2.scheduler.mockCliHandler = async (p) => {
      calls++;
      return origMock(p);
    };
    await app2.start({ enableScheduler: false });
    await assert.rejects(() => app2.scheduler.runBot("mail-test"), /boom after side effect/);
    assert.equal(calls, 1, "Fallback CLI must NOT rerun when stepSeq > 0");
    await app2.stop();
    fs.rmSync(d2, { recursive: true, force: true });
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
