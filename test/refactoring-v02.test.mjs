import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createPaseoAdapter } from "../src/adapters/paseo-adapter.mjs";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { callRemoteTool, recallFromRemote, syncRecordToRemote } from "../src/gma-remote.mjs";
import { createKernelApp } from "../src/server.mjs";
import { CTRL_BIDI_TEST_RE, isLoopbackHost, spawnBoundedSubprocess } from "../src/shared.mjs";

function makeTempKernelApp(opts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-v02-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(path.join(botsDir, "test-bot"), { recursive: true });
  fs.writeFileSync(
    path.join(botsDir, "test-bot", "bot.yaml"),
    `id: test-bot
name: 리팩토링 회귀 테스트 봇
enabled: true
budget:
  max_cli_runs_per_day: 20
  max_tool_calls_per_run: 8
  max_consecutive_errors: 1
capabilities:
  - name: files.write_note
    level: L1
  - name: mail.send
    level: L2
`,
  );

  const cfg = loadConfig({
    MYBEE_HOST: "127.0.0.1",
    MYBEE_PORT: "0",
    MYBEE_DATA_DIR: dir,
    MYBEE_BOTS_DIR: botsDir,
    MYBEE_REQUIRE_AUTH: "0",
    MYBEE_COUNTDOWN_MS: "50",
  });
  ensureDataDirs(cfg);

  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: { disableLiveMail: true, disableLiveCalendar: true },
    ...opts,
  });
  return { dir, cfg, app };
}

test("shared.mjs: bidi regex, isLoopbackHost, UTF-8 Korean truncation, EPIPE & sync abort safety", async () => {
  const dirty = "hello\u202Eworld";
  for (let i = 0; i < 6; i++) {
    assert.equal(CTRL_BIDI_TEST_RE.test(dirty), true, `Iteration ${i} must match bidi control char`);
    assert.equal(CTRL_BIDI_TEST_RE.test("clean@example.com"), false, `Iteration ${i} must not match clean text`);
  }

  for (const host of ["127.0.0.1", "::1", "localhost", "[::1]", " [::1] "]) {
    assert.equal(isLoopbackHost(host), true, `${host} must be recognized as loopback`);
  }
  for (const host of ["127.0.0.2", "0.0.0.0", "192.168.1.1", "example.com", ""]) {
    assert.equal(isLoopbackHost(host), false, `${host || "<empty>"} must NOT be loopback`);
  }

  const res = await spawnBoundedSubprocess({
    bin: process.execPath,
    args: ["-e", "process.stdout.write('한글테스트'.repeat(50)); process.stderr.write('가나다라');"],
    maxBytes: 4,
    timeoutMs: 5000,
  });
  assert.equal(res.stdout, "한", "Truncated 4-byte boundary on 3-byte UTF-8 Hangul must omit partial char without U+FFFD");
  assert.equal(Buffer.byteLength(res.stdout, "utf8") <= 4, true);
  assert.equal(Buffer.byteLength(res.stderr, "utf8") <= 4, true);

  // Sync abort immediately from onAbortRegister must not throw ReferenceError on uninitialized timer
  const fakeChild = Object.assign(new EventEmitter(), { pid: 0, stdout: new EventEmitter(), stderr: new EventEmitter(), kill() {} });
  await assert.rejects(
    () =>
      spawnBoundedSubprocess({
        bin: "fake",
        args: [],
        env: {},
        timeoutMs: 5000,
        spawnFn: () => fakeChild,
        onAbortRegister: (fn) => {
          if (fn) fn();
        },
      }),
    /cancelled by kill switch/,
  );

  // Early process exit while stdin has payload must swallow stdin EPIPE gracefully
  const epipeRes = await spawnBoundedSubprocess({
    bin: process.execPath,
    args: ["-e", "process.exit(0);"],
    stdinText: "large payload ".repeat(4096),
    timeoutMs: 5000,
  });
  assert.equal(typeof epipeRes.stdout, "string");
});

test("broker.mjs: CAS on edited/countdown/cancelled tickets, outcome_unknown, revert_unknown & reject timer order", async () => {
  const { dir, cfg, app } = makeTempKernelApp();
  await app.start({ enableScheduler: false });

  try {
    const bot = { id: "test-bot", maxToolCalls: 8, dailyRunCap: 20, config: { capabilityLevels: { "files.write_note": "L1", "mail.send": "L2" } } };

    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, started_at) VALUES ('run-v02-1a', 'test-bot', 'manual', 0, 'running', ?)`).run(new Date().toISOString());
    const tok1 = app.broker.openRunSession({ runId: "run-v02-1a", bot });
    const sess1 = app.broker.getSessionByToken(tok1);

    const t1 = await app.broker.invokeCapability(sess1, "mail.send", {
      to: "partner@trusted.example",
      subject: "초안",
      body: "원본 본문",
    });
    assert.equal(t1.status, "PENDING_APPROVAL");

    const row1 = app.broker.getTicket(t1.ticketId);
    assert.equal(row1.version, 1);

    await assert.rejects(
      () =>
        app.broker.approveTicket(t1.ticketId, {
          editedPayload: { to: "partner@trusted.example", subject: "수정", body: "스테일" },
          delayMs: 0,
          expectedVersion: 999,
          actor: "human",
        }),
      (err) => err?.statusCode === 409,
    );

    // P0 check: stale countdown finalizeTicketExecution MUST NOT execute a cancelled -> pending ticket!
    await app.broker.approveTicket(t1.ticketId, { delayMs: 25000, actor: "human" });
    const cdRow = app.broker.getTicket(t1.ticketId);
    assert.equal(cdRow.status, "countdown");
    app.broker.cancelCountdown(t1.ticketId);
    const pendingAgain = app.broker.getTicket(t1.ticketId);
    assert.equal(pendingAgain.status, "pending");
    await app.broker.finalizeTicketExecution(t1.ticketId, {
      expectedStatus: "countdown",
      expectedVersion: cdRow.version,
      actor: "human",
    });
    assert.equal(app.broker.getTicket(t1.ticketId).status, "pending", "Stale countdown claim must not execute cancelled ticket");

    const executed1 = await app.broker.approveTicket(t1.ticketId, {
      editedPayload: { to: "partner@trusted.example", subject: "확정 제목", body: "확정 본문" },
      delayMs: 0,
      expectedVersion: pendingAgain.version,
      actor: "human",
    });
    assert.equal(executed1.status, "executed");

    // Post-exec redaction/DB failure after cap.execute() must mark outcome_unknown (not stuck in executing)
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, started_at) VALUES ('run-v02-1b', 'test-bot', 'manual', 0, 'running', ?)`).run(new Date().toISOString());
    const tok2 = app.broker.openRunSession({ runId: "run-v02-1b", bot });
    const t2 = await app.broker.invokeCapability(app.broker.getSessionByToken(tok2), "mail.send", {
      to: "partner@trusted.example",
      subject: "사후 DB 실패 검증",
      body: "원본",
    });
    const mailCap = app.registry.get("mail.send");
    const origMailExec = mailCap.execute;
    let mailExecuted = false;
    mailCap.execute = async (payload, ctx) => {
      const r = await origMailExec(payload, ctx);
      mailExecuted = true;
      return r;
    };
    const origRedact = app.vault.redactOutput.bind(app.vault);
    app.vault.redactOutput = (v) => {
      if (mailExecuted && typeof v === "object" && v !== null) {
        throw new Error("Simulated post-exec redaction error");
      }
      return origRedact(v);
    };
    try {
      await assert.rejects(
        () => app.broker.approveTicket(t2.ticketId, { delayMs: 0, actor: "human" }),
        /Simulated post-exec redaction error/,
      );
    } finally {
      mailCap.execute = origMailExec;
      app.vault.redactOutput = origRedact;
    }
    assert.equal(app.broker.getTicket(t2.ticketId).status, "outcome_unknown");

    // Stuck 'reverting' undo_log must recover to 'revert_unknown' (never NULL) & post-undo DB failure keeps 'revert_unknown'
    app.db
      .prepare(
        `INSERT INTO undo_log (id, run_id, bot_id, capability, summary, before_state_json, after_state_json, created_at, reverted_at)
         VALUES ('undo-stuck-1', 'run-v02-1a', 'test-bot', 'files.write_note', 'stuck test', '{}', '{}', ?, 'reverting')`,
      )
      .run(new Date().toISOString());

    app.broker.recoverPendingState();
    const recoveredUndo = app.db.prepare(`SELECT reverted_at FROM undo_log WHERE id = 'undo-stuck-1'`).get();
    assert.equal(recoveredUndo.reverted_at, "revert_unknown");
    await assert.rejects(() => app.broker.revertUndo("undo-stuck-1"), (e) => e?.statusCode === 409);

    const origCapUndo = app.registry.get("files.write_note").undo;
    let undoExecCount = 0;
    app.db
      .prepare(
        `INSERT INTO undo_log (id, run_id, bot_id, capability, summary, before_state_json, after_state_json, created_at, reverted_at)
         VALUES ('undo-postfail-1', 'run-v02-1a', 'test-bot', 'files.write_note', 'postfail', '{}', '{}', ?, NULL)`,
      )
      .run(new Date().toISOString());
    app.registry.get("files.write_note").undo = async () => {
      undoExecCount++;
      return "rolled back";
    };
    const origRedact2 = app.vault.redactOutput.bind(app.vault);
    app.vault.redactOutput = (v) => {
      if (v === "rolled back") throw new Error("Post-undo DB error");
      return origRedact2(v);
    };
    try {
      await assert.rejects(() => app.broker.revertUndo("undo-postfail-1"), /Post-undo DB error/);
      const rowAfterPostFail = app.db.prepare(`SELECT reverted_at FROM undo_log WHERE id = 'undo-postfail-1'`).get();
      assert.equal(rowAfterPostFail.reverted_at, "revert_unknown");
      await assert.rejects(() => app.broker.revertUndo("undo-postfail-1"), (e) => e?.statusCode === 409);
      assert.equal(undoExecCount, 1, "Double-undo must never occur after post-undo DB error");
    } finally {
      app.registry.get("files.write_note").undo = origCapUndo;
      app.vault.redactOutput = origRedact2;
    }
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scheduler.stop() aborts running bot as 'interrupted' without incrementing consecutive_errors, & broker-only skips recovery", async () => {
  const { dir, cfg, app } = makeTempKernelApp({
    mockCliHandler: ({ signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      }),
  });
  await app.start({ enableScheduler: false });

  try {
    // 1. Verify broker-only app pointing at the same DB does NOT mutate 'running' run rows
    const liveRunId = "run-live-daemon";
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, started_at) VALUES (?, 'test-bot', 'manual', 0, 'running', ?)`).run(liveRunId, new Date().toISOString());
    const transient = createKernelApp(cfg, { routes: "broker-only", allowKeychain: false });
    await transient.start({ enableScheduler: false });
    assert.equal(app.scheduler.getRun(liveRunId).status, "running", "broker-only mode must not reset daemon running state");
    await transient.stop();
    app.db.prepare(`DELETE FROM runs WHERE id = ?`).run(liveRunId);

    // 2. Clean shutdown abort must NOT increment consecutive_errors (circuit breaker limit = 1)
    const runPromise = app.scheduler.runBot("test-bot", { triggerType: "manual", userInstruction: "작업 진행" }).catch((e) => e);
    for (let i = 0; i < 60 && !app.scheduler._activeControllers.has("test-bot"); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const t0 = performance.now();
    await Promise.all([app.stop(), app.stop()]); // coalesced duplicate stop()
    const stopElapsed = performance.now() - t0;
    await runPromise;
    assert.equal(stopElapsed < 1500, true, `Empty/aborted stop must finish promptly without hanging (${stopElapsed}ms)`);

    // Open fresh DB to inspect persisted shutdown state
    const inspectApp = createKernelApp(cfg, { routes: "broker-only", allowKeychain: false });
    try {
      const botRow = inspectApp.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'test-bot'`).get();
      assert.equal(botRow.consecutive_errors, 0, "Graceful shutdown abort must not increment consecutive_errors");
      const lastRun = inspectApp.db.prepare(`SELECT status FROM runs ORDER BY started_at DESC LIMIT 1`).get();
      assert.equal(lastRun.status, "interrupted");
    } finally {
      await inspectApp.stop();
    }
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("gma-remote.mjs + paseo-adapter.mjs: SSE frame, withdraw-during-sync, empty tokens, & concurrent/retry stopOne", async () => {
  const { dir, app } = makeTempKernelApp();
  await app.start({ enableScheduler: false });

  try {
    // 1. SSE JSON-RPC frame response & 3xx redirect rejection
    const sseResp = new Response(`event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"content":[{"text":"{\\"id\\":\\"rem-1\\"}"}]}}\n\n`, {
      status: 200,
      headers: { "content-type": "text/event-stream" },
    });
    const sseParsed = await callRemoteTool(
      { gmaUrl: "https://hub.example/mcp", gmaToken: "tok", fetcher: async () => sseResp },
      "memory_record",
      {},
    );
    assert.equal(sseParsed.id, "rem-1");

    await assert.rejects(
      () =>
        callRemoteTool(
          { gmaUrl: "https://hub.example/mcp", gmaToken: "tok", fetcher: async () => ({ status: 302, ok: false }) },
          "memory_record",
          {},
        ),
      /redirect refused/i,
    );

    // 2. Empty extracted tokens [] must NOT re-tokenize stopwords into memory_search
    const remoteCalls = [];
    await recallFromRemote(
      {
        gmaUrl: "https://hub.example/mcp",
        gmaToken: "tok",
        fetcher: async (_u, init) => {
          const body = JSON.parse(init.body);
          remoteCalls.push(body.params);
          return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [{ text: JSON.stringify({ results: [] }) }] } });
        },
      },
      { scope: "global", query: "확인", tokens: [], limit: 5 },
    );
    assert.equal(remoteCalls.some((c) => c.name === "memory_search"), false, "Empty extracted tokens must only run memory_list");

    // 3. Withdraw while syncRecordToRemote is in-flight must invoke memory_delete once remoteId returns
    let unlockSync;
    const syncGate = new Promise((r) => {
      unlockSync = r;
    });
    const syncOps = [];
    const ctx = {
      db: app.db,
      gmaUrl: "https://hub.example/mcp",
      gmaToken: "tok",
      fetcher: async (_u, init) => {
        const body = JSON.parse(init.body);
        syncOps.push(body.params);
        if (body.params.name === "memory_record") {
          await syncGate;
          return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [{ text: JSON.stringify({ id: "rem-race-1" }) }] } });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [{ text: JSON.stringify({ deleted: true }) }] } });
      },
    };
    const recMem = app.gma.record({ scope: "global", text: "동기화 중 철회 규칙" });
    const syncP = syncRecordToRemote(ctx, recMem.id, { scope: "global", kind: "rule", text: recMem.text });
    app.gma.withdraw(recMem.id, "사용 안함");
    unlockSync();
    await syncP;
    assert.equal(syncOps.some((op) => op.name === "memory_delete" && op.arguments.id === "rem-race-1"), true);
    assert.equal(app.gma.getMemory(recMem.id).state, "withdrawn");

    // 4. Paseo adapter concurrent stopOne dedup + retry retention on failure
    let remainingStopFailures = 2; // fail both initial cancelBotRuns and runTurn.catch cleanup
    let stopCalls = 0;
    const paseoCalls = [];
    const adapter = createPaseoAdapter({
      execFn: async (_bin, args, opts) => {
        paseoCalls.push(args[0]);
        if (args[0] === "run") return { stdout: JSON.stringify({ agentId: "ag_retry_1" }), stderr: "" };
        if (args[0] === "wait") {
          return new Promise((_r, rej) => opts.signal.addEventListener("abort", () => rej(new Error("aborted")), { once: true }));
        }
        if (args[0] === "stop") {
          stopCalls++;
          if (remainingStopFailures > 0) {
            remainingStopFailures--;
            throw new Error("Transient paseo daemon error");
          }
          return { stdout: "{}", stderr: "" };
        }
        return { stdout: "{}", stderr: "" };
      },
    });
    const turnP = adapter.runTurn({
      cfg: app.cfg || {},
      bot: { id: "paseo-r", cliPrimary: "claude", config: { runtime: { adapter: "paseo", provider: "claude" } } },
      cliId: "claude",
      prompt: "test",
      runId: "run-paseo-retry",
    }).catch((e) => e);
    for (let i = 0; i < 60 && !paseoCalls.includes("wait"); i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    const firstCancel = await adapter.cancelBotRuns("paseo-r", {});
    assert.deepEqual(firstCancel, [], "Failed stop returns empty stopped list");
    await turnP;
    const retryCancel = await adapter.cancelBotRuns("paseo-r", {});
    assert.deepEqual(retryCancel, ["ag_retry_1"], "Retained rec allows retry cancelBotRuns after cleanup to succeed");
    assert.equal(stopCalls >= 2, true);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("server.mjs + gma-bridge.mjs: /api/memory & /api/inbox pagination, offset clamp (1e20), conflict paging, & app.stop() waits for active L2 execution", async () => {
  const { dir, app } = makeTempKernelApp();
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;

  try {
    for (let i = 1; i <= 55; i++) {
      app.gma.record({
        scope: "global",
        kind: "rule",
        text: `페이지네이션 테스트 규칙 #${String(i).padStart(2, "0")}`,
        condition: `case-${i}`,
      });
    }

    const p1 = await (await fetch(`${base}/api/memory?state=active&limit=10&offset=0`)).json();
    assert.equal(p1.memories.length, 10);
    assert.equal(p1.total, 55);
    assert.equal(p1.truncated, true);

    const p6 = await (await fetch(`${base}/api/memory?state=active&limit=10&offset=50`)).json();
    assert.equal(p6.memories.length, 5);
    assert.equal(p6.total, 55);
    assert.equal(p6.truncated, false);

    // Offset clamp prevents 500 error on huge offsets (1e20)
    const hugeMemRes = await fetch(`${base}/api/memory?state=active&limit=10&offset=1e20`);
    assert.equal(hugeMemRes.status, 200);
    const hugeInboxRes = await fetch(`${base}/api/inbox?limit=10&offset=1e20`);
    assert.equal(hugeInboxRes.status, 200);

    // Conflict pagination honors limit & offset
    const mA = app.gma.record({ scope: "global", text: "충돌 규칙 A" });
    const mB = app.gma.record({ scope: "global", text: "충돌 규칙 B" });
    app.gma.addLink({ fromId: mA.id, toId: mB.id, relation: "contradicts", reason: "test conflict" });
    const confP1 = await (await fetch(`${base}/api/memory?state=conflict&limit=1&offset=0`)).json();
    assert.equal(confP1.memories.length, 1);
    assert.equal(confP1.total, 2);
    assert.equal(confP1.truncated, true);

    const bot = { id: "test-bot", maxToolCalls: 8, dailyRunCap: 20, config: { capabilityLevels: { "mail.send": "L2" } } };
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, started_at) VALUES ('run-v02-2a', 'test-bot', 'manual', 0, 'running', ?)`).run(new Date().toISOString());
    const tokA = app.broker.openRunSession({ runId: "run-v02-2a", bot });
    await app.broker.invokeCapability(app.broker.getSessionByToken(tokA), "mail.send", { to: "a@trusted.example", subject: "First", body: "1" });

    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, started_at) VALUES ('run-v02-2b', 'test-bot', 'manual', 0, 'running', ?)`).run(new Date().toISOString());
    const tokB = app.broker.openRunSession({ runId: "run-v02-2b", bot });
    const tStopRes = await app.broker.invokeCapability(app.broker.getSessionByToken(tokB), "mail.send", { to: "b@trusted.example", subject: "InFlightStop", body: "2" });

    const inboxPage1 = await (await fetch(`${base}/api/inbox?limit=1&offset=0`)).json();
    assert.equal(inboxPage1.items.length, 1);
    assert.equal(inboxPage1.total >= 2, true);
    assert.equal(inboxPage1.truncated, true);

    // Slow cap.execute during app.stop() must complete and commit before db.close()
    const origMailExec = app.registry.get("mail.send").execute;
    let execResolved = false;
    app.registry.get("mail.send").execute = async (payload, ctx) => {
      await new Promise((r) => setTimeout(r, 60));
      const out = await origMailExec(payload, ctx);
      execResolved = true;
      return out;
    };

    const approvePromise = app.broker.approveTicket(tStopRes.ticketId, { delayMs: 0, actor: "human" });
    await new Promise((r) => setTimeout(r, 15));
    await app.stop();
    const ticketDone = await approvePromise;
    assert.equal(execResolved, true);
    assert.equal(ticketDone.status, "executed", "Active L2 ticket execution must commit before db.close()");
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
