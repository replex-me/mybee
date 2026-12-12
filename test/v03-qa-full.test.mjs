import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { getBot, loadBotsFromDir, upsertBotDefinition } from "../src/bot-loader.mjs";
import { buildCapabilityRegistry, validateCapabilityInput } from "../src/capabilities/index.mjs";
import { moveFileNoClobber, writeBinaryNoFollow } from "../src/capabilities/files.mjs";
import { listCalendarViaGws, listUnreadViaHimalaya } from "../src/capabilities/mail-drivers.mjs";
import { isDisallowedIp } from "../src/capabilities/web-watch.mjs";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { openDatabase, isGlobalKillActive } from "../src/db.mjs";
import { loadConnectorsFromFile, approveConnectorsFile } from "../src/connector-loader.mjs";
import { formatContextBrief } from "../src/context.mjs";
import { createExternalBot } from "../src/external-hub.mjs";
import { GmaBridge } from "../src/gma-bridge.mjs";
import { mapScopeToRemote, unmapRemoteScope } from "../src/gma-remote.mjs";
import { handleOperatorMcp } from "../src/operator-mcp.mjs";
import { buildOverview, buildFilteredSummary } from "../src/overview.mjs";
import { evaluatePolicy, inferSuggestedCondition, listPolicyRules, validatePromoteSpec } from "../src/policy.mjs";
import { matchesCron } from "../src/scheduler.mjs";
import { createKernelApp } from "../src/server.mjs";
import { httpError } from "../src/shared.mjs";
import { BlindVault, resolveAgeBinary } from "../src/vault.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(__dirname, "..", "bin", "mybee.mjs");

function makeQaEnv(prefix = "mybee-qa-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(botsDir, { recursive: true });
  return { dir, botsDir };
}

function makeQaConfig(dir, botsDir, extra = {}) {
  const cfg = loadConfig({
    MYBEE_HOST: "127.0.0.1",
    MYBEE_PORT: "0",
    MYBEE_EXT_HUB_PORT: "0",
    MYBEE_DATA_DIR: dir,
    MYBEE_BOTS_DIR: botsDir,
    MYBEE_USER: "qaadmin",
    MYBEE_PASSWORD: "qa-password-1234",
    MYBEE_API_TOKEN: "mybee_api_qa_9999",
    MYBEE_MCP_TOKEN: "mybee_mcp_qa_9999",
    MYBEE_COUNTDOWN_MS: "0",
    ...extra,
  });
  ensureDataDirs(cfg);
  return cfg;
}

function writeBotYaml(botsDir, id, yamlBody) {
  const botDir = path.join(botsDir, id);
  fs.mkdirSync(botDir, { recursive: true });
  fs.writeFileSync(path.join(botDir, "bot.yaml"), yamlBody, "utf8");
  return botDir;
}

function seedRun(db, botId, runId = `run-${Math.random().toString(36).slice(2, 10)}`) {
  db.prepare(
    `INSERT INTO runs (id, bot_id, trigger_type, status, started_at) VALUES (?, ?, 'manual', 'running', ?)`,
  ).run(runId, botId, new Date().toISOString());
  return runId;
}

function runCliAsync(args, env = {}) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLI_BIN, ...args],
      { env: { ...process.env, ...env }, timeout: 15000 },
      (error, stdout, stderr) => {
        resolve({
          code: error ? (typeof error.code === "number" ? error.code : 1) : 0,
          stdout: String(stdout || ""),
          stderr: String(stderr || ""),
        });
      },
    );
  });
}

test("QA-1. Lossless >64KB UTF-8/binary undo & 409 external-modification checks (files.write_note & mail.save_draft)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa1-");
  writeBotYaml(
    botsDir,
    "writer-bot",
    `id: writer-bot
name: 문서작성봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
  - name: mail.save_draft
    level: L1
`,
  );
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false, extraCtx: { disableLiveMail: true } });

  try {
    // 1a. files.write_note >64KB lossless UTF-8 restore + 409 external edit
    const bigNoteRel = "notes/big-utf8.md";
    const bigNoteAbs = path.join(cfg.workspaceRoot, bigNoteRel);
    fs.mkdirSync(path.dirname(bigNoteAbs), { recursive: true });
    const origNote = ("한글유니코드테스트_가나다라마바사_🚀_LINE\n").repeat(1800); // > 90KB UTF-8
    assert.ok(Buffer.byteLength(origNote, "utf8") > 65536);
    fs.writeFileSync(bigNoteAbs, origNote, "utf8");

    const bot = app.db.prepare(`SELECT * FROM bots WHERE id = 'writer-bot'`).get();
    assert.ok(bot);
    const botObj = { id: bot.id, config: JSON.parse(bot.config_json), dailyRunCap: 24, maxToolCalls: 8 };

    const sess1 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "writer-bot", "r-note-1"), bot: botObj }),
    );
    const r1 = await app.broker.invokeCapability(sess1, "files.write_note", {
      path: bigNoteRel,
      content: "짧게 덮어쓴 노트 내용",
    });
    assert.equal(r1.status, "EXECUTED");
    assert.equal(fs.readFileSync(bigNoteAbs, "utf8"), "짧게 덮어쓴 노트 내용");

    await app.broker.revertUndo(r1.undoId);
    assert.equal(fs.readFileSync(bigNoteAbs, "utf8"), origNote);

    // Trigger 409 when file changes externally after execution
    const sess2 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "writer-bot", "r-note-2"), bot: botObj }),
    );
    const r2 = await app.broker.invokeCapability(sess2, "files.write_note", {
      path: bigNoteRel,
      content: "두번째 수정 내용",
    });
    fs.writeFileSync(bigNoteAbs, "외부 프로세스가 변경함", "utf8");
    await assert.rejects(() => app.broker.revertUndo(r2.undoId), (err) => err?.statusCode === 409);

    // 1b. mail.save_draft >64KB lossless restore + 409 external edit
    const draftPath = path.join(cfg.workspaceRoot, "outbox", "drafts", "draft-big.json");
    fs.mkdirSync(path.dirname(draftPath), { recursive: true });
    const origDraft = JSON.stringify({
      draftId: "draft-big",
      to: "orig@example.com",
      subject: "대용량 초안",
      body: ("초안본문테스트_힣_").repeat(3500), // > 90KB
    });
    assert.ok(Buffer.byteLength(origDraft, "utf8") > 65536);
    fs.writeFileSync(draftPath, origDraft, "utf8");

    const sess3 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "writer-bot", "r-draft-1"), bot: botObj }),
    );
    const d1 = await app.broker.invokeCapability(sess3, "mail.save_draft", {
      draftId: "draft-big",
      to: "next@example.com",
      subject: "새 제목",
      body: "짧은 본문",
    });
    assert.equal(d1.status, "EXECUTED");
    await app.broker.revertUndo(d1.undoId);
    assert.equal(fs.readFileSync(draftPath, "utf8"), origDraft);

    const sess4 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "writer-bot", "r-draft-2"), bot: botObj }),
    );
    const d2 = await app.broker.invokeCapability(sess4, "mail.save_draft", {
      draftId: "draft-big",
      to: "next2@example.com",
      subject: "세번째 제목",
      body: "본문",
    });
    fs.writeFileSync(draftPath, '{"tampered":true}', "utf8");
    await assert.rejects(() => app.broker.revertUndo(d2.undoId), (err) => err?.statusCode === 409);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-2 & QA-3. mail.send edit->countdown->cancel->restore(resetEdit/null)->approve, local driver skips Resend fetch & receiptWarning keeps executed", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa23-");
  writeBotYaml(
    botsDir,
    "mailer-bot",
    `id: mailer-bot
name: 메일봇
enabled: true
capabilities:
  - name: mail.send
    level: L2
`,
  );

  const sentLog = [];
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: {
      disableLiveMail: false,
      mailTransport: async (msg) => {
        sentLog.push(msg);
        return { id: `mock-${sentLog.length}` };
      },
    },
  });
  app.vault.setSecret("mail.resend_api_key", "re_test_secret_123456");

  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const basicAuth = "Basic " + Buffer.from("qaadmin:qa-password-1234").toString("base64");

  try {
    const bot = app.db.prepare(`SELECT * FROM bots WHERE id = 'mailer-bot'`).get();
    const botObj = { id: bot.id, config: JSON.parse(bot.config_json), dailyRunCap: 24, maxToolCalls: 8 };

    // 2a. Test resetEdit: true after edited countdown cancelled
    const sessA = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "mailer-bot", "r-mail-a"), bot: botObj }),
    );
    const propA = await app.broker.invokeCapability(sessA, "mail.send", {
      to: "orig@example.com",
      subject: "원본 제목",
      body: "원본 본문",
    });
    assert.equal(propA.status, "PENDING_APPROVAL");

    const loginRes = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(loginRes.status, 200);
    const { sessionToken } = await loginRes.json();
    const authHdr = { Authorization: `Bearer ${sessionToken}`, "Content-Type": "application/json" };

    const editCountdown = await fetch(`${base}/api/tickets/${propA.ticketId}/approve`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({
        editedPayload: { to: "edited@example.com", subject: "수정 제목", body: "수정 본문" },
        delayMs: 30000,
      }),
    });
    assert.equal(editCountdown.status, 200);
    const rowMid = app.db.prepare(`SELECT status, edited_payload_json FROM action_tickets WHERE id = ?`).get(propA.ticketId);
    assert.equal(rowMid.status, "countdown");
    assert.ok(rowMid.edited_payload_json);

    const cancelRes = await fetch(`${base}/api/tickets/${propA.ticketId}/cancel-countdown`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({}),
    });
    assert.equal(cancelRes.status, 200);

    const restoreApprove = await fetch(`${base}/api/tickets/${propA.ticketId}/approve`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({ resetEdit: true, delayMs: 0 }),
    });
    assert.equal(restoreApprove.status, 200);
    const doneA = app.db.prepare(`SELECT status, edited_payload_json FROM action_tickets WHERE id = ?`).get(propA.ticketId);
    assert.equal(doneA.status, "executed");
    assert.equal(doneA.edited_payload_json, null);
    assert.equal(sentLog.at(-1).to, "orig@example.com");

    // 2b. Test editedPayload: null also resets and clears edited_payload_json
    const sessB = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "mailer-bot", "r-mail-b"), bot: botObj }),
    );
    const propB = await app.broker.invokeCapability(sessB, "mail.send", {
      to: "orig-b@example.com",
      subject: "원본 B",
      body: "본문 B",
    });
    await fetch(`${base}/api/tickets/${propB.ticketId}/approve`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({
        editedPayload: { to: "edited-b@example.com", subject: "수정 B", body: "수정 B" },
        delayMs: 30000,
      }),
    });
    await fetch(`${base}/api/tickets/${propB.ticketId}/cancel-countdown`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({}),
    });
    const nullApprove = await fetch(`${base}/api/tickets/${propB.ticketId}/approve`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({ editedPayload: null, delayMs: 0 }),
    });
    assert.equal(nullApprove.status, 200);
    const doneB = app.db.prepare(`SELECT status, edited_payload_json FROM action_tickets WHERE id = ?`).get(propB.ticketId);
    assert.equal(doneB.status, "executed");
    assert.equal(doneB.edited_payload_json, null);
    assert.equal(sentLog.at(-1).to, "orig-b@example.com");

    // 3b. receiptWarning: block <workspace>/outbox/sent with a regular file after sent=true
    fs.rmSync(path.join(cfg.workspaceRoot, "outbox", "sent"), { recursive: true, force: true });
    fs.mkdirSync(path.join(cfg.workspaceRoot, "outbox"), { recursive: true });
    fs.writeFileSync(path.join(cfg.workspaceRoot, "outbox", "sent"), "blocking-file", "utf8");
    const sessC = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "mailer-bot", "r-mail-c"), bot: botObj }),
    );
    const propC = await app.broker.invokeCapability(sessC, "mail.send", {
      to: "warn@example.com",
      subject: "영수증 경고 테스트",
      body: "본문",
    });
    const warnApprove = await fetch(`${base}/api/tickets/${propC.ticketId}/approve`, {
      method: "POST",
      headers: authHdr,
      body: JSON.stringify({ delayMs: 0 }),
    });
    assert.equal(warnApprove.status, 200);
    const warnBody = await warnApprove.json();
    assert.equal(warnBody.ticket.status, "executed");
    assert.ok(warnBody.ticket.executionResult?.data?.receiptWarning);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 3a. Local driver blocks live Resend fetch when no mock mailTransport is provided
  const env3 = makeQaEnv("mybee-qa3a-");
  const cfgLocal = makeQaConfig(env3.dir, env3.botsDir, { MYBEE_MAIL_DRIVER: "local" });
  assert.equal(cfgLocal.mail.driver, "local");
  const registry = buildCapabilityRegistry({});
  const mailSend = registry.get("mail.send");
  const origFetch = globalThis.fetch;
  let resendFetchCalled = false;
  globalThis.fetch = async (url, ...rest) => {
    if (String(url).includes("api.resend.com")) {
      resendFetchCalled = true;
      throw new Error("Resend fetch must NOT be called when driver is local");
    }
    return origFetch(url, ...rest);
  };
  try {
    const out = await mailSend.execute(
      { to: "local@example.com", subject: "로컬드라이버", body: "본문" },
      {
        cfg: cfgLocal,
        disableLiveMail: false,
        vault: { getSecret: (k) => (k === "mail.resend_api_key" ? "re_live_blocked_123" : null) },
      },
    );
    assert.equal(resendFetchCalled, false);
    assert.equal(out.data.deliveryMode, "local_outbox_only");
    assert.equal(out.data.sent, false);
  } finally {
    globalThis.fetch = origFetch;
    fs.rmSync(env3.dir, { recursive: true, force: true });
  }
});

test("QA-4 & QA-5. Calendar validation, Himalaya/GWS driver fixes, memory/context isolation, SSRF CIDRs", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa45-");
  writeBotYaml(
    botsDir,
    "bot-a",
    `id: bot-a
name: 봇A
enabled: true
capabilities:
  - name: calendar.propose_event
    level: L2
  - name: memory.recall
    level: L0
  - name: memory.propose_candidate
    level: L1
  - name: context.recent_activity
    level: L0
`,
  );
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false, extraCtx: { disableLiveMail: true, disableLiveCalendar: true } });

  try {
    const bot = app.db.prepare(`SELECT * FROM bots WHERE id = 'bot-a'`).get();
    const botObj = { id: bot.id, memoryScope: "bot:bot-a", config: JSON.parse(bot.config_json), dailyRunCap: 24, maxToolCalls: 8 };
    app.vault.setSecret("secret.leak_token", "SUPER_SECRET_QA_TOKEN_987");

    // 4a. calendar.propose_event rejects bad dates and end < start BEFORE ticket creation
    const calSess = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "bot-a", "r-cal-1"), bot: botObj }),
    );
    await assert.rejects(
      () =>
        app.broker.invokeCapability(calSess, "calendar.propose_event", {
          title: "잘못된 날짜",
          start: "not-an-iso",
          end: "2026-12-12T10:00:00Z",
        }),
      (err) => err?.statusCode === 400,
    );
    await assert.rejects(
      () =>
        app.broker.invokeCapability(calSess, "calendar.propose_event", {
          title: "역전된 시간",
          start: "2026-12-12T12:00:00Z",
          end: "2026-12-12T10:00:00Z",
        }),
      (err) => err?.statusCode === 400,
    );
    const calTickets = app.db.prepare(`SELECT COUNT(*) AS cnt FROM action_tickets`).get().cnt;
    assert.equal(calTickets, 0);

    // 4b. listUnreadViaHimalaya excludes "Seen"
    const himalayaUnread = await listUnreadViaHimalaya({
      cfg: { mail: { himalayaBin: "himalaya" } },
      resolveBinFn: () => "/usr/bin/true",
      execFileFn: async () => ({
        stdout: JSON.stringify([
          { id: "1", from: "a@example.com", subject: "Seen msg", date: "2026-12-11", flags: ["Seen"] },
          { id: "2", from: "b@example.com", subject: "Unread msg", date: "2026-12-11", flags: ["Flagged"] },
        ]),
      }),
    });
    assert.equal(himalayaUnread.length, 1);
    assert.equal(himalayaUnread[0].id, "2");

    // 4c. listCalendarViaGws expands --days beyond 7 when target date > 7d ahead
    const futureDate = new Date(Date.now() + 14 * 86_400_000).toISOString().slice(0, 10);
    let capturedArgs = null;
    await listCalendarViaGws({
      cfg: { calendar: { gwsBin: "gws" } },
      date: futureDate,
      days: 7,
      resolveBinFn: () => "/usr/bin/true",
      execFileFn: async (_bin, args) => {
        capturedArgs = args;
        return { stdout: "[]" };
      },
    });
    const daysArg = capturedArgs.find((a) => a.startsWith("--days="));
    const passedDays = Number(daysArg.split("=")[1]);
    assert.ok(passedDays >= 14 && passedDays <= 31, `Expected expanded --days in [14..31], got ${daysArg}`);

    // 5a. memory.recall blocks cross-bot scope with 403
    const memSess = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "bot-a", "r-mem-1"), bot: botObj }),
    );
    await assert.rejects(
      () => app.broker.invokeCapability(memSess, "memory.recall", { query: "secret", scope: "bot:other-bot" }),
      (err) => err?.statusCode === 403,
    );

    // 5b. context.recent_activity excludes ext-* runs/tickets and ext_bot/local_untrusted digests, and redacts vault secrets
    const extRes = createExternalBot(app.db, {
      id: "ext-test-bot",
      name: "Ext Test",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    });
    const extBot = extRes.bot;
    app.db
      .prepare(
        `INSERT INTO runs (id, bot_id, trigger_type, status, started_at, summary, source_external_bot_id)
         VALUES ('run-ext-leak', ?, 'external_hub', 'executed', ?, 'EXTERNAL_LEAK_RUN', ?)`,
      )
      .run(`ext-${extBot.id}`, new Date().toISOString(), extBot.id);
    app.db
      .prepare(
        `INSERT INTO runs (id, bot_id, trigger_type, status, started_at, summary)
         VALUES ('run-local-ok', 'bot-a', 'manual', 'executed', ?, 'token=SUPER_SECRET_QA_TOKEN_987')`,
      )
      .run(new Date().toISOString());
    app.db
      .prepare(
        `INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, status, external_bot_id, created_at)
         VALUES ('tk-ext-1', 'run-ext-leak', ?, 'mail.send', 'Ext', 'EXTERNAL_LEAK_TICKET', '{}', 'h', 'executed', ?, ?)`,
      )
      .run(`ext-${extBot.id}`, extBot.id, new Date().toISOString());
    app.db
      .prepare(
        `INSERT INTO digest_items (id, run_id, bot_id, digest_slot, title, summary_md, source_kind, created_at)
         VALUES ('dg-ext', 'run-ext-leak', 'bot-a', 'morning', 'Ext', 'EXTERNAL_LEAK_DIGEST', 'ext_bot', ?),
                ('dg-untrusted', 'run-local-ok', 'bot-a', 'morning', 'Untrusted', 'UNTRUSTED_LEAK_DIGEST', 'local_untrusted', ?),
                ('dg-ok', 'run-local-ok', 'bot-a', 'morning', 'Safe', 'LOCAL_SAFE_DIGEST SUPER_SECRET_QA_TOKEN_987', 'local', ?)`,
      )
      .run(new Date().toISOString(), new Date().toISOString(), new Date().toISOString());

    const actRes = await app.broker.invokeCapability(memSess, "context.recent_activity", { scope: "all", limit: 10 });
    const serialized = JSON.stringify(actRes.data);
    assert.ok(!serialized.includes("EXTERNAL_LEAK_RUN"));
    assert.ok(!serialized.includes("EXTERNAL_LEAK_TICKET"));
    assert.ok(!serialized.includes("EXTERNAL_LEAK_DIGEST"));
    assert.ok(!serialized.includes("UNTRUSTED_LEAK_DIGEST"));
    assert.ok(!serialized.includes("SUPER_SECRET_QA_TOKEN_987"));
    assert.ok(serialized.includes("LOCAL_SAFE_DIGEST"));

    // 5c. memory.propose_candidate undo throws 409 after human adoption
    const propCand = await app.broker.invokeCapability(memSess, "memory.propose_candidate", {
      text: "채택될 후보 규칙",
      kind: "rule",
    });
    assert.equal(propCand.status, "EXECUTED");
    app.gma.adoptCandidate(propCand.data.candidateId, { actor: "human" });
    await assert.rejects(() => app.broker.revertUndo(propCand.undoId), (err) => err?.statusCode === 409);

    // 5d. SSRF CIDR blocks TEST-NET-2, TEST-NET-3, IPv6 site-local
    assert.equal(isDisallowedIp("198.51.100.1"), true);
    assert.equal(isDisallowedIp("203.0.113.1"), true);
    assert.equal(isDisallowedIp("fec0::1"), true);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-6. Scheduler cron/kill/noop/continuation, Policy pathPrefix/toPrefix/expiry/404, BotLoader, and GMA recall/reject", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa6-");
  const alphaDir = writeBotYaml(
    botsDir,
    "alpha-bot",
    `id: alpha-bot
name: 알파봇
enabled: true
trigger:
  cron: "0 9 * * *"
  filter: ./filter.mjs
runtime:
  adapter: native
  model: qwen3-local
capabilities:
  - name: files.move
    level: L2
  - name: files.write_note
    level: L1
continueOnApprove:
  instruction: Default plan should not re-inject
`,
  );
  fs.writeFileSync(path.join(alphaDir, "filter.mjs"), `process.stdout.write("NO_REPLY");\n`, "utf8");
  writeBotYaml(
    botsDir,
    "beta-bot",
    `id: beta-bot
name: 베타봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
  );

  let cliCalls = 0;
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: { disableLiveMail: true },
    mockCliHandler: async () => {
      cliCalls += 1;
      return { ok: true, summary: "mock done" };
    },
  });
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const hdrs = { Authorization: "Bearer mybee_api_qa_9999", "Content-Type": "application/json" };

  try {
    // 6a. Cron 1-7 weekday range matches Sunday (0/7) through Saturday (6)
    for (let dayOffset = 0; dayOffset < 7; dayOffset++) {
      const d = new Date(2026, 11, 6 + dayOffset, 9, 0, 0); // Dec 6 2026 is Sunday
      assert.equal(matchesCron("0 9 * * 1-7", d), true, `dow=${d.getDay()} should match 1-7`);
    }

    // 6b. Global kill persists in kv_meta even if all bots were individually killed first
    app.scheduler.setBotState("alpha-bot", { killed: true, enabled: false });
    app.scheduler.setBotState("beta-bot", { killed: true, enabled: false });
    await app.scheduler.killAllBots("ui", "qa-kill");
    assert.equal(isGlobalKillActive(app.db), true);
    const ovKilled = await (await fetch(`${base}/api/overview`, { headers: hdrs })).json();
    assert.equal(ovKilled.globalKilled, true);

    app.scheduler.reviveAllBots("ui");
    assert.equal(isGlobalKillActive(app.db), false);
    // Individually killed bots remain killed after reviveAllBots
    assert.equal(app.db.prepare(`SELECT killed FROM bots WHERE id = 'alpha-bot'`).get().killed, 1);

    // Revive bots cleanly for remaining tests
    app.scheduler.setBotState("alpha-bot", { killed: false, enabled: true });
    app.scheduler.setBotState("beta-bot", { killed: false, enabled: true });

    // 6c. filtered_noop resets consecutive_errors on live run, skips CLI on dryRun
    app.db.prepare(`UPDATE bots SET consecutive_errors = 2 WHERE id = 'alpha-bot'`).run();
    const noopLive = await app.scheduler.runBot("alpha-bot", { triggerType: "manual", dryRun: false });
    assert.equal(noopLive.status, "filtered_noop");
    assert.equal(app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'alpha-bot'`).get().consecutive_errors, 0);

    const cliBeforeDry = cliCalls;
    const noopDry = await app.scheduler.runBot("alpha-bot", { triggerType: "manual", dryRun: true });
    assert.equal(noopDry.status, "filtered_noop");
    assert.deepEqual(noopDry.previewActions, []);
    assert.equal(cliCalls, cliBeforeDry);

    // 6d. continueAfterApproval restores on 409 busy and does not re-inject bot.config.continueOnApprove
    const pRunId = "run-cont-parent";
    const contPlan = JSON.stringify({ instruction: "Once follow-up", depth: 0 });
    app.db
      .prepare(
        `INSERT INTO runs (id, bot_id, trigger_type, status, started_at, continue_on_approve_json)
         VALUES (?, 'alpha-bot', 'manual', 'executed', ?, ?)`,
      )
      .run(pRunId, new Date().toISOString(), contPlan);

    app.scheduler._inFlight.add("alpha-bot");
    const busyRes = await app.scheduler.continueAfterApproval(
      pRunId,
      { id: "tk-c", capability: "files.move", summary: "ok" },
      { summary: "ok", data: {} },
    );
    app.scheduler._inFlight.delete("alpha-bot");
    assert.equal(busyRes, null);
    assert.equal(
      app.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(pRunId).continue_on_approve_json,
      contPlan,
    );

    const contRun = await app.scheduler.continueAfterApproval(
      pRunId,
      { id: "tk-c", capability: "files.move", summary: "ok" },
      { summary: "ok", data: {} },
    );
    assert.ok(contRun?.id);
    const childRow = app.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(contRun.id);
    assert.equal(childRow.continue_on_approve_json, null);

    // 6e. Policy: files.move pathPrefix vs toPrefix, expired rules excluded, /api/policy/promote 404 unknown bot
    const reg = buildCapabilityRegistry({});
    const moveCap = reg.get("files.move");
    const nowPlus = new Date(Date.now() + 3600_000).toISOString();
    const pastIso = new Date(Date.now() - 3600_000).toISOString();
    app.db
      .prepare(
        `INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, enabled, expires_at, created_at)
         VALUES ('rule-active', 'alpha-bot', 'files.move', 'L1', '{"pathPrefix":"inbox","toPrefix":"archive"}', 1, ?, ?),
                ('rule-expired', 'alpha-bot', 'files.move', 'L1', '{"pathPrefix":"temp"}', 1, ?, ?)`,
      )
      .run(nowPlus, nowPlus, pastIso, pastIso);

    const listedRules = listPolicyRules(app.db);
    assert.ok(listedRules.some((r) => r.id === "rule-active"));
    assert.ok(!listedRules.some((r) => r.id === "rule-expired"));

    const alphaBotRow = { id: "alpha-bot", config: { capabilityLevels: { "files.move": "L2" } } };
    assert.equal(
      evaluatePolicy({
        db: app.db,
        bot: alphaBotRow,
        capabilityMeta: moveCap,
        payload: { fromPath: "inbox/a.txt", toPath: "archive/a.txt" },
      }).level,
      "L1",
    );
    assert.equal(
      evaluatePolicy({
        db: app.db,
        bot: alphaBotRow,
        capabilityMeta: moveCap,
        payload: { fromPath: "inbox/a.txt", toPath: "outside/a.txt" },
      }).level,
      "L2",
    );

    const promoUnknown = await fetch(`${base}/api/policy/promote`, {
      method: "POST",
      headers: hdrs,
      body: JSON.stringify({
        botId: "missing-bot",
        capability: "files.write_note",
        condition: { pathPrefix: "notes/" },
      }),
    });
    assert.equal(promoUnknown.status, 404);

    // 6f. bot-loader: preserves runtime.model, isolates malformed YAML, disables removed bot
    const alphaCfg = JSON.parse(app.db.prepare(`SELECT config_json FROM bots WHERE id = 'alpha-bot'`).get().config_json);
    assert.equal(alphaCfg.runtime.model, "qwen3-local");

    fs.writeFileSync(path.join(botsDir, "broken.json"), "{ invalid-json", "utf8");
    const reloadedWithBad = loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.ok(reloadedWithBad.some((b) => b.id === "alpha-bot"));
    const skipAudit = app.db.prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'BOT_LOAD_SKIPPED'`).get().cnt;
    assert.ok(skipAudit >= 1);

    // Remove broken.json so clean scan can disable removed beta-bot while leaving external proxy alone
    fs.unlinkSync(path.join(botsDir, "broken.json"));
    const extKeep = createExternalBot(app.db, {
      id: "ext-keep",
      name: "Keep",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    }).bot;
    app.db.prepare(`UPDATE bots SET enabled = 1 WHERE id = ?`).run(`ext-${extKeep.id}`);
    fs.rmSync(path.join(botsDir, "beta-bot"), { recursive: true, force: true });
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.equal(app.db.prepare(`SELECT enabled FROM bots WHERE id = 'beta-bot'`).get().enabled, 0);
    assert.equal(app.db.prepare(`SELECT enabled FROM bots WHERE id = ?`).get(`ext-${extKeep.id}`).enabled, 1);
    assert.equal(app.db.prepare(`SELECT enabled FROM external_bots WHERE id = ?`).get(extKeep.id).enabled, 1);

    // 6g. GMA bridge: topK=0, hops=0 vs hops=1, FTS beyond top-200, rejectCandidate 409 on active
    const recZero = await app.gma.recallContext({ scope: "global", query: "anything", topK: 0 });
    assert.deepEqual(recZero.items, []);

    const m1 = app.gma.record({ scope: "global", kind: "rule", text: "알파선언기준키워드", source: "qa" });
    const m2 = app.gma.record({ scope: "global", kind: "observation", text: "연결타겟메모리항목", source: "qa" });
    app.db.prepare(`UPDATE gma_memories SET created_at = '2020-01-01T00:00:00.000Z', updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`).run(m2.id);
    app.gma.record({ scope: "global", kind: "rule", text: "최신규칙앵커A", source: "qa" });
    app.gma.record({ scope: "global", kind: "rule", text: "최신규칙앵커B", source: "qa" });
    app.gma.addLink({ fromId: m1.id, toId: m2.id, relation: "supports", reason: "graph hop test" });

    const hop0 = await app.gma.recallContext({ scope: "global", query: "알파선언기준키워드", topK: 2, hops: 0 });
    assert.ok(hop0.items.some((i) => i.id === m1.id));
    assert.ok(!hop0.items.some((i) => i.id === m2.id));

    const hop1 = await app.gma.recallContext({ scope: "global", query: "알파선언기준키워드", topK: 2, hops: 1 });
    const hop1M2 = hop1.items.find((i) => i.id === m2.id);
    assert.ok(hop1M2 && hop1M2.matchReason.includes("연관 링크"));

    const oldMem = app.gma.record({ scope: "global", kind: "rule", text: "초장기보존특수키워드 항목", source: "qa" });
    app.db.prepare(`UPDATE gma_memories SET created_at = '2020-01-01T00:00:00.000Z', updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`).run(oldMem.id);
    for (let i = 0; i < 205; i++) {
      app.gma.record({ scope: "global", kind: "observation", text: `더미 최근 메모리 엔트리 번호 ${i}`, source: "qa" });
    }
    const oldHit = await app.gma.recallContext({ scope: "global", query: "초장기보존특수키워드", topK: 5, hops: 0 });
    assert.ok(oldHit.items.some((i) => i.id === oldMem.id));

    assert.throws(() => app.gma.rejectCandidate(m1.id, "wrong state"), (err) => err?.statusCode === 409);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-7. Server session persistence across restart, HTTP/HTTPS Secure cookie, 429 login rate limit, ext-* guard, connectors 422, memory redact/conflict filter, notify error", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa7-");
  writeBotYaml(
    botsDir,
    "srv-bot",
    `id: srv-bot
name: 서버봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
  );

  // Create broken connector in connectors.json so /api/connectors/approve yields 422
  const connPath = path.join(dir, "connectors.json");
  fs.writeFileSync(
    connPath,
    JSON.stringify({
      connectors: [
        {
          type: "restricted_cli",
          name: "ext.qa_bad_shell",
          bin: "/bin/sh",
          fixedArgs: ["-c"],
          argSlots: [],
          schema: { type: "object", additionalProperties: false, properties: {} },
        },
      ],
    }),
    { mode: 0o600 },
  );

  // Spin up failing ntfy stub server
  const failNtfySrv = http.createServer((_req, res) => {
    res.writeHead(500);
    res.end("ntfy exploded");
  });
  await new Promise((r) => failNtfySrv.listen(0, "127.0.0.1", r));
  const ntfyPort = failNtfySrv.address().port;

  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_CONNECTORS_FILE: connPath,
    MYBEE_NTFY_URL: `http://127.0.0.1:${ntfyPort}/qa-topic`,
  });
  const basicAuth = "Basic " + Buffer.from("qaadmin:qa-password-1234").toString("base64");
  const badAuth = "Basic " + Buffer.from("qaadmin:wrong-pass").toString("base64");

  let app1 = createKernelApp(cfg, { allowKeychain: false, extraCtx: { disableLiveMail: true } });
  let app2 = null;

  try {
    const { port: p1 } = await app1.start({ enableScheduler: false });
    const base1 = `http://127.0.0.1:${p1}`;

    // 7a. HTTP login omits Secure; x-forwarded-proto https sets Secure
    const httpLogin = await fetch(`${base1}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    assert.equal(httpLogin.status, 200);
    const setCookieHttp = httpLogin.headers.get("set-cookie") || "";
    assert.ok(setCookieHttp.includes("HttpOnly"));
    assert.ok(!/;\s*Secure\b/i.test(setCookieHttp));
    const cookiePair = setCookieHttp.split(";")[0];

    const httpsLogin = await fetch(`${base1}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json", "x-forwarded-proto": "https" },
      body: JSON.stringify({ remember: true }),
    });
    assert.equal(httpsLogin.status, 200);
    const setCookieHttps = httpsLogin.headers.get("set-cookie") || "";
    assert.ok(/;\s*Secure\b/i.test(setCookieHttps));

    // 7b. ext-* bots reject /run, /toggle, /capability-level with 403
    const extLocked = createExternalBot(app1.db, {
      id: "ext-locked",
      name: "Locked Ext",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    }).bot;
    const apiHdr = { Authorization: "Bearer mybee_api_qa_9999", "Content-Type": "application/json" };
    for (const [ep, payload] of [
      [`/api/bots/ext-${extLocked.id}/run`, {}],
      [`/api/bots/ext-${extLocked.id}/toggle`, { enabled: false }],
      [`/api/bots/ext-${extLocked.id}/capability-level`, { capability: "mail.send", level: "L2" }],
    ]) {
      const r = await fetch(`${base1}${ep}`, { method: "POST", headers: apiHdr, body: JSON.stringify(payload) });
      assert.equal(r.status, 403, `${ep} must reject ext-* with 403`);
    }

    // 7c. /api/connectors/approve returns 422 on connector item validation error
    const connGet = await (await fetch(`${base1}/api/connectors`, { headers: apiHdr })).json();
    const connApprove = await fetch(`${base1}/api/connectors/approve`, {
      method: "POST",
      headers: apiHdr,
      body: JSON.stringify({ expectedSha256: connGet.fileSha256 }),
    });
    assert.equal(connApprove.status, 422);

    // 7d. /api/memory redacts secrets & filters state=conflict by scope + query
    app1.vault.setSecret("qa.mem_secret", "MEM_SECRET_SHOULD_REDACT_777");
    const c1a = app1.gma.record({ scope: "bot:srv-bot", kind: "rule", text: "충돌A MEM_SECRET_SHOULD_REDACT_777", source: "qa" });
    const c1b = app1.gma.record({ scope: "bot:srv-bot", kind: "rule", text: "충돌A 반대", source: "qa" });
    app1.gma.addLink({ fromId: c1a.id, toId: c1b.id, relation: "contradicts", reason: "qa conflict A" });
    const c2a = app1.gma.record({ scope: "bot:other-bot", kind: "rule", text: "다른범위충돌", source: "qa" });
    const c2b = app1.gma.record({ scope: "bot:other-bot", kind: "rule", text: "다른범위반대", source: "qa" });
    app1.gma.addLink({ fromId: c2a.id, toId: c2b.id, relation: "contradicts", reason: "qa conflict B" });

    const confRes = await (
      await fetch(`${base1}/api/memory?state=conflict&scope=bot:srv-bot&query=충돌A`, { headers: apiHdr })
    ).json();
    const confStr = JSON.stringify(confRes);
    assert.ok(!confStr.includes("MEM_SECRET_SHOULD_REDACT_777"));
    assert.ok(confRes.memories.some((m) => m.id === c1a.id));
    assert.ok(!confRes.memories.some((m) => m.scope === "bot:other-bot"));

    // 7e. /api/notify/test returns 400 + error string on HTTP 500
    const notifyRes = await fetch(`${base1}/api/notify/test`, { method: "POST", headers: apiHdr, body: "{}" });
    assert.equal(notifyRes.status, 400);
    const notifyJson = await notifyRes.json();
    assert.equal(notifyJson.ok, false);
    assert.ok(typeof notifyJson.error === "string" && notifyJson.error.includes("500"));

    // 7f. 20 failed logins return 401; 21st returns 429 with Retry-After
    for (let i = 0; i < 20; i++) {
      const f = await fetch(`${base1}/api/auth/login`, {
        method: "POST",
        headers: { Authorization: badAuth, "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal(f.status, 401);
    }
    const throttled = await fetch(`${base1}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: badAuth, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(throttled.status, 429);
    assert.ok(Number(throttled.headers.get("retry-after")) >= 1);

    // 7g. Session cookie persists across kernel restart
    await app1.stop();
    app1 = null;
    app2 = createKernelApp(cfg, { allowKeychain: false, extraCtx: { disableLiveMail: true } });
    const { port: p2 } = await app2.start({ enableScheduler: false });
    const ovAfterRestart = await fetch(`http://127.0.0.1:${p2}/api/overview`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(ovAfterRestart.status, 200);
  } finally {
    if (app1) await app1.stop().catch(() => {});
    if (app2) await app2.stop().catch(() => {});
    await new Promise((r) => failNtfySrv.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-8. Operator MCP validation & SSE events, plus CLI subcommands and read-only doctor", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa8-");
  writeBotYaml(
    botsDir,
    "cli-bot",
    `id: cli-bot
name: CLI봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
  );
  const connPath = path.join(dir, "connectors.json");
  const safeBin = path.join(dir, "safe-echo");
  fs.writeFileSync(safeBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });
  fs.writeFileSync(
    connPath,
    JSON.stringify({
      connectors: [
        {
          type: "restricted_cli",
          name: "ext.cli_ok",
          title: "CLI OK",
          defaultLevel: "L2",
          bin: safeBin,
          argSlots: [],
          schema: { type: "object", additionalProperties: false, properties: {} },
        },
      ],
    }),
    { mode: 0o600 },
  );

  // 8a. MCP validation & SSE emission check
  const cfg = makeQaConfig(dir, botsDir, { MYBEE_CONNECTORS_FILE: connPath });
  const app = createKernelApp(cfg, { allowKeychain: false });
  const emitted = [];
  const mcpCtx = {
    db: app.db,
    cfg: app.cfg,
    broker: app.broker,
    scheduler: app.scheduler,
    gma: app.gma,
    vault: app.vault,
    adapterRegistry: app.adapterRegistry,
    listenPort: 4380,
    extHubPort: 0,
    onEvent: (ev, data) => emitted.push({ ev, data }),
  };

  try {
    const recRpc = await handleOperatorMcp(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "kernel_memory_record", arguments: { text: "MCP 테스트 기억" } } },
      mcpCtx,
    );
    assert.ok(!recRpc.result?.isError);
    assert.ok(emitted.some((e) => e.ev === "memory.updated"));

    app.db
      .prepare(
        `INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, enabled, created_at)
         VALUES ('r-mcp-1', 'cli-bot', 'files.write_note', 'L1', '{"pathPrefix":"notes/"}', 1, ?)`,
      )
      .run(new Date().toISOString());
    const revRpc = await handleOperatorMcp(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "kernel_policy_revoke", arguments: { ruleId: "r-mcp-1" } } },
      mcpCtx,
    );
    assert.ok(!revRpc.result?.isError);
    assert.ok(emitted.some((e) => e.ev === "policy.updated"));

    for (const [idx, name, args] of [
      [3, "kernel_status", { bogusArg: 1 }],
      [4, "kernel_approve", { ticketId: "tk-1", delayMs: 999999 }],
      [5, "kernel_run_bot", { botId: "cli-bot", dryRun: "yes" }],
    ]) {
      const bad = await handleOperatorMcp(
        { jsonrpc: "2.0", id: idx, method: "tools/call", params: { name, arguments: args } },
        mcpCtx,
      );
      assert.equal(bad.result?.isError, true, `${name} should reject invalid args`);
    }
  } finally {
    await app.stop().catch(() => {});
  }

  // Seed external bot for ext-bots list/revoke CLI test
  const envCli = {
    MYBEE_PORT: "0",
    MYBEE_EXT_HUB_PORT: "0",
    MYBEE_DATA_DIR: dir,
    MYBEE_BOTS_DIR: botsDir,
    MYBEE_CONNECTORS_FILE: connPath,
    MYBEE_API_TOKEN: "mybee_api_qa_9999",
    MYBEE_MCP_TOKEN: "mybee_mcp_qa_9999",
  };
  const helpOut = await runCliAsync(["--help"], envCli);
  assert.equal(helpOut.code, 0);
  assert.ok(helpOut.stdout.includes("connectors"));

  const bogusOut = await runCliAsync(["totally-unknown-cmd"], envCli);
  assert.notEqual(bogusOut.code, 0);
  assert.ok(bogusOut.stderr.includes("Unknown command"));

  const botsOut = await runCliAsync(["bots"], envCli);
  assert.equal(botsOut.code, 0);
  assert.ok(JSON.parse(botsOut.stdout).some((b) => b.id === "cli-bot"));

  const killOut = await runCliAsync(["kill-all", "cli", "qa"], envCli);
  assert.equal(killOut.code, 0);
  assert.equal(JSON.parse(killOut.stdout).killedBots, 1);

  const reviveOut = await runCliAsync(["revive-all"], envCli);
  assert.equal(reviveOut.code, 0);

  const connApproveCli = await runCliAsync(["connectors", "approve"], envCli);
  assert.equal(connApproveCli.code, 0);
  const parsedConnApprove = JSON.parse(connApproveCli.stdout);
  assert.equal(parsedConnApprove.ok, true);
  assert.ok(parsedConnApprove.approvedSha256 && parsedConnApprove.fileSha256 === parsedConnApprove.approvedSha256);

  const connListCli = await runCliAsync(["connectors", "list"], envCli);
  assert.equal(connListCli.code, 0);
  assert.equal(JSON.parse(connListCli.stdout).pendingReapproval, false);

  // Create external bot directly and verify ext-bots list + revoke
  const dbCheck = openDatabase(cfg.dbPath);
  const extCliBot = createExternalBot(dbCheck, {
    id: "ext-cli-test",
    name: "CLI Ext",
    allowedScopes: ["global"],
    allowedCapabilities: ["mail.send"],
  }).bot;
  dbCheck.close();

  const extListCli = await runCliAsync(["ext-bots", "list"], envCli);
  assert.equal(extListCli.code, 0);
  assert.ok(JSON.parse(extListCli.stdout).some((e) => e.id === extCliBot.id));

  const extRevCli = await runCliAsync(["ext-bots", "revoke", extCliBot.id], envCli);
  assert.equal(extRevCli.code, 0);
  assert.equal(JSON.parse(extRevCli.stdout).enabled, false);

  // Verify doctor is strictly read-only on DB bots table even when a new YAML is added
  writeBotYaml(
    botsDir,
    "unloaded-bot",
    `id: unloaded-bot
name: 미로드봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
  );
  const docOut = await runCliAsync(["doctor"], envCli);
  assert.equal(docOut.code, 0);
  const dbAfterDoc = openDatabase(cfg.dbPath);
  const insertedByDoctor = dbAfterDoc.prepare(`SELECT id FROM bots WHERE id = 'unloaded-bot'`).get();
  dbAfterDoc.close();
  assert.equal(insertedByDoctor, undefined);

  fs.rmSync(dir, { recursive: true, force: true });
});

test("QA-9. Post-audit P0 remediations: auth-toggle session invalidation, /api/* rate limit, PUBLIC_URL Host Secure cookie, files.move migration+promotion, ext-* blocks, legacy undo 409, multi-hop GMA scope & global-kill inheritance", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa9-");
  writeBotYaml(
    botsDir,
    "qa9-bot",
    `id: qa9-bot
name: QA9봇
enabled: true
capabilities:
  - name: files.move
    level: L2
  - name: files.write_note
    level: L1
  - name: mail.save_draft
    level: L1
  - name: memory.recall
    level: L0
`,
  );

  // 1a. Auth-toggle / credential-rotation session invalidation & Host PUBLIC_URL Secure cookie
  let appNoAuth = null;
  let app1 = null;
  let app2 = null;
  try {
    const cfgNoAuth = makeQaConfig(dir, botsDir, { MYBEE_REQUIRE_AUTH: "0" });
    appNoAuth = createKernelApp(cfgNoAuth, { allowKeychain: false });
    const { port: p0 } = await appNoAuth.start({ enableScheduler: false });
    const noAuthLogin = await fetch(`http://127.0.0.1:${p0}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    assert.equal(noAuthLogin.status, 200);
    assert.equal(appNoAuth.db.prepare(`SELECT COUNT(*) AS cnt FROM ui_sessions`).get().cnt, 0);
    await appNoAuth.stop();
    appNoAuth = null;

    const cfgAuth1 = makeQaConfig(dir, botsDir, {
      MYBEE_REQUIRE_AUTH: "1",
      MYBEE_PASSWORD: "first-pw-1234",
      MYBEE_PUBLIC_URL: "https://mybee.example.ts.net",
    });
    app1 = createKernelApp(cfgAuth1, { allowKeychain: false });
    const { port: p1 } = await app1.start({ enableScheduler: false });
    const basic1 = "Basic " + Buffer.from("qaadmin:first-pw-1234").toString("base64");
    const loginRes = await new Promise((resolve, reject) => {
      const payload = JSON.stringify({ remember: true });
      const req = http.request(
        {
          host: "127.0.0.1",
          port: p1,
          path: "/api/auth/login",
          method: "POST",
          headers: {
            Authorization: basic1,
            Host: "mybee.example.ts.net",
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(payload),
          },
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode, setCookie: res.headers["set-cookie"]?.[0] || "" });
        },
      );
      req.on("error", reject);
      req.end(payload);
    });
    assert.equal(loginRes.status, 200);
    const setCookieMatchedHost = loginRes.setCookie;
    assert.ok(/;\s*Secure\b/i.test(setCookieMatchedHost));
    const cookiePair = setCookieMatchedHost.split(";")[0];

    // /api/* direct credential brute-force rate limit (20 fails -> 21st returns 429)
    const badBasic = "Basic " + Buffer.from("qaadmin:wrong-pass").toString("base64");
    for (let i = 0; i < 20; i++) {
      const failApi = await fetch(`http://127.0.0.1:${p1}/api/overview`, { headers: { Authorization: badBasic } });
      assert.equal(failApi.status, 401);
    }
    const rateApi = await fetch(`http://127.0.0.1:${p1}/api/overview`, { headers: { Authorization: badBasic } });
    assert.equal(rateApi.status, 429);
    assert.ok(Number(rateApi.headers.get("retry-after")) >= 1);

    await app1.stop();
    app1 = null;

    // Rotating MYBEE_PASSWORD must invalidate prior DB ui_sessions on restart
    const cfgAuth2 = makeQaConfig(dir, botsDir, {
      MYBEE_REQUIRE_AUTH: "1",
      MYBEE_PASSWORD: "rotated-pw-5678",
    });
    app2 = createKernelApp(cfgAuth2, { allowKeychain: false });
    const { port: p2 } = await app2.start({ enableScheduler: false });
    const staleOv = await fetch(`http://127.0.0.1:${p2}/api/overview`, { headers: { Cookie: cookiePair } });
    assert.equal(staleOv.status, 401);
    assert.equal(app2.db.prepare(`SELECT COUNT(*) AS cnt FROM ui_sessions`).get().cnt, 0);

    const base2 = `http://127.0.0.1:${p2}`;
    const apiHdr = { Authorization: "Bearer mybee_api_qa_9999", "Content-Type": "application/json" };

    // 2. files.move inferSuggestedCondition -> toPrefix passes validatePromoteSpec + legacy migration
    const moveCond = inferSuggestedCondition("files.move", { fromPath: "inbox/doc.md", toPath: "archive/2026/doc.md" });
    assert.deepEqual(moveCond, { toPrefix: "archive/2026" });
    const reg = buildCapabilityRegistry({});
    const moveCap = reg.get("files.move");
    assert.doesNotThrow(() =>
      validatePromoteSpec(app2.db, {
        botId: "qa9-bot",
        capability: "files.move",
        condition: moveCond,
        payloadOverride: { fromPath: "inbox/doc.md", toPath: "archive/2026/doc.md" },
        capabilityMeta: moveCap,
      }),
    );

    const legDbPath = path.join(dir, "legacy-upgrade.sqlite");
    const legRawDb = new DatabaseSync(legDbPath);
    legRawDb.exec(`
      CREATE TABLE kv_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
      CREATE TABLE policy_rules (
        id TEXT PRIMARY KEY, bot_id TEXT NOT NULL, capability TEXT NOT NULL, level TEXT NOT NULL,
        match_condition_json TEXT NOT NULL, promoted_from_ticket_id TEXT, enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL, expires_at TEXT
      );
      INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, enabled, created_at)
      VALUES ('leg-move', 'qa9-bot', 'files.move', 'L1', '{"pathPrefix":"archive"}', 1, '2026-12-01T00:00:00Z');
    `);
    legRawDb.close();
    const migratedDb = openDatabase(legDbPath);
    const migCond = JSON.parse(migratedDb.prepare(`SELECT match_condition_json FROM policy_rules WHERE id = 'leg-move'`).get().match_condition_json);
    assert.deepEqual(migCond, { toPrefix: "archive" });
    assert.equal(
      evaluatePolicy({
        db: migratedDb,
        bot: { id: "qa9-bot", config: { capabilityLevels: { "files.move": "L2" } } },
        capabilityMeta: moveCap,
        payload: { fromPath: "inbox/x.txt", toPath: "archive/x.txt" },
      }).level,
      "L1",
    );
    assert.equal(
      evaluatePolicy({
        db: migratedDb,
        bot: { id: "qa9-bot", config: { capabilityLevels: { "files.move": "L2" } } },
        capabilityMeta: moveCap,
        payload: { fromPath: "archive/x.txt", toPath: "outside/x.txt" },
      }).level,
      "L2",
    );
    migratedDb.close();

    // ext-* blocked on /api/command, kernel_run_bot, scheduler.runBot, /api/policy/promote (without polluting known_domains)
    const ext = createExternalBot(app2.db, {
      id: "ext-qa9",
      name: "QA9 Ext",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    }).bot;
    const extProxyId = `ext-${ext.id}`;
    await assert.rejects(() => app2.scheduler.runBot(extProxyId, { triggerType: "manual" }), (e) => e?.statusCode === 403);
    const cmdExtRes = await fetch(`${base2}/api/command`, {
      method: "POST",
      headers: apiHdr,
      body: JSON.stringify({ botId: extProxyId, instruction: "run ext" }),
    });
    assert.equal(cmdExtRes.status, 403);
    const mcpExtRun = await handleOperatorMcp(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "kernel_run_bot", arguments: { botId: extProxyId } } },
      { db: app2.db, cfg: cfgAuth2, broker: app2.broker, scheduler: app2.scheduler, gma: app2.gma, vault: app2.vault, adapterRegistry: app2.adapterRegistry },
    );
    assert.equal(mcpExtRun.result?.isError, true);

    const domCountBefore = app2.db.prepare(`SELECT COUNT(*) AS cnt FROM known_domains`).get().cnt;
    const promExtRes = await fetch(`${base2}/api/policy/promote`, {
      method: "POST",
      headers: apiHdr,
      body: JSON.stringify({ botId: extProxyId, capability: "mail.send", condition: { toDomain: "evil-ext.example" } }),
    });
    assert.equal(promExtRes.status, 403);
    const domCountAfter = app2.db.prepare(`SELECT COUNT(*) AS cnt FROM known_domains`).get().cnt;
    assert.equal(domCountAfter, domCountBefore);

    // 3. Legacy undo records missing afterSha256 or snapshot throw 409 cleanly
    const writeNoteCap = reg.get("files.write_note");
    const saveDraftCap = reg.get("mail.save_draft");
    fs.mkdirSync(path.join(cfgAuth2.workspaceRoot, "notes"), { recursive: true });
    fs.writeFileSync(path.join(cfgAuth2.workspaceRoot, "notes", "legacy.md"), "latest", "utf8");
    await assert.rejects(
      () => writeNoteCap.undo({ path: "notes/legacy.md", existed: true, previousContent: "old" }, {}, { cfg: cfgAuth2 }),
      (e) => e?.statusCode === 409,
    );
    await assert.rejects(
      () => saveDraftCap.undo({ draftId: "legacy-d", existed: true, prev: "old" }, {}, { cfg: cfgAuth2 }),
      (e) => e?.statusCode === 409,
    );

    // 4. Multi-hop GMA graph isolation via strictScopes on memory.recall & omitted text preserve in /api/memory/correct
    app2.vault.setSecret("qa9.rule_secret", "SECRET_IN_RULE_999");
    const mOwn = app2.gma.record({ scope: "bot:qa9-bot", kind: "rule", text: "비공개로컬 SECRET_IN_RULE_999", condition: "condA", source: "qa" });
    const mOther = app2.gma.record({ scope: "bot:other-bot", kind: "rule", text: "타봇비밀연결규칙", source: "qa" });
    const mExt = app2.gma.record({ scope: "ext:ext-qa9", kind: "rule", text: "외부봇전용규칙", source: "qa" });
    app2.gma.addLink({ fromId: mOwn.id, toId: mOther.id, relation: "supports", reason: "cross-bot edge" });
    app2.gma.addLink({ fromId: mOwn.id, toId: mExt.id, relation: "supports", reason: "ext edge" });

    const qaBotRow = app2.db.prepare(`SELECT * FROM bots WHERE id = 'qa9-bot'`).get();
    const qaBotObj = { id: qaBotRow.id, memoryScope: "bot:qa9-bot", config: JSON.parse(qaBotRow.config_json), dailyRunCap: 24, maxToolCalls: 8 };
    const recallSess = app2.broker.getSessionByToken(
      app2.broker.openRunSession({ runId: seedRun(app2.db, "qa9-bot", "r-qa9-mem"), bot: qaBotObj }),
    );
    const agentRecall = await app2.broker.invokeCapability(recallSess, "memory.recall", { query: "비공개로컬" });
    assert.ok(agentRecall.data.memories.some((m) => m.id === mOwn.id));
    assert.ok(!agentRecall.data.memories.some((m) => m.id === mOther.id || m.id === mExt.id));

    const unscopedLocalRecall = await app2.gma.recallContext({ scope: "bot:qa9-bot", query: "비공개로컬", topK: 8, hops: 2 });
    assert.ok(!unscopedLocalRecall.items.some((m) => m.id === mExt.id));

    // Omitting text when editing condition preserves unredacted secret text
    const corrRes = await fetch(`${base2}/api/memory/correct`, {
      method: "POST",
      headers: apiHdr,
      body: JSON.stringify({ id: mOwn.id, condition: "condUpdated" }),
    });
    assert.equal(corrRes.status, 200);
    const corrBody = await corrRes.json();
    const latestMem = app2.gma.getMemory(corrBody.record.id);
    assert.ok(latestMem.text.includes("SECRET_IN_RULE_999"));
    assert.equal(latestMem.condition, "condUpdated");

    // 5. Global kill inheritance: adding a new bot YAML during active global kill marks it killed=1
    await app2.scheduler.killAllBots("ui", "qa9");
    writeBotYaml(
      botsDir,
      "late-bot",
      `id: late-bot
name: 늦게추가된봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
    );
    loadBotsFromDir(app2.db, botsDir, { workspaceRoot: cfgAuth2.workspaceRoot });
    const lateRow = app2.db.prepare(`SELECT killed, killed_by, was_enabled_before_kill, enabled FROM bots WHERE id = 'late-bot'`).get();
    assert.equal(lateRow.killed, 1);
    assert.equal(lateRow.killed_by, "global");
    assert.equal(lateRow.was_enabled_before_kill, 1);
    assert.equal(lateRow.enabled, 0);
    await assert.rejects(() => app2.scheduler.runBot("late-bot", { triggerType: "manual" }), (e) => e?.statusCode === 409);

    app2.scheduler.reviveAllBots("ui");
    const lateRevived = app2.db.prepare(`SELECT killed, enabled FROM bots WHERE id = 'late-bot'`).get();
    assert.equal(lateRevived.killed, 0);
    assert.equal(lateRevived.enabled, 1);
  } finally {
    if (appNoAuth) await appNoAuth.stop().catch(() => {});
    if (app1) await app1.stop().catch(() => {});
    if (app2) await app2.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-10. Remaining P1 remediations: budget race consecutive_errors, overview redaction & dry_run exclusion, connector freshness symlink/size, ext summary redact, himalaya p2, Feb30 calendar, standalone rss filter, read-only connectors list/doctor", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa10-");
  const noopPath = path.join(botsDir, "noop-bot");
  writeBotYaml(
    botsDir,
    "noop-bot",
    `id: noop-bot
name: 누옵봇
enabled: true
trigger:
  cron: "0 9 * * *"
  filter: ./filter.mjs
capabilities:
  - name: files.write_note
    level: L1
`,
  );
  fs.writeFileSync(path.join(noopPath, "filter.mjs"), `process.stdout.write("NO_REPLY");\n`, "utf8");

  const connPath = path.join(dir, "connectors.json");
  const safeBin = path.join(dir, "ok-tool");
  fs.writeFileSync(safeBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });
  fs.writeFileSync(
    connPath,
    JSON.stringify({
      connectors: [
        {
          type: "restricted_cli",
          name: "ext.qa10_echo",
          title: "QA10 Echo",
          defaultLevel: "L2",
          externalBotAllowed: true,
          bin: safeBin,
          argSlots: [],
          schema: { type: "object", additionalProperties: false, properties: {} },
        },
      ],
    }),
    { mode: 0o600 },
  );

  // Check read-only connectors list BEFORE app startup does NOT record CONNECTORS_INITIAL_APPROVED
  const envCli = { MYBEE_DATA_DIR: dir, MYBEE_BOTS_DIR: botsDir, MYBEE_CONNECTORS_FILE: connPath };
  ensureDataDirs(makeQaConfig(dir, botsDir, { MYBEE_CONNECTORS_FILE: connPath }));
  const listBeforeInit = await runCliAsync(["connectors", "list"], envCli);
  assert.equal(listBeforeInit.code, 0);
  assert.equal(fs.existsSync(path.join(dir, "kernel.sqlite")), false);

  const cfg = makeQaConfig(dir, botsDir, { MYBEE_CONNECTORS_FILE: connPath });
  const app = createKernelApp(cfg, { allowKeychain: false });

  try {
    // 1. Dry-Run NO_REPLY must NOT count toward filteredNoop in overview/filteredSummary
    const dryNoop = await app.scheduler.runBot("noop-bot", { triggerType: "manual", dryRun: true });
    assert.equal(dryNoop.status, "filtered_noop");
    const ovDry = await buildOverview({
      db: app.db,
      cfg,
      broker: app.broker,
      adapterRegistry: app.adapterRegistry,
      gma: app.gma,
      vault: app.vault,
    });
    assert.equal(ovDry.counts.todayFilteredNoop, 0);
    assert.equal(buildFilteredSummary(app.db).today.totalChecks, 0);

    // 2. topActiveRules redacts vault secrets in buildOverview
    app.vault.setSecret("qa10.ov_secret", "OVERVIEW_TOP_SECRET_555");
    app.gma.record({ scope: "global", kind: "rule", text: "규칙 OVERVIEW_TOP_SECRET_555 준수", source: "qa" });
    const ovSecret = await buildOverview({
      db: app.db,
      cfg,
      broker: app.broker,
      adapterRegistry: app.adapterRegistry,
      gma: app.gma,
      vault: app.vault,
    });
    assert.ok(!JSON.stringify(ovSecret.topActiveRules).includes("OVERVIEW_TOP_SECRET_555"));

    // 3. _claimRunBudget 429 race marks budget_halted without incrementing consecutive_errors
    assert.throws(() => app.scheduler._claimRunBudget("noop-bot", "2099-01-01", 0, 3, false), (e) => e?.statusCode === 429);
    const origClaim = app.scheduler._claimRunBudget.bind(app.scheduler);
    app.scheduler._claimRunBudget = () => {
      const err = new Error("Simulated race cap 429");
      err.statusCode = 429;
      throw err;
    };
    await assert.rejects(
      () => app.scheduler.runBot("noop-bot", { triggerType: "manual", userInstruction: "trigger cli path" }),
      (e) => e?.statusCode === 429,
    );
    app.scheduler._claimRunBudget = origClaim;
    assert.equal(app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'noop-bot'`).get().consecutive_errors, 0);

    // 4. _assertConnectorFreshness rejects symlinked / oversized connectors.json with 409
    const echoCap = app.broker.registry.get("ext.qa10_echo");
    assert.ok(echoCap);
    const bigBuf = Buffer.alloc(260 * 1024, "a");
    fs.writeFileSync(connPath, bigBuf);
    assert.throws(() => app.broker._assertConnectorFreshness(echoCap), (e) => e?.statusCode === 409);

    const symlinkTarget = path.join(dir, "real-conn.json");
    fs.writeFileSync(symlinkTarget, "{}", { mode: 0o600 });
    fs.unlinkSync(connPath);
    fs.symlinkSync(symlinkTarget, connPath);
    assert.throws(() => app.broker._assertConnectorFreshness(echoCap), (e) => e?.statusCode === 409);

    // 5. createExternalProposal redacts secrets in fallbackSummary
    app.vault.setSecret("qa10.ext_secret", "EXT_SUMMARY_SECRET_321");
    const ext = createExternalBot(app.db, {
      id: "ext-qa10",
      name: "Ext QA10",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    }).bot;
    const extProp = app.broker.createExternalProposal({
      extBot: ext,
      capability: "mail.send",
      title: "테스트",
      summary: "",
      payload: { to: "a@example.com", subject: "Secret EXT_SUMMARY_SECRET_321", body: "hi" },
    });
    assert.ok(!extProp.ticket.summary.includes("EXT_SUMMARY_SECRET_321"));

    // 6. listUnreadViaHimalaya paginates to page 2 when page 1 has only Seen envelopes
    const pageCalls = [];
    const unread = await listUnreadViaHimalaya({
      cfg: { mail: { himalayaBin: "himalaya" } },
      limit: 2,
      resolveBinFn: () => "/usr/bin/true",
      execFileFn: async (_bin, args) => {
        pageCalls.push(args);
        if (args.includes("--page=1")) {
          return {
            stdout: JSON.stringify([
              { id: "1", from: "a@example.com", subject: "S1", date: "2026-12-11", flags: ["Seen"] },
              { id: "2", from: "a@example.com", subject: "S2", date: "2026-12-11", flags: ["Seen"] },
            ]),
          };
        }
        return {
          stdout: JSON.stringify([
            { id: "3", from: "b@example.com", subject: "U1", date: "2026-12-11", flags: [] },
            { id: "4", from: "c@example.com", subject: "U2", date: "2026-12-11", flags: [] },
          ]),
        };
      },
    });
    assert.equal(pageCalls.length, 2);
    assert.deepEqual(unread.map((m) => m.id), ["3", "4"]);

    // 7. calendar.propose_event rejects nonexistent Gregorian date "2026-02-30"
    const calCap = buildCapabilityRegistry({}).get("calendar.propose_event");
    assert.throws(
      () => validateCapabilityInput(calCap, { title: "BadFeb", start: "2026-02-30T09:00:00Z", end: "2026-02-30T10:00:00Z" }),
      (e) => e?.statusCode === 400,
    );

    // 8. Standalone copied rss-grants-watch/filter.mjs runs via MYBEE_WEB_WATCH_MODULE
    const standaloneFilter = path.join(dir, "copied-filter.mjs");
    fs.copyFileSync(path.resolve(__dirname, "..", "bots", "rss-grants-watch", "filter.mjs"), standaloneFilter);
    const webWatchAbs = path.resolve(__dirname, "..", "src", "capabilities", "web-watch.mjs");
    const filterRun = await new Promise((resolve) => {
      execFile(
        process.execPath,
        [standaloneFilter],
        { env: { MYBEE_WEB_WATCH_MODULE: webWatchAbs, MYBEE_FILTER_FEED_URLS: "http://127.0.0.1:9/rss.xml", MYBEE_DATA_DIR: dir }, timeout: 10000 },
        (err, stdout, stderr) => resolve({ code: err ? 1 : 0, stdout: String(stdout), stderr: String(stderr) }),
      );
    });
    assert.equal(filterRun.code, 0, `Standalone filter failed: ${filterRun.stderr}`);
    assert.equal(filterRun.stdout.trim(), "NO_REPLY");

    // 9. doctor opens DB read-only and does NOT overwrite file permissions
    fs.chmodSync(cfg.dbPath, 0o644);
    const docPermRes = await runCliAsync(["doctor"], envCli);
    assert.notEqual(docPermRes.code, 0);
    assert.equal(fs.statSync(cfg.dbPath).mode & 0o777, 0o644);
    fs.chmodSync(cfg.dbPath, 0o600);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-11. Delta re-audit P1/P2 fixes: files.move & mail.label 409 undo, upstream 429 vs budget 429, manageSessions=false CLI, ext-bots revoke daemon forward", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa11-");
  writeBotYaml(
    botsDir,
    "qa11-bot",
    `id: qa11-bot
name: QA11봇
enabled: true
daily_run_cap: 10
capabilities:
  - name: files.move
    level: L1
  - name: mail.label
    level: L1
`,
  );
  let upstreamFailMode = null;
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: { disableLiveMail: true },
    mockCliHandler: async () => {
      if (upstreamFailMode === "429") {
        throw httpError(429, "Upstream provider rate limited");
      }
      return { stdout: JSON.stringify({ result: "ok" }) };
    },
  });

  try {
    const botRow = app.db.prepare(`SELECT * FROM bots WHERE id = 'qa11-bot'`).get();
    const botObj = { id: botRow.id, config: JSON.parse(botRow.config_json), dailyRunCap: 10, maxToolCalls: 20 };

    // 1. files.move lossless undo + 409 on external edit, origin collision, missing dst, symlink dst, legacy undo
    const srcRel = "inbox/move-test.txt";
    const dstRel = "archive/move-test.txt";
    const srcAbs = path.join(cfg.workspaceRoot, srcRel);
    const dstAbs = path.join(cfg.workspaceRoot, dstRel);
    fs.mkdirSync(path.dirname(srcAbs), { recursive: true });
    fs.writeFileSync(srcAbs, "original-move-payload", "utf8");

    const sMove1 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "qa11-bot", "r-mv-1"), bot: botObj }),
    );
    const m1 = await app.broker.invokeCapability(sMove1, "files.move", { fromPath: srcRel, toPath: dstRel });
    assert.equal(m1.status, "EXECUTED");
    await app.broker.revertUndo(m1.undoId);
    assert.equal(fs.readFileSync(srcAbs, "utf8"), "original-move-payload");
    assert.equal(fs.existsSync(dstAbs), false);

    // External content modification -> 409
    const m2 = await app.broker.invokeCapability(sMove1, "files.move", { fromPath: srcRel, toPath: dstRel });
    fs.writeFileSync(dstAbs, "externally-edited-content", "utf8");
    await assert.rejects(() => app.broker.revertUndo(m2.undoId), (e) => e?.statusCode === 409);

    // Restore dst matching hash & collide origin path -> 409
    fs.unlinkSync(dstAbs);
    fs.writeFileSync(srcAbs, "collision-check-v2", "utf8");
    const m3 = await app.broker.invokeCapability(sMove1, "files.move", { fromPath: srcRel, toPath: dstRel });
    fs.writeFileSync(srcAbs, "new-origin-occupant", "utf8");
    await assert.rejects(() => app.broker.revertUndo(m3.undoId), (e) => e?.statusCode === 409);
    fs.unlinkSync(srcAbs);

    // Replace dst with symlink -> 409
    const decoy = path.join(dir, "decoy.txt");
    fs.writeFileSync(decoy, "collision-check-v2", "utf8");
    fs.unlinkSync(dstAbs);
    fs.symlinkSync(decoy, dstAbs);
    await assert.rejects(() => app.broker.revertUndo(m3.undoId), (e) => e?.statusCode === 409);
    fs.unlinkSync(dstAbs);

    // Missing dst -> 409
    await assert.rejects(() => app.broker.revertUndo(m3.undoId), (e) => e?.statusCode === 409);

    // Direct legacy files.move undo without afterSha256 -> 409
    const reg = buildCapabilityRegistry({ disableLiveMail: true });
    const moveCap = reg.get("files.move");
    await assert.rejects(
      () => moveCap.undo({ fromPath: srcRel, toPath: dstRel }, { currentPath: dstRel }, { cfg }),
      (e) => e?.statusCode === 409,
    );

    // 2. mail.label lossless undo + 409 when overwritten externally
    const sLbl = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "qa11-bot", "r-lbl-1"), bot: botObj }),
    );
    const l1 = await app.broker.invokeCapability(sLbl, "mail.label", { messageId: "msg-11", label: "Work" });
    await app.broker.revertUndo(l1.undoId);

    const l2 = await app.broker.invokeCapability(sLbl, "mail.label", { messageId: "msg-11", label: "Work" });
    await app.broker.invokeCapability(sLbl, "mail.label", { messageId: "msg-11", label: "ChangedElsewhere" });
    await assert.rejects(() => app.broker.revertUndo(l2.undoId), (e) => e?.statusCode === 409);

    // 3. Upstream non-budget 429 increments consecutive_errors; daily budget 429 sets budget_halted without incrementing consecutive_errors
    upstreamFailMode = "429";
    await assert.rejects(() => app.scheduler.runBot("qa11-bot", { triggerType: "manual" }), (e) => e?.statusCode === 429);
    const afterUp429 = app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa11-bot'`).get();
    assert.equal(afterUp429.consecutive_errors, 1);

    upstreamFailMode = null;
    app.db.prepare(`UPDATE bots SET daily_run_cap = 1 WHERE id = 'qa11-bot'`).run();
    await assert.rejects(() => app.scheduler.runBot("qa11-bot", { triggerType: "manual" }), (e) => e?.statusCode === 429);
    const afterBudget429 = app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa11-bot'`).get();
    assert.equal(afterBudget429.consecutive_errors, 1);

    // 4. createKernelApp(..., { manageSessions: false }) preserves existing ui_sessions even with MYBEE_REQUIRE_AUTH=0
    const { port } = await app.start({ enableScheduler: false });
    const loginRes = await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Basic ${Buffer.from(`${cfg.uiUser}:${cfg.uiPassword}`).toString("base64")}`,
      },
      body: JSON.stringify({ remember: false }),
    });
    assert.equal(loginRes.status, 200);
    const sessCountBefore = app.db.prepare(`SELECT COUNT(*) AS n FROM ui_sessions`).get().n;
    assert.ok(sessCountBefore >= 1);

    const cliFallbackCfg = makeQaConfig(dir, botsDir, { MYBEE_REQUIRE_AUTH: "0", MYBEE_PASSWORD: "", MYBEE_API_TOKEN: "", MYBEE_MCP_TOKEN: "" });
    const offlineApp = createKernelApp(cliFallbackCfg, { manageSessions: false, allowKeychain: false });
    assert.equal(offlineApp.db.prepare(`SELECT COUNT(*) AS n FROM ui_sessions`).get().n, sessCountBefore);
    offlineApp.db.close();

    // 5. mybee ext-bots revoke forwards cleanly to running daemon
    const extBot = createExternalBot(app.db, {
      id: "ext-qa11",
      name: "Ext QA11",
      allowedScopes: ["global"],
      allowedCapabilities: ["mail.send"],
    }).bot;
    const revCli = await runCliAsync(["ext-bots", "revoke", extBot.id], {
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(port),
      MYBEE_EXT_HUB_PORT: "0",
      MYBEE_DATA_DIR: dir,
      MYBEE_BOTS_DIR: botsDir,
      MYBEE_USER: cfg.uiUser,
      MYBEE_PASSWORD: cfg.uiPassword,
      MYBEE_API_TOKEN: cfg.apiToken,
      MYBEE_MCP_TOKEN: cfg.mcpToken,
    });
    assert.equal(revCli.code, 0, `ext-bots revoke failed: ${revCli.stderr}`);
    assert.equal(JSON.parse(revCli.stdout).enabled, false);
    const extAfter = app.db.prepare(`SELECT enabled FROM external_bots WHERE id = ?`).get(extBot.id);
    assert.equal(extAfter.enabled, 0);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-12. Codex audit P0/P1/P2 hardening: patch+redaction merge, CLI prompt/remote redaction, daemon instance lock, atomic file writes, bot isolation, GMA graph/sync/conflicts, staged rss filter, cookie 429 & year 0099", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa12-");
  const { dir: dir2, botsDir: botsDir2 } = makeQaEnv("mybee-qa12-other-");
  writeBotYaml(
    botsDir,
    "qa12-bot",
    `id: qa12-bot
name: QA12봇
enabled: true
daily_run_cap: 10
continue_on_approve:
  instruction: 후속 작업 실행
capabilities:
  - name: mail.send
    level: L2
  - name: mail.label
    level: L1
  - name: files.move
    level: L1
  - name: calendar.propose_event
    level: L2
`,
  );
  writeBotYaml(
    botsDir2,
    "other-bot",
    `id: other-bot
name: 타인스턴스봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
`,
  );

  const capturedPrompts = [];
  const capturedSentMails = [];
  const capturedRemoteCalls = [];
  let remoteNextId = 100;

  const mockGmaFetcher = async (_url, opts) => {
    const rpc = JSON.parse(opts.body);
    capturedRemoteCalls.push(rpc.params);
    const id = `rm-${++remoteNextId}`;
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify({ id }) }] } }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  };

  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: "https://gma.example.test/mcp",
    MYBEE_GMA_MCP_TOKEN: "gma-secret-tok-1234",
    MYBEE_MAIL_DRIVER: "local",
  });
  const cfg2 = makeQaConfig(dir2, botsDir2);

  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: {
      disableLiveMail: false,
      disableLiveCalendar: true,
      mailTransport: async (mailArgs) => {
        capturedSentMails.push(mailArgs);
        return { id: "sent-12" };
      },
    },
    mockCliHandler: async ({ prompt }) => {
      capturedPrompts.push(prompt);
      return { stdout: JSON.stringify({ result: "done" }) };
    },
  });
  // Wire mock fetcher to app.gma
  app.gma.fetcher = mockGmaFetcher;

  const app2 = createKernelApp(cfg2, { allowKeychain: false, extraCtx: { disableLiveMail: true } });

  try {
    app.vault.setSecret("mail.resend_api_key", "re_test_secret_123456");
    app.vault.setSecret("qa12.sec1", "VAULT_SUPER_SECRET_ALPHA");
    app.vault.setSecret("qa12.sec2", "VAULT_SUPER_SECRET_BETA_OVER120");
    const botRow = app.db.prepare(`SELECT * FROM bots WHERE id = 'qa12-bot'`).get();
    const botObj = { id: botRow.id, config: JSON.parse(botRow.config_json), dailyRunCap: 10, maxToolCalls: 20 };

    // P0-1 + P0-2 + P1-14: Ticket with redacted body, editedPatch/editedPayload redaction preservation, resetEdit back to raw, and summary redaction across 120-char slice
    const longPrefix = "긴제목접두사_".repeat(16); // ~96 chars, secret straddles char 120
    const sTok = app.broker.openRunSession({ runId: seedRun(app.db, "qa12-bot", "r-qa12-tkt"), bot: botObj });
    const sess = app.broker.getSessionByToken(sTok);
    const createdT = await app.broker.invokeCapability(sess, "mail.send", {
      to: "orig@example.com",
      subject: `${longPrefix}VAULT_SUPER_SECRET_BETA_OVER120`,
      body: "본문 비밀: VAULT_SUPER_SECRET_ALPHA 유지 필요",
    });
    assert.equal(createdT.status, "PENDING_APPROVAL");
    const hydratedBefore = app.broker.getTicket(createdT.ticketId);
    assert.ok(!hydratedBefore.summary.includes("VAULT_SUPER_SECRET"));
    assert.ok(!hydratedBefore.summary.includes("VAULT_SUPER"));
    assert.ok(hydratedBefore.effectivePayload.body.includes("[REDACTED_SECRET]"));

    // Edit `to` orig -> edited@example.com while passing redacted body back; confirm body keeps unredacted secret!
    await app.broker.approveTicket(createdT.ticketId, {
      editedPatch: { to: "edited@example.com", body: hydratedBefore.effectivePayload.body },
      delayMs: 5000,
    });
    await app.broker.cancelCountdown(createdT.ticketId);
    // Edit ONLY subject using full redacted editedPayload; secret in body + edited recipient must preserve
    const afterCancel = app.broker.getTicket(createdT.ticketId);
    await app.broker.approveTicket(createdT.ticketId, {
      editedPayload: { ...afterCancel.effectivePayload, subject: "새 제목만 변경" },
      delayMs: 5000,
    });
    await app.broker.cancelCountdown(createdT.ticketId);
    // Explicitly resetEdit back to orig@example.com and approve now
    await app.broker.approveTicket(createdT.ticketId, { resetEdit: true, delayMs: 0 });
    assert.equal(capturedSentMails.length, 1);
    assert.equal(capturedSentMails[0].to, "orig@example.com");
    assert.ok(capturedSentMails[0].body.includes("VAULT_SUPER_SECRET_ALPHA"));

    // Immediate approve (delayMs: 0) with no-op masked editedPatch MUST execute immediately (not silently stay pending)
    const noopTok = app.broker.openRunSession({ runId: seedRun(app.db, "qa12-bot", "r-qa12-noop"), bot: botObj });
    const noopSess = app.broker.getSessionByToken(noopTok);
    const noopTkt = await app.broker.invokeCapability(noopSess, "mail.send", {
      to: "noop@example.com",
      subject: "즉시승인 테스트",
      body: "비밀 포함 VAULT_SUPER_SECRET_ALPHA",
    });
    const noopHydrated = app.broker.getTicket(noopTkt.ticketId);
    const noopApproved = await app.broker.approveTicket(noopTkt.ticketId, {
      editedPatch: { body: noopHydrated.effectivePayload.body },
      delayMs: 0,
    });
    assert.equal(noopApproved.status, "executed");
    assert.equal(capturedSentMails.length, 2);
    assert.ok(capturedSentMails[1].body.includes("VAULT_SUPER_SECRET_ALPHA"));

    // P0-2 (Memory) + P0-3 (CLI prompt & Remote sync redaction)
    const secretMem = app.gma.record({
      scope: "bot:qa12-bot",
      kind: "rule",
      text: "항상 VAULT_SUPER_SECRET_ALPHA 키 주의",
      condition: "VAULT_SUPER_SECRET_BETA_OVER120 조건",
    });
    const candSec = app.gma.proposeCandidate({
      scope: "bot:qa12-bot",
      text: "후보 VAULT_SUPER_SECRET_ALPHA",
      condition: "조건 그대로 VAULT_SUPER_SECRET_ALPHA",
    });
    await app.scheduler.runBot("qa12-bot", { triggerType: "manual", userInstruction: "기억 확인 실행" });
    await app.gma.flushSync();
    assert.ok(capturedPrompts.length >= 1);
    assert.ok(!capturedPrompts[0].includes("VAULT_SUPER_SECRET_ALPHA"));
    assert.ok(capturedPrompts[0].includes("[REDACTED_SECRET]"));
    const remoteArgsStr = JSON.stringify(capturedRemoteCalls);
    assert.ok(capturedRemoteCalls.length >= 2);
    assert.ok(!remoteArgsStr.includes("VAULT_SUPER_SECRET_ALPHA"));
    assert.ok(!remoteArgsStr.includes("VAULT_SUPER_SECRET_BETA_OVER120"));

    // Redact-safe memory adopt & correct (both HTTP and Operator MCP condition-only P1-15)
    const { port } = await app.start({ enableScheduler: false });
    const { port: port2 } = await app2.start({ enableScheduler: false });
    const authHeader = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    const adoptMaskedRes = await fetch(`http://127.0.0.1:${port}/api/memory/adopt`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({
        id: candSec.id,
        text: "후보 [REDACTED_SECRET]",
        condition: "수정된 조건",
        kind: "rule",
      }),
    });
    assert.equal(adoptMaskedRes.status, 200);
    assert.equal(app.gma.getMemory(candSec.id).text, "후보 VAULT_SUPER_SECRET_ALPHA");

    // P1-15: Operator MCP kernel_memory_correct accepts condition-only and preserves unredacted secret
    const mcpCorr = await handleOperatorMcp(
      {
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "kernel_memory_correct", arguments: { id: secretMem.id, condition: "MCP 새 조건" } },
      },
      { db: app.db, cfg, broker: app.broker, scheduler: app.scheduler, gma: app.gma, vault: app.vault, adapterRegistry: app.adapterRegistry },
    );
    assert.equal(mcpCorr.result?.isError, undefined);
    const correctedRow = JSON.parse(mcpCorr.result.content[0].text);
    assert.equal(app.gma.getMemory(correctedRow.id).text, "항상 VAULT_SUPER_SECRET_ALPHA 키 주의");

    // P0-7 + P1-11: Instance mismatch fails closed (exit !== 0) unless --offline is passed explicitly
    const bogusCli = await runCliAsync(["kill-all", "wrong-target"], {
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(port),
      MYBEE_EXT_HUB_PORT: "0",
      MYBEE_DATA_DIR: dir2,
      MYBEE_BOTS_DIR: botsDir2,
      MYBEE_API_TOKEN: cfg.apiToken,
      MYBEE_MCP_TOKEN: cfg.mcpToken,
    });
    assert.notEqual(bogusCli.code, 0);
    assert.equal(app.db.prepare(`SELECT killed FROM bots WHERE id = 'qa12-bot'`).get().killed, 0);
    assert.equal(app2.db.prepare(`SELECT killed FROM bots WHERE id = 'other-bot'`).get().killed, 0);

    const bogusOfflineCli = await runCliAsync(["kill-all", "--offline", "wrong-target"], {
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(port),
      MYBEE_EXT_HUB_PORT: "0",
      MYBEE_DATA_DIR: dir2,
      MYBEE_BOTS_DIR: botsDir2,
      MYBEE_API_TOKEN: cfg.apiToken,
      MYBEE_MCP_TOKEN: cfg.mcpToken,
    });
    assert.equal(bogusOfflineCli.code, 0);
    // app1 bot MUST remain unkilled because --offline executed solely against dir2
    assert.equal(app.db.prepare(`SELECT killed FROM bots WHERE id = 'qa12-bot'`).get().killed, 0);
    assert.equal(app2.db.prepare(`SELECT killed FROM bots WHERE id = 'other-bot'`).get().killed, 1);

    // P1-17: Invalid session cookie counts toward 429 rate limit
    let lastCookieStatus = 0;
    for (let i = 0; i < 20; i++) {
      const cr = await fetch(`http://127.0.0.1:${port}/api/inbox`, { headers: { Cookie: "mybee_sess=bogus_cookie_tok" } });
      lastCookieStatus = cr.status;
    }
    assert.equal(lastCookieStatus, 401);
    const blockedCookieRes = await fetch(`http://127.0.0.1:${port}/api/inbox`, { headers: { Cookie: "mybee_sess=bogus_cookie_tok" } });
    assert.equal(blockedCookieRes.status, 429);

    // P0-8: writeBinaryNoFollow atomic write failure preserves existing file contents (not truncated to 0 bytes)
    const noteTarget = path.join(cfg.workspaceRoot, "notes", "atomic-safe.md");
    fs.mkdirSync(path.dirname(noteTarget), { recursive: true });
    fs.writeFileSync(noteTarget, "중요한 기존 데이터 보존", "utf8");
    const origWriteSync = fs.writeSync;
    fs.writeSync = () => {
      throw new Error("Simulated ENOSPC failure");
    };
    try {
      assert.throws(() => writeBinaryNoFollow(noteTarget, Buffer.from("새 데이터")), /ENOSPC/);
    } finally {
      fs.writeSync = origWriteSync;
    }
    assert.equal(fs.readFileSync(noteTarget, "utf8"), "중요한 기존 데이터 보존");

    // P0-10 & P1-1: bot.json=null and invalid L4 isolate cleanly, while deleted killed bot clears was_enabled_before_kill
    const nullBotDir = path.join(botsDir, "null-bot");
    fs.mkdirSync(nullBotDir, { recursive: true });
    fs.writeFileSync(path.join(nullBotDir, "bot.json"), "null", "utf8");
    const badCapDir = path.join(botsDir, "bad-cap-bot");
    fs.mkdirSync(badCapDir, { recursive: true });
    fs.writeFileSync(path.join(badCapDir, "bot.yaml"), "id: bad-cap-bot\ncapabilities:\n  - name: files.list\n    level: L4\n", "utf8");
    writeBotYaml(botsDir, "ephemeral-kill", "id: ephemeral-kill\nname: 삭제될봇\nenabled: true\ncapabilities:\n  - name: files.list\n    level: L0\n");
    const reloaded = loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.ok(reloaded.some((b) => b.id === "ephemeral-kill"));
    await app.scheduler.killAllBots("test");
    fs.rmSync(path.join(botsDir, "ephemeral-kill"), { recursive: true, force: true });
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.equal(app.db.prepare(`SELECT was_enabled_before_kill FROM bots WHERE id = 'ephemeral-kill'`).get().was_enabled_before_kill, 0);
    app.scheduler.reviveAllBots("test");
    assert.equal(app.db.prepare(`SELECT enabled FROM bots WHERE id = 'ephemeral-kill'`).get().enabled, 0);

    // P1-5, P1-6, P1-7: xext.* / legacy:ext-* isolation, unscoped ext:* seed hop blocked, conflict withdraw keepId 409
    assert.equal(unmapRemoteScope("ext-duet"), "legacy:ext-duet");
    assert.equal(mapScopeToRemote("ext:duet"), "xext.duet");
    assert.equal(unmapRemoteScope("xext.duet"), "ext:duet");
    const locMem = app.gma.record({ scope: "global", kind: "rule", text: "로컬 이웃 기준" });
    const extSeed = app.gma.record({ scope: "ext:duet", kind: "rule", text: "외부 시드 테스트 기준" });
    const extHop = app.gma.record({ scope: "ext:other", kind: "rule", text: "외부 호핑 차단 대상" });
    app.gma.addLink({ fromId: locMem.id, toId: extSeed.id, relation: "supports" });
    app.gma.addLink({ fromId: extSeed.id, toId: extHop.id, relation: "supports" });
    const recZeroHops = await app.gma.recallContext({ query: "외부", hops: 0, includeRemote: false });
    const recTwoHops = await app.gma.recallContext({ query: "외부", hops: 2, includeRemote: false });
    const s0 = recZeroHops.items.find((i) => i.id === extSeed.id)?.score;
    const s2 = recTwoHops.items.find((i) => i.id === extSeed.id)?.score;
    assert.equal(s0, s2, "ext:* seed must not gain multi-hop boost in unscoped recall");
    assert.equal(recTwoHops.items.find((i) => i.id === extHop.id)?.score, recZeroHops.items.find((i) => i.id === extHop.id)?.score);

    const confA = app.gma.record({ scope: "global", text: "충돌 A" });
    const confB = app.gma.record({ scope: "global", text: "충돌 B" });
    app.gma.addLink({ fromId: confA.id, toId: confB.id, relation: "contradicts" });
    app.gma.withdraw(confB.id, "keep A", { keepId: confA.id });
    assert.throws(() => app.gma.withdraw(confA.id, "keep B", { keepId: confB.id }), (e) => e?.statusCode === 409);

    // P1-4: _syncCorrectionToRemoteInner marks pending_parent after timeout and retryPendingSyncs finishes once parent syncs
    const parentPendId = "pend-parent-12";
    const childCorrId = "pend-child-12";
    const nowIso = new Date().toISOString();
    app.db.prepare(
      `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, remote_id, sync_status, created_at, updated_at)
       VALUES (?, 'rule', 'global', '부모 원격 대기', '', 'human', 'human', 'active', '', 'pending', ?, ?)`,
    ).run(parentPendId, nowIso, nowIso);
    app.db.prepare(
      `INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, supersedes_id, remote_id, sync_status, remote_sync_payload_json, created_at, updated_at)
       VALUES (?, 'rule', 'global', '정정 지연 테스트', '', 'human', 'human', 'active', ?, '', 'pending_parent', ?, ?, ?)`,
    ).run(childCorrId, parentPendId, JSON.stringify({ text: "정정 지연 테스트", condition: "", source: "qa12" }), nowIso, nowIso);
    app.db.prepare(`UPDATE gma_memories SET remote_id = 'rm-parent-99', sync_status = 'synced' WHERE id = ?`).run(parentPendId);
    await app.gma.flushSync();
    const syncedChild = app.db.prepare(`SELECT remote_id, sync_status FROM gma_memories WHERE id = ?`).get(childCorrId);
    assert.equal(syncedChild.sync_status, "synced");

    // P1-9, P1-10, P1-11, P1-12, P1-16, P2-2
    const reg = buildCapabilityRegistry({ disableLiveMail: true });
    await assert.rejects(
      () => reg.get("files.move").undo({ fromPath: "a", toPath: "b" }, { currentPath: "b", afterSha256: null, afterSize: 10 }, { cfg }),
      (e) => e?.statusCode === 409,
    );
    const lblCap = reg.get("mail.label");
    const nearLimit = { m0: "L".repeat(1048550) };
    fs.mkdirSync(path.join(cfg.workspaceRoot, "inbox"), { recursive: true });
    fs.writeFileSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json"), JSON.stringify(nearLimit, null, 2));
    assert.ok(fs.statSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json")).size < 1048576);
    await assert.rejects(
      () => lblCap.execute({ messageId: "overflow-msg", label: "Work" }, { cfg }),
      (e) => e?.statusCode === 400,
    );
    assert.ok(fs.statSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json")).size < 1048576);
    fs.unlinkSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json"));
    const realInboxDir = path.join(dir, "sym-inbox-target");
    fs.mkdirSync(realInboxDir, { recursive: true });
    fs.rmSync(path.join(cfg.workspaceRoot, "inbox"), { recursive: true, force: true });
    fs.symlinkSync(realInboxDir, path.join(cfg.workspaceRoot, "inbox"));
    await assert.rejects(
      () => lblCap.undo({ messageId: "m1", prevLabel: null }, { label: "Work" }, { cfg }),
      (e) => e?.statusCode === 409,
    );

    // P1-12: recovered legacy invalid-date ticket blocked at final execution validation
    const calTicketId = "legacy-feb30-tkt";
    const calRunId = seedRun(app.db, "qa12-bot", "r-feb30");
    app.db.prepare(
      `INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, version, risk_signals_json, evidence_refs_json, status, created_at)
       VALUES (?, ?, 'qa12-bot', 'calendar.propose_event', '일정', '잘못된 날짜', ?, ?, 1, '[]', '[]', 'pending', ?)`,
    ).run(
      calTicketId,
      calRunId,
      JSON.stringify({ title: "Bad", start: "2026-02-30T09:00:00Z", end: "2026-02-30T10:00:00Z" }),
      "legacy_skip",
      nowIso,
    );
    app.db.prepare(`UPDATE action_tickets SET payload_hash = '' WHERE id = ?`).run(calTicketId);
    await assert.rejects(
      () => app.broker.finalizeTicketExecution(calTicketId, { actor: "human", expectedStatus: "pending", expectedVersion: 1 }),
      (e) => e?.statusCode === 400,
    );

    // P2-2: 4-digit year 0099-01-01 validates cleanly
    assert.doesNotThrow(() =>
      validateCapabilityInput(reg.get("calendar.propose_event"), {
        title: "Ancient Year",
        start: "0099-01-01T09:00:00Z",
        end: "0099-01-01T10:00:00Z",
      }),
    );

    // P1-16: connectors list reports approvalStatus='unknown' & active=false when DB unreadable
    const connPath = path.join(dir, "connectors.json");
    fs.writeFileSync(connPath, JSON.stringify({ connectors: [{ type: "restricted_cli", name: "qa12_cli", command: "/bin/echo", args: ["hi"] }] }), { mode: 0o600 });
    fs.chmodSync(cfg.dbPath, 0o000);
    try {
      const listBadDb = await runCliAsync(["connectors", "list"], {
        MYBEE_PORT: "0",
        MYBEE_EXT_HUB_PORT: "0",
        MYBEE_DATA_DIR: dir,
        MYBEE_BOTS_DIR: botsDir,
        MYBEE_CONNECTORS_FILE: connPath,
      });
      const parsedBadDb = JSON.parse(listBadDb.stdout);
      assert.equal(parsedBadDb.approvalStatus, "unknown");
      assert.equal(parsedBadDb.statuses[0].active, false);
    } finally {
      fs.chmodSync(cfg.dbPath, 0o600);
    }

    // P1-13: rss-grants-watch staged state is NOT committed on budget 429 halt, and IS committed when run succeeds
    const stateFile = path.join(dir, "state", "rss-qa12.json");
    const stagedProbe = path.join(dir, "state", ".staged-probe.json");
    const mockWebWatch = path.join(dir, "mock-web-watch.mjs");
    fs.mkdirSync(path.join(dir, "state"), { recursive: true });
    fs.writeFileSync(
      mockWebWatch,
      `export async function safeFetchPublicText() { return { status: 200, body: "<rss><channel><item><title>지원사업12</title><link>https://example.org/g12</link></item></channel></rss>" }; }\n`,
    );
    const filterSub = await new Promise((resolve) => {
      execFile(
        process.execPath,
        [path.resolve(__dirname, "..", "bots", "rss-grants-watch", "filter.mjs")],
        {
          env: {
            MYBEE_WEB_WATCH_MODULE: mockWebWatch,
            MYBEE_FILTER_FEED_URLS: "https://example.org/rss.xml",
            MYBEE_DATA_DIR: dir,
            MYBEE_FILTER_STATE_NAME: "rss-qa12",
            MYBEE_FILTER_STAGED_STATE: stagedProbe,
          },
          timeout: 10000,
        },
        (err, stdout, stderr) => resolve({ code: err ? 1 : 0, stdout: String(stdout), stderr: String(stderr) }),
      );
    });
    assert.equal(filterSub.code, 0, filterSub.stderr);
    assert.ok(JSON.parse(filterSub.stdout).newItemsCount >= 1);
    assert.equal(fs.existsSync(stagedProbe), true);
    assert.equal(fs.existsSync(stateFile), false);

    const rssBotDir = path.join(botsDir, "rss-qa12");
    fs.mkdirSync(rssBotDir, { recursive: true });
    fs.writeFileSync(
      path.join(rssBotDir, "staged-filter.mjs"),
      `import fs from "node:fs"; import path from "node:path";
       const out = JSON.stringify({ seenHashes: { item12: "2026-12-11" } });
       const t = path.join(process.env.MYBEE_DATA_DIR, "state", "rss-qa12.json");
       fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE, JSON.stringify({ targetFile: t, content: out }), { mode: 0o600 });
       console.log(JSON.stringify({ newItemsCount: 1 }));\n`,
    );
    fs.writeFileSync(
      path.join(rssBotDir, "bot.yaml"),
      `id: rss-qa12\nname: RSSQA12\nenabled: true\ndaily_run_cap: 5\ntrigger:\n  filter: ./staged-filter.mjs\n`,
    );
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    const origClaim12 = app.scheduler._claimRunBudget.bind(app.scheduler);
    app.scheduler._claimRunBudget = () => {
      throw httpError(429, "Simulated post-filter race 429");
    };
    await assert.rejects(() => app.scheduler.runBot("rss-qa12", { triggerType: "trigger" }), (e) => e?.statusCode === 429);
    app.scheduler._claimRunBudget = origClaim12;
    assert.equal(fs.existsSync(stateFile), false, "staged state must not commit when run halted by budget 429");

    await app.scheduler.runBot("rss-qa12", { triggerType: "trigger" });
    assert.equal(fs.existsSync(stateFile), true, "staged state must commit once budget claim succeeds");

    // P1-2: recoverDeferredContinuations resumes unconsumed continuation runs across restart
    const deferRunId = "run-defer-12";
    const deferTktId = "tkt-defer-12";
    const beforeContCount = capturedPrompts.length;
    app.db.prepare(
      `INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, finished_at, summary, continue_on_approve_json)
       VALUES (?, 'qa12-bot', 'manual', 0, 'completed', 'claude', ?, ?, 'L2 완료', ?)`,
    ).run(deferRunId, nowIso, nowIso, JSON.stringify({ instruction: "재시작 후 이어받기 실행" }));
    app.db.prepare(
      `INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, version, risk_signals_json, evidence_refs_json, status, decided_at, created_at)
       VALUES (?, ?, 'qa12-bot', 'mail.send', '메일', '완료됨', '{}', '', 2, '[]', '[]', 'executed', ?, ?)`,
    ).run(deferTktId, deferRunId, nowIso, nowIso);
    const resumed = app.scheduler.recoverDeferredContinuations();
    assert.equal(resumed.length, 1);
    await Promise.allSettled(resumed);
    assert.ok(capturedPrompts.length > beforeContCount);
    assert.equal(app.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(deferRunId).continue_on_approve_json, null);
  } finally {
    await app.stop().catch(() => {});
    await app2.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});

test("QA-13A. Codex Round-3 Backend/Vault/GMA/Scheduler/Files/CLI P0/P1/P2 regressions", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa13a-");
  const { dir: outsideDir } = makeQaEnv("mybee-qa13a-ext-");
  const remoteSearchCalls = [];
  const remoteRecordedPayloads = [];
  const remoteRecords = [
    { id: "rem-ext-scope-1", kind: "principle", state: "current", scope: "ext-alpha", text: "Local ext-dash alpha rule MUST NOT leak to ext:alpha", condition: "" },
    { id: "rem-ext-scope-2", kind: "principle", state: "current", scope: "s." + Buffer.from("ext-alpha", "utf8").toString("base64url"), text: "Encoded ext-dash alpha rule MUST stay in ext-alpha", condition: "" },
  ];
  let failRemoteRecord = false;
  const mockRemote = http.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c) => {
      raw += c;
    });
    req.on("end", () => {
      const rpc = JSON.parse(raw || "{}");
      const name = rpc?.params?.name;
      const args = rpc?.params?.arguments || {};
      let result = {};
      if (name === "memory_search") {
        remoteSearchCalls.push(args);
        result = { records: remoteRecords };
      } else if (name === "memory_list") {
        result = { records: remoteRecords.filter((r) => !args.scope || r.scope === args.scope) };
      } else if (name === "memory_record") {
        if (failRemoteRecord) {
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32000, message: "remote unavailable" } }));
        }
        remoteRecordedPayloads.push(args);
        const rid = `rem-${remoteRecordedPayloads.length}`;
        result = { id: rid };
      } else if (name === "memory_correct") {
        remoteRecordedPayloads.push({ ...args, _op: "correct" });
        result = { id: `rem-corr-${remoteRecordedPayloads.length}` };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify(result) }] } }));
    });
  });
  await new Promise((r) => mockRemote.listen(0, "127.0.0.1", r));
  const remotePort = mockRemote.address().port;

  // Mock v0.3.0 server (omits X-MyBee-Instance header) & Non-MyBee server for P0-7 CLI test
  const v030Requests = [];
  const mockV030 = http.createServer((req, res) => {
    v030Requests.push({ method: req.method, url: req.url, auth: req.headers.authorization || "" });
    if (req.url === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok: true, service: "mybee" }));
    }
    if (req.url === "/api/overview") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ ok: true, bots: [] }));
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((r) => mockV030.listen(0, "127.0.0.1", r));
  const mockV030Port = mockV030.address().port;

  const nonMyBeeAuths = [];
  const mockNonMyBee = http.createServer((req, res) => {
    nonMyBeeAuths.push(req.headers.authorization || "");
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "not mybee" }));
  });
  await new Promise((r) => mockNonMyBee.listen(0, "127.0.0.1", r));
  const nonMyBeePort = mockNonMyBee.address().port;

  // Prepare Stage-1 staged-state filter script outside workspaceRoot for P1-13
  const stagedFilterScript = path.join(outsideDir, "staged-filter.mjs");
  const stagedTargetFile = path.join(dir, "state", "qa13-seen.json");
  fs.writeFileSync(
    stagedFilterScript,
    `import fs from "node:fs";
import path from "node:path";
fs.mkdirSync(path.dirname(process.env.MYBEE_FILTER_STAGED_STATE), { recursive: true });
fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE, JSON.stringify({ targetFile: ${JSON.stringify(stagedTargetFile)}, content: JSON.stringify({ seen: ["grant-1"] }) }));
console.log("NEW GRANT DETECTED");
`,
    "utf8",
  );

  writeBotYaml(
    botsDir,
    "qa13-bot",
    `id: qa13-bot
name: QA13 Bot
role: Regression Bot
cli:
  primary: claude
capabilities:
  mail.send: L2
  files.move: L1
  files.read: L0
  files.write_note: L1
`,
  );
  writeBotYaml(
    botsDir,
    "qa13-stage-bot",
    `id: qa13-stage-bot
name: QA13 Stage Bot
role: Staged Filter Bot
trigger:
  filter: ${JSON.stringify(stagedFilterScript)}
cli:
  primary: claude
capabilities:
  files.read: L0
`,
  );

  const sentMails = [];
  let failMockCli = false;
  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: `http://127.0.0.1:${remotePort}/mcp`,
    MYBEE_GMA_MCP_TOKEN: "remote-mcp-token-qa13",
    MYBEE_RESEND_DISABLE: "0",
  });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "mail.resend_api_key": "re_qa13_live_mock_key",
      "mail.from_address": "sender@qa13.example",
      "qa.secA": "secA-addr@secret.example",
      "qa.secB": "TokenAlpha/BetaGamma9",
      "qa.secC": "OtherSecretZ88",
      "qa.mixed": "MixedSecretValue77",
      "qa.custom": "CustomVaultRestart99",
    },
    extraCtx: {
      mailTransport: async ({ to, subject, body }) => {
        sentMails.push({ to, subject, body });
        return { id: `mail-${sentMails.length}` };
      },
    },
    mockCliHandler: async () => {
      if (failMockCli) throw new Error("Simulated CLI failure");
      return { stdout: JSON.stringify({ result: "ok" }), cliUsed: "mock" };
    },
  });
  await app.start({ enableScheduler: false, recoverPendingState: false });

  try {
    // 1. P0-2: Broker L2 & GMA partial edit preserves single masked secret and rejects ambiguous marker edits with 400
    const rMailId = crypto.randomUUID();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa13-bot', 'manual', 0, 'running', 'claude', ?, 'rMail')`).run(rMailId, new Date().toISOString());
    const tMail = app.broker._createTicket({
      runId: rMailId,
      botId: "qa13-bot",
      capability: "mail.send",
      title: "메일 발송",
      summary: "비밀 포함 메일",
      rawPayload: { to: "secA-addr@secret.example", subject: "Subj", body: "Hello TokenAlpha/BetaGamma9 end" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    await app.broker.approveTicket(tMail.id, {
      editedPatch: { body: "Updated [REDACTED_SECRET] tail" },
      delayMs: 0,
    });
    assert.equal(sentMails.length, 1);
    assert.equal(sentMails[0].to, "secA-addr@secret.example");
    assert.equal(sentMails[0].body, "Updated TokenAlpha/BetaGamma9 tail");

    // Multiple distinct secrets -> partial edit MUST reject 400
    const rAmbId = crypto.randomUUID();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa13-bot', 'manual', 0, 'running', 'claude', ?, 'rAmb')`).run(rAmbId, new Date().toISOString());
    const tAmb = app.broker._createTicket({
      runId: rAmbId,
      botId: "qa13-bot",
      capability: "mail.send",
      title: "메일",
      summary: "다중 비밀",
      rawPayload: { to: "plain@example.com", subject: "S", body: "First TokenAlpha/BetaGamma9 mid OtherSecretZ88 end" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    await assert.rejects(
      () => app.broker.approveTicket(tAmb.id, { editedPatch: { body: "Changed [REDACTED_SECRET] mid [REDACTED_SECRET] end" }, delayMs: 0 }),
      (err) => err.statusCode === 400,
    );

    // GMA partial masked edit (single secret ok, duplicate ambiguity 400)
    const gMem1 = app.gma.record({ scope: "bot:qa13-bot", kind: "rule", text: "Always keep TokenAlpha/BetaGamma9 safe", condition: "TokenAlpha/BetaGamma9" });
    const gCorr1 = app.gma.correct(
      app.gma.getMemory(gMem1.id)
        ? { id: gMem1.id, ...await import("../src/gma-bridge.mjs").then((m) => m.preserveUnredactedMemoryFields(app.gma.getMemory(gMem1.id), app.vault, { text: "Never omit [REDACTED_SECRET] guard" })) }
        : {},
    );
    assert.equal(gCorr1.text, "Never omit TokenAlpha/BetaGamma9 guard");
    const bridgeMod = await import("../src/gma-bridge.mjs");
    assert.throws(
      () => bridgeMod.preserveUnredactedMemoryFields({ text: "A TokenAlpha/BetaGamma9 B OtherSecretZ88 C", condition: "" }, app.vault, { text: "X [REDACTED_SECRET] B [REDACTED_SECRET] C" }),
      (err) => err.statusCode === 400,
    );

    // 2. P0-3a & P0-3 matchReason: remote query token pre-redaction + 60-char conflict brief redaction + matchReason redaction
    const conflictBrief = formatContextBrief(
      {
        timeContext: { formatted: "2026-12-11 10:00", tz: "Asia/Seoul", slot: "morning" },
        pendingInboxCount: 0,
        recalledMemories: [],
        conflicts: [
          {
            relation: "contradicts",
            aText: `${"X".repeat(54)}MixedSecretValue77 tail`,
            bText: `${"Y".repeat(54)}TokenAlpha/BetaGamma9 tail`,
            reason: "MixedSecretValue77 conflict",
          },
        ],
        recentDecisions: [],
        recentRuns: [],
        sharedDigests: [],
      },
      (s) => String(app.vault.redactOutput(s)),
    );
    assert.equal(conflictBrief.toLowerCase().includes("mixed"), false);
    assert.equal(conflictBrief.toLowerCase().includes("tokenalpha"), false);
    assert.ok(conflictBrief.includes("[REDACTED_SECRET]"));

    const mLocalMatch = app.gma.record({ scope: "bot:qa13-bot", kind: "rule", text: "MixedSecretValue77 local check 일반단어" });
    remoteSearchCalls.length = 0;
    const recalledSec = await app.gma.recallContext({
      scope: "bot:qa13-bot",
      query: "MixedSecretValue77 TokenAlpha/BetaGamma9 일반단어",
      topK: 5,
      includeRemote: true,
    });
    for (const sc of remoteSearchCalls) {
      assert.equal(String(sc.query).toLowerCase().includes("mixedsecret"), false);
      assert.equal(String(sc.query).toLowerCase().includes("tokenalpha"), false);
      assert.equal(String(sc.query).toLowerCase().includes("betagamma"), false);
    }
    const matchedLocal = recalledSec.items.find((x) => x.id === mLocalMatch.id);
    assert.ok(matchedLocal);
    assert.equal(matchedLocal.matchReason.toLowerCase().includes("mixedsecret"), false);
    assert.equal(matchedLocal.matchReason.toLowerCase().includes("tokenalpha"), false);
    app.gma.recordUsage(recalledSec.items, { runId: rMailId, botId: "qa13-bot" });
    const usageRow = app.db.prepare(`SELECT match_reason FROM gma_usage WHERE run_id = ? AND memory_id = ?`).get(rMailId, mLocalMatch.id);
    assert.equal(usageRow.match_reason.toLowerCase().includes("mixedsecret"), false);

    // 3. P0-3b: Restarted process with empty BlindVault still redacts queued custom secret sync via snapshot
    failRemoteRecord = true;
    remoteRecordedPayloads.length = 0;
    const queuedCustom = app.gma.record({
      scope: "bot:qa13-bot",
      kind: "rule",
      text: "Custom secret rule: CustomVaultRestart99 keep local only",
      condition: "token=CustomVaultRestart99",
    });
    await app.gma.flushSync();
    // Simulate interrupted/pending state right before daemon restarts cleanly
    app.db.prepare(`UPDATE gma_memories SET sync_status = 'pending', remote_id = '' WHERE id = ?`).run(queuedCustom.id);
    assert.ok(app.db.prepare(`SELECT text FROM gma_memories WHERE id = ?`).get(queuedCustom.id).text.includes("CustomVaultRestart99"));
    failRemoteRecord = false;
    const emptyRestartVault = new BlindVault({ allowKeychain: false });
    const gmaRestarted = new GmaBridge(app.db, {
      gmaUrl: cfg.gmaUrl,
      gmaToken: cfg.gmaToken,
      vault: emptyRestartVault,
    });
    gmaRestarted.retryPendingSyncs();
    await gmaRestarted.flushSync();
    const sentCustom = remoteRecordedPayloads.find((p) => String(p.text || "").includes("Custom secret rule"));
    assert.ok(sentCustom);
    assert.equal(sentCustom.text.includes("CustomVaultRestart99"), false);
    assert.equal(String(sentCustom.condition || "").includes("CustomVaultRestart99"), false);
    assert.ok(sentCustom.text.includes("[REDACTED_SECRET]"));
    assert.ok(app.db.prepare(`SELECT text FROM gma_memories WHERE id = ?`).get(queuedCustom.id).text.includes("CustomVaultRestart99"));

    // 4. P1-4: Superseded unsynced parent + pending_parent child both converge on flushSync()
    remoteRecordedPayloads.length = 0;
    failRemoteRecord = true;
    const parentRowMem = app.gma.record({ scope: "bot:qa13-bot", kind: "rule", text: "Parent before first sync" });
    await app.gma.flushSync();
    app.db.prepare(`UPDATE gma_memories SET sync_status = 'pending', remote_id = '' WHERE id = ?`).run(parentRowMem.id);
    const childRowMem = app.gma.correct({ id: parentRowMem.id, text: "Child superseding unsynced parent" });
    app.db.prepare(`UPDATE gma_memories SET sync_status = 'pending_parent' WHERE id = ?`).run(childRowMem.id);
    failRemoteRecord = false;
    gmaRestarted.retryPendingSyncs();
    await gmaRestarted.flushSync();
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(childRowMem.id).sync_status, "synced");
    assert.ok(app.db.prepare(`SELECT remote_id FROM gma_memories WHERE id = ?`).get(parentRowMem.id).remote_id);

    // 5. P1-5: mapScopeToRemote bijection isolates ext:alpha vs ext-alpha
    assert.notEqual(mapScopeToRemote("ext:alpha"), mapScopeToRemote("ext-alpha"));
    assert.equal(unmapRemoteScope(mapScopeToRemote("ext:alpha")), "ext:alpha");
    assert.equal(unmapRemoteScope(mapScopeToRemote("ext-alpha")), "ext-alpha");
    const extAlphaRecall = await app.gma.recallContext({
      scope: "ext:alpha",
      query: "ext-dash",
      strictScopes: ["ext:alpha"],
      includeGlobal: false,
      includeRemote: true,
    });
    assert.equal(extAlphaRecall.items.some((i) => String(i.text).includes("Encoded ext-dash alpha")), false);

    // 6. P1-6: 8 high-score ext:* entries do not crowd out local hop seeds in unscoped recall
    const extNoiseIds = [];
    for (let i = 0; i < 8; i++) {
      const m = app.gma.record({ scope: `ext:noise${i}`, kind: "counterexample", text: `SeedMatchNoise${i} hopanchor`, source: "t" });
      extNoiseIds.push(m.id);
    }
    const localSeed = app.gma.record({ scope: "bot:qa13-bot", kind: "preference", text: "hopanchor local seed rule", source: "t" });
    const localNeighbor = app.gma.record({ scope: "bot:qa13-bot", kind: "preference", text: "linked silent neighbor target", source: "t" });
    app.gma.addLink({ fromId: localSeed.id, toId: localNeighbor.id, relation: "supports", reason: "local chain" });
    const unscopedRes = await app.gma.recallContext({ scope: "", query: "hopanchor", topK: 15, hops: 1, includeRemote: false });
    const neighborItem = unscopedRes.items.find((x) => x.id === localNeighbor.id);
    assert.ok(neighborItem);
    assert.ok(neighborItem.matchReason.includes("연관 링크"));

    // 7. P1-9 + P1 move non-clobbering + P1 suggestedPromotion secret suppression
    const hugeRel = "huge-qa13.bin";
    const hugeMovedRel = "moved-qa13.bin";
    const hugeAbs = path.join(cfg.workspaceRoot, hugeRel);
    fs.writeFileSync(hugeAbs, "");
    fs.truncateSync(hugeAbs, 257 * 1024 * 1024);
    const rMoveId = crypto.randomUUID();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa13-bot', 'manual', 0, 'running', 'claude', ?, 'hugeMove')`).run(rMoveId, new Date().toISOString());
    const sMoveTok = app.broker.openRunSession({
      runId: rMoveId,
      bot: { id: "qa13-bot", name: "QA13", role: "R", dailyRunCap: 24, maxToolCalls: 8, config: { capabilityLevels: { "files.move": "L1", "files.read": "L0" } } },
      dryRun: false,
      recalledMemories: [],
    });
    const sMove = app.broker.getSessionByToken(sMoveTok);
    const moveRes = await app.broker.invokeCapability(sMove, "files.move", { fromPath: hugeRel, toPath: hugeMovedRel });
    assert.equal(moveRes.status, "PENDING_APPROVAL");
    const undoBeforeCount = app.db.prepare(`SELECT COUNT(*) AS c FROM undo_log WHERE capability = 'files.move'`).get().c;
    await app.broker.approveTicket(moveRes.ticketId, { delayMs: 0 });
    assert.equal(fs.existsSync(path.join(cfg.workspaceRoot, hugeMovedRel)), true);
    const undoAfterCount = app.db.prepare(`SELECT COUNT(*) AS c FROM undo_log WHERE capability = 'files.move'`).get().c;
    assert.equal(undoAfterCount, undoBeforeCount);

    // Non-clobbering move check
    fs.writeFileSync(path.join(cfg.workspaceRoot, "src-nc.txt"), "NEW_SRC", "utf8");
    fs.writeFileSync(path.join(cfg.workspaceRoot, "dst-nc.txt"), "KEEP_EXISTING", "utf8");
    const filesCapMove = app.registry.get("files.move");
    await assert.rejects(
      () => filesCapMove.execute({ fromPath: "src-nc.txt", toPath: "dst-nc.txt" }, { cfg, executionLevel: "L1" }),
      (err) => err.statusCode === 409,
    );
    assert.equal(fs.readFileSync(path.join(cfg.workspaceRoot, "dst-nc.txt"), "utf8"), "KEEP_EXISTING");

    // suggestedPromotion secret suppression
    const secMoveTicket = app.broker._createTicket({
      runId: rMoveId,
      botId: "qa13-bot",
      capability: "files.move",
      title: "이동",
      summary: "비밀 경로",
      rawPayload: { fromPath: "a.txt", toPath: "archive/MixedSecretValue77/out.txt" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    assert.equal(app.broker.getTicket(secMoveTicket.id).suggestedPromotion, null);

    // 8. P1-13: rss stagedStatePath committed ONLY after CLI turn succeeds, NOT on failure
    failMockCli = true;
    await assert.rejects(() => app.scheduler.runBot("qa13-stage-bot", { triggerType: "cron" }));
    assert.equal(fs.existsSync(stagedTargetFile), false);
    failMockCli = false;
    await app.scheduler.runBot("qa13-stage-bot", { triggerType: "cron" });
    assert.equal(fs.existsSync(stagedTargetFile), true);
    assert.deepEqual(JSON.parse(fs.readFileSync(stagedTargetFile, "utf8")), { seen: ["grant-1"] });

    // 9. P1-2: recoverDeferredContinuations handles >20 runs and preserves continue_on_approve_json on pre-start failure
    app.db.prepare(`UPDATE runs SET continue_on_approve_json = NULL`).run();
    const nowIso = new Date().toISOString();
    for (let i = 0; i < 21; i++) {
      const rId = `defer21-${i}`;
      const tId = `defer21-tkt-${i}`;
      app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, finished_at, summary, continue_on_approve_json) VALUES (?, 'qa13-bot', 'manual', 0, 'completed', 'mock', ?, ?, 'done', ?)`)
        .run(rId, `2026-12-11T00:00:${String(i).padStart(2, "0")}.000Z`, nowIso, JSON.stringify({ instruction: `followup-${i}` }));
      app.db.prepare(`INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, version, risk_signals_json, evidence_refs_json, status, decided_at, created_at) VALUES (?, ?, 'qa13-bot', 'mail.send', 'm', 's', '{}', '', 2, '[]', '[]', 'executed', ?, ?)`)
        .run(tId, rId, nowIso, nowIso);
    }
    const launched21 = app.scheduler.recoverDeferredContinuations();
    assert.equal(launched21.length, 21);
    await Promise.allSettled(launched21);

    // Pre-start failure (bot killed) preserves continue_on_approve_json
    const killedRunId = "defer-killed-preserve";
    const killedTktId = "defer-killed-tkt";
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, finished_at, summary, continue_on_approve_json) VALUES (?, 'qa13-bot', 'manual', 0, 'completed', 'mock', ?, ?, 'done', ?)`)
      .run(killedRunId, nowIso, nowIso, JSON.stringify({ instruction: "must-stay-preserved" }));
    app.db.prepare(`INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, version, risk_signals_json, evidence_refs_json, status, decided_at, created_at) VALUES (?, ?, 'qa13-bot', 'mail.send', 'm', 's', '{}', '', 2, '[]', '[]', 'executed', ?, ?)`)
      .run(killedTktId, killedRunId, nowIso, nowIso);
    app.scheduler.setBotState("qa13-bot", { killed: true });
    await app.scheduler.continueAfterApproval(killedRunId, app.broker.getTicket(killedTktId), {});
    assert.ok(app.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(killedRunId).continue_on_approve_json);
    app.scheduler.setBotState("qa13-bot", { killed: false });

    // 10. P0-8: writeBinaryNoFollow propagates EIO from fsyncSync while keeping original file & zero leftovers
    const atomicTarget = path.join(cfg.workspaceRoot, "atomic-eio.txt");
    fs.writeFileSync(atomicTarget, "KEEP_INTACT", "utf8");
    const origFsync = fs.fsyncSync;
    try {
      fs.fsyncSync = () => {
        throw Object.assign(new Error("simulated I/O failure"), { code: "EIO" });
      };
      assert.throws(
        () => writeBinaryNoFollow(atomicTarget, Buffer.from("CORRUPTED", "utf8")),
        (err) => err?.code === "EIO",
      );
      assert.equal(fs.readFileSync(atomicTarget, "utf8"), "KEEP_INTACT");
      assert.equal(fs.readdirSync(cfg.workspaceRoot).some((n) => n.startsWith(".atomic-eio.txt.tmp-")), false);
      fs.fsyncSync = () => {
        throw Object.assign(new Error("not supported"), { code: "EINVAL" });
      };
      writeBinaryNoFollow(atomicTarget, Buffer.from("CLEAN_UPDATED", "utf8"));
      assert.equal(fs.readFileSync(atomicTarget, "utf8"), "CLEAN_UPDATED");
    } finally {
      fs.fsyncSync = origFsync;
    }

    // 11. P0-10: allow_cloud=false + L4 MUST throw BOT_SECURITY_VIOLATION (not be skipped)
    const { dir: secTestDir, botsDir: secBotsDir } = makeQaEnv("mybee-qa13-sec-");
    try {
      const secDb = openDatabase(path.join(secTestDir, "sec.sqlite"));
      writeBotYaml(secBotsDir, "cloud-sec", `id: cloud-sec\nname: Cloud Sec\ncli:\n  primary: claude\ncapabilities:\n  files.read: L0\n`);
      loadBotsFromDir(secDb, secBotsDir, { workspaceRoot: path.join(secTestDir, "ws") });
      writeBotYaml(secBotsDir, "cloud-sec", `id: cloud-sec\nname: Cloud Sec\ncli:\n  allow_cloud: false\n  primary: claude\ncapabilities:\n  files.read: L4\n`);
      assert.throws(
        () => loadBotsFromDir(secDb, secBotsDir, { workspaceRoot: path.join(secTestDir, "ws") }),
        (err) => err?.code === "BOT_SECURITY_VIOLATION",
      );
      secDb.close();
    } finally {
      fs.rmSync(secTestDir, { recursive: true, force: true });
    }

    // 12. P1-16 & P1-17: missing kv_meta in loadConnectorsFromFile + empty/malformed session cookies & 429 Set-Cookie
    const connPath = path.join(dir, "connectors.json");
    fs.writeFileSync(connPath, JSON.stringify({ connectors: [] }), "utf8");
    const bareDb = new DatabaseSync(":memory:");
    const bareConnSt = loadConnectorsFromFile(connPath, { db: bareDb, readOnly: true });
    assert.equal(bareConnSt.approvalStatus, "unknown");
    assert.equal(bareConnSt.pendingReapproval, true);
    bareDb.close();

    const appPort = app.server.address().port;
    const rlHeaders = [];
    for (let i = 0; i < 21; i++) {
      const r = await fetch(`http://127.0.0.1:${appPort}/api/overview`, {
        headers: { Cookie: i % 2 === 0 ? "mybee_sess=" : "mybee_sess=%ZZ" },
      });
      rlHeaders.push({ status: r.status, setCookie: r.headers.get("set-cookie") || "" });
    }
    assert.equal(rlHeaders[0].status, 401);
    assert.ok(rlHeaders[0].setCookie.includes("mybee_sess=;"));
    assert.ok(rlHeaders[0].setCookie.includes("Max-Age=0"));
    assert.equal(rlHeaders[20].status, 429);
    assert.ok(rlHeaders[20].setCookie.includes("mybee_sess=;"));
    assert.ok(rlHeaders[20].setCookie.includes("Max-Age=0"));

    // 13. P0-7 (CLI preflight against v0.3.0 & non-MyBee), P0-9 (stale vault lock), P1-3 (offline approve broker-only listener)
    const cliDataDir = path.join(outsideDir, "cli-data");
    const cliBotsDir = path.join(outsideDir, "cli-bots");
    fs.mkdirSync(cliDataDir, { recursive: true });
    fs.mkdirSync(cliBotsDir, { recursive: true });

    const hermesMarker = path.join(outsideDir, "hermes-broker-check.json");
    writeBotYaml(
      cliBotsDir,
      "cli-hermes",
      `id: cli-hermes
name: CLI Hermes
role: Offline Continuation
cli:
  primary: claude
capabilities:
  files.write_note: L2
  files.read: L0
`,
    );

    const cliCfg = makeQaConfig(cliDataDir, cliBotsDir, {
      MYBEE_PORT: String(mockV030Port),
    });
    const cliDb = openDatabase(cliCfg.dbPath);
    loadBotsFromDir(cliDb, cliBotsDir, { workspaceRoot: cliCfg.workspaceRoot });
    const offRunId = "offline-cont-run";
    const offTktId = "offline-cont-tkt";
    const { canonicalJson, sha256Hex } = await import("../src/config.mjs");
    const offRaw = { path: "notes/offline-qa13.md", content: "Offline note" };
    cliDb.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary, continue_on_approve_json) VALUES (?, 'cli-hermes', 'manual', 0, 'waiting_approval', 'claude', ?, 'off', ?)`)
      .run(offRunId, nowIso, JSON.stringify({ instruction: "Call broker after offline approve" }));
    cliDb.prepare(`INSERT INTO action_tickets (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, version, risk_signals_json, evidence_refs_json, status, created_at) VALUES (?, ?, 'cli-hermes', 'files.write_note', 'Write', 'Offline write', ?, ?, 1, '[]', '[]', 'pending', ?)`)
      .run(offTktId, offRunId, JSON.stringify(offRaw), sha256Hex(canonicalJson(offRaw)), nowIso);
    cliDb.close();

    // P0-7 + P1-11: v0.3.0 mock daemon (missing X-MyBee-Instance-Proof) -> kill-all fails closed unless --offline is passed
    const v030GuardRes = await runCliAsync(["kill-all", "v030-guard"], {
      MYBEE_DATA_DIR: cliDataDir,
      MYBEE_BOTS_DIR: cliBotsDir,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(mockV030Port),
      MYBEE_API_TOKEN: "mybee_api_secret_p07",
    });
    assert.notEqual(v030GuardRes.code, 0);
    assert.equal(v030Requests.some((r) => r.method === "POST" && r.url === "/api/kill-all"), false);
    assert.equal(v030Requests.some((r) => Boolean(r.auth)), false);

    // P0-7b + P1-11: Non-MyBee server fails closed & receives ZERO Authorization headers; --offline bypasses
    const nonMyBeeFail = await runCliAsync(["kill-all", "non-mybee-guard"], {
      MYBEE_DATA_DIR: cliDataDir,
      MYBEE_BOTS_DIR: cliBotsDir,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(nonMyBeePort),
      MYBEE_API_TOKEN: "should-never-be-sent",
    });
    assert.notEqual(nonMyBeeFail.code, 0);
    assert.equal(nonMyBeeAuths.some(Boolean), false);

    const nonMyBeeOfflineOk = await runCliAsync(["kill-all", "--offline", "non-mybee-guard"], {
      MYBEE_DATA_DIR: cliDataDir,
      MYBEE_BOTS_DIR: cliBotsDir,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(nonMyBeePort),
      MYBEE_API_TOKEN: "should-never-be-sent",
    });
    assert.equal(nonMyBeeOfflineOk.code, 0);
    assert.equal(nonMyBeeAuths.some(Boolean), false);

    // Revive offline and test P1-3: offline `mybee approve --offline` serves live loopback /broker/mcp to continuation
    const cliDbRev = openDatabase(cliCfg.dbPath);
    cliDbRev.prepare(`UPDATE bots SET killed = 0, enabled = 1 WHERE id = 'cli-hermes'`).run();
    cliDbRev.close();
    const { pathToFileURL } = await import("node:url");
    const realCliRunnerUrl = pathToFileURL(path.resolve(__dirname, "..", "src", "cli-runner.mjs")).href;
    const loaderCode = `
      export async function load(url, ctx, nextLoad) {
        if (url === ${JSON.stringify(realCliRunnerUrl)}) {
          const orig = ${JSON.stringify(realCliRunnerUrl + "?real=1")};
          return {
            shortCircuit: true,
            format: "module",
            source: [
              'import fs from "node:fs";',
              'export { buildSanitizedCliEnv, detectClis, detectClisAsync, selectAutoCli } from ' + JSON.stringify(orig) + ';',
              'export async function runCliTurn({ brokerUrl, runToken }) {',
              '  await new Promise((r) => setTimeout(r, 120));',
              '  const res = await fetch(brokerUrl, {',
              '    method: "POST",',
              '    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: "Bearer " + runToken },',
              '    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),',
              '  });',
              '  const body = await res.json();',
              '  fs.writeFileSync(' + ${JSON.stringify(JSON.stringify(hermesMarker))} + ', JSON.stringify({ status: res.status, tools: (body?.result?.tools || []).length, url: brokerUrl }));',
              '  return { stdout: JSON.stringify({ result: "offline continuation reached live broker" }), stderr: "" };',
              '}',
            ].join("\\n"),
          };
        }
        return nextLoad(url, ctx);
      }
    `;
    const hookRegDataUrl =
      "data:text/javascript," +
      encodeURIComponent(
        `import { register } from "node:module"; register(${JSON.stringify("data:text/javascript," + encodeURIComponent(loaderCode))});`,
      );
    await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--import", hookRegDataUrl, CLI_BIN, "approve", offTktId, "--offline"],
        {
          env: {
            ...process.env,
            MYBEE_DATA_DIR: cliDataDir,
            MYBEE_BOTS_DIR: cliBotsDir,
            MYBEE_HOST: "127.0.0.1",
            MYBEE_PORT: String(nonMyBeePort),
            MYBEE_REQUIRE_AUTH: "0",
          },
          timeout: 20000,
        },
        (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)),
      );
    });
    assert.equal(fs.existsSync(hermesMarker), true);
    const markerInfo = JSON.parse(fs.readFileSync(hermesMarker, "utf8"));
    assert.equal(markerInfo.status, 200);
    assert.equal(markerInfo.tools, 2);
    assert.ok(markerInfo.url.startsWith("http://127.0.0.1:"));

    // P0-9: vault set uses 0600 SQLite exclusive lock cleanly if age & age-keygen exist (immune to stale crash files)
    if (resolveAgeBinary("age") && resolveAgeBinary("age-keygen")) {
      const lockDbPath = `${cliCfg.vaultAgeFile}.lock.sqlite`;
      const setSecretAsync = (k, envName, envVal) =>
        new Promise((resolve, reject) => {
          execFile(
            process.execPath,
            [CLI_BIN, "vault", "set", k, "--from-env", envName],
            {
              env: { ...process.env, MYBEE_DATA_DIR: cliDataDir, MYBEE_BOTS_DIR: cliBotsDir, [envName]: envVal },
              timeout: 15000,
            },
            (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)),
          );
        });
      await Promise.all([
        setSecretAsync("qa.stale_reclaim", "QA_STALE_SEC", "reclaimed-ok-123"),
        setSecretAsync("qa.concurrent_b", "QA_CONC_B", "conc-ok-456"),
      ]);
      const vRead = new BlindVault({ ageFile: cliCfg.vaultAgeFile, ageKeyFile: cliCfg.ageIdentityFile, allowKeychain: false });
      assert.equal(vRead.getSecret("qa.stale_reclaim"), "reclaimed-ok-123");
      assert.equal(vRead.getSecret("qa.concurrent_b"), "conc-ok-456");
      assert.equal(fs.existsSync(lockDbPath), true);
      assert.equal(fs.statSync(lockDbPath).mode & 0o777, 0o600);
    }
  } finally {
    await app.stop().catch(() => {});
    mockRemote.close();
    mockV030.close();
    mockNonMyBee.close();
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("QA-13B. Real ui/state.js & ui/modals.js regressions for P0-1, P0-4, P0-5, and P1-8", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa13b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  const sentMails = [];
  writeBotYaml(
    botsDir,
    "qa13b-bot",
    `id: qa13b-bot\nname: QA13B\nrole: UI Reg\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`,
  );
  const cfg = makeQaConfig(dir, botsDir, { MYBEE_RESEND_DISABLE: "0" });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "mail.resend_api_key": "re_qa13b_key_1234",
      "mail.from_address": "sender@qa13b.example",
      "qa.sec1": "secret-orig@masked.example",
      "qa.sec2": "secret-edited@masked.example",
    },
    extraCtx: {
      mailTransport: async ({ to, subject, body }) => {
        sentMails.push({ to, subject, body });
        return { id: `m-${sentMails.length}` };
      },
    },
  });
  const addr = await app.start({ enableScheduler: false, recoverPendingState: false });
  const baseUrl = `http://${addr.host}:${addr.port}`;

  try {
    const runId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa13b-bot', 'manual', 0, 'waiting_approval', 'claude', ?, 'r1')`).run(runId, nowIso);
    const tMasked = app.broker._createTicket({
      runId,
      botId: "qa13b-bot",
      capability: "mail.send",
      title: "메일",
      summary: "비밀 편집 보존",
      rawPayload: { to: "secret-orig@masked.example", subject: "Hi", body: "Body" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    // Pre-apply secret2 as edited_payload_json so rawPayload.to and editedPayload.to both mask identically to [REDACTED_SECRET]
    const editedMaskedObj = { to: "secret-edited@masked.example", subject: "Hi", body: "Body" };
    app.db
      .prepare(`UPDATE action_tickets SET edited_payload_json = ?, edited_display_payload_json = ? WHERE id = ?`)
      .run(JSON.stringify(editedMaskedObj), JSON.stringify(app.vault.redactOutput(editedMaskedObj)), tMasked.id);

    const tExplicitRestore = app.broker._createTicket({
      runId,
      botId: "qa13b-bot",
      capability: "mail.send",
      title: "메일2",
      summary: "명시 복원",
      rawPayload: { to: "secret-orig@masked.example", subject: "Hi2", body: "Body2" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    const editedExplicitObj = { to: "secret-edited@masked.example", subject: "Hi2", body: "Body2" };
    app.db
      .prepare(`UPDATE action_tickets SET edited_payload_json = ?, edited_display_payload_json = ? WHERE id = ?`)
      .run(JSON.stringify(editedExplicitObj), JSON.stringify(app.vault.redactOutput(editedExplicitObj)), tExplicitRestore.id);

    const tPlainRevert = app.broker._createTicket({
      runId,
      botId: "qa13b-bot",
      capability: "mail.send",
      title: "메일3",
      summary: "일반 원복",
      rawPayload: { to: "plain-orig@example.com", subject: "Hi3", body: "Body3" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    const editedPlainObj = { to: "plain-edited@example.com", subject: "Hi3", body: "Body3" };
    app.db
      .prepare(`UPDATE action_tickets SET edited_payload_json = ?, edited_display_payload_json = ? WHERE id = ?`)
      .run(JSON.stringify(editedPlainObj), JSON.stringify(app.vault.redactOutput(editedPlainObj)), tPlainRevert.id);

    const authHeaderVal = `Bearer ${cfg.apiToken}`;
    const childScript = `
import assert from "node:assert/strict";
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";

const uiRoot = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(baseUrl)};

register("data:text/javascript," + encodeURIComponent(\`
  export async function resolve(specifier, ctx, next) {
    if (specifier.startsWith("/") && specifier.endsWith(".js")) {
      const abs = pathToFileURL(path.join(\${JSON.stringify(uiRoot)}, specifier.slice(1))).href;
      return { shortCircuit: true, url: abs };
    }
    return next(specifier, ctx);
  }
  import { pathToFileURL } from "node:url";
  import path from "node:path";
\`));

const store = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};
globalThis.sessionStorage = store();
globalThis.localStorage = store();
globalThis.document = {
  documentElement: { setAttribute: () => {} },
  activeElement: null,
  getElementById: () => ({ textContent: "", hidden: false, classList: { toggle: () => {} }, addEventListener: () => {} }),
  createElement: (tag) => {
    const node = {
      tagName: tag.toUpperCase(),
      style: {},
      children: [],
      classList: { add: () => {}, remove: () => {}, toggle: () => {} },
      listeners: {},
      setAttribute(k, v) { this[k] = v; },
      appendChild(c) { if (c) this.children.push(c); return c; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    };
    return node;
  },
  createElementNS: () => ({ style: {}, children: [], setAttribute: () => {}, appendChild: () => {} }),
};
globalThis.window = { location: { search: "", origin: serverBase }, history: { replaceState: () => {} } };
globalThis.EventSource = class { close() {} addEventListener() {} };
const nativeFetch = globalThis.fetch;
globalThis.fetch = (url, opts = {}) => nativeFetch(String(url).startsWith("/") ? serverBase + url : url, opts);

const stateMod = await import("/state.js");
const modalsMod = await import("/modals.js");
const { state, refreshAll, handleApproveTicket, restoreTicketDraft, clearSessionAuth, getActiveCountdownTickets, findCountdownTicketForEscape, reloadMemories, computeSuggestedPromotion } = stateMod;

// Authenticate real client state against test server
state.authHeader = ${JSON.stringify(authHeaderVal)};
await refreshAll(false);

// Test P0-1a: untouched masked edited ticket MUST preserve secret2 on approve
const tk1 = state.inbox.find((t) => t.id === ${JSON.stringify(tMasked.id)});
assert.ok(tk1);
assert.ok(Array.isArray(tk1.maskedEditedFields) && tk1.maskedEditedFields.includes("to"));
await handleApproveTicket(tk1, 0);

// Test P0-1b: explicit restoreTicketDraft restores secret1
const tk2 = state.inbox.find((t) => t.id === ${JSON.stringify(tExplicitRestore.id)});
restoreTicketDraft(tk2);
await handleApproveTicket(tk2, 0);

// Test P0-1c: manual plain edit back triggers resetEdit: true
const tk3 = state.inbox.find((t) => t.id === ${JSON.stringify(tPlainRevert.id)});
const draft3 = stateMod.getDraftForTicket(tk3);
const dirtySync3 = stateMod.createSyncDirty(tk3, { hidden: false });
draft3.to = "plain-orig@example.com";
dirtySync3();
await handleApproveTicket(tk3, 0);

// Test P0-1d: computeSuggestedPromotion ignores [REDACTED_SECRET]
assert.equal(computeSuggestedPromotion({ capability: "files.move" }, { toPath: "arc/[REDACTED_SECRET]/f.txt" }), null);

// Test P0-5: getActiveCountdownTickets & findCountdownTicketForEscape unify stale inbox vs newer runCache
state.inbox = [
  { id: "cd-1", version: 2, status: "countdown", countdownUntil: "2026-12-11T01:00:05.000Z", summary: "first" },
  { id: "cd-2", version: 2, status: "countdown", countdownUntil: "2026-12-11T01:00:08.000Z", summary: "second" },
];
state.runCache.set("r-up", {
  run: { id: "r-up" },
  tickets: [{ id: "cd-1", version: 3, status: "executed", summary: "done" }],
});
state.view = "workspace";
state.selectedTicketId = "cd-2";
const listCd = getActiveCountdownTickets();
const escCd = findCountdownTicketForEscape();
assert.equal(listCd.length, 1);
assert.equal(listCd[0].id, "cd-2");
assert.equal(escCd.id, listCd[0].id);

// Test P0-4a: clearSessionAuth clears user draft fields
state.homePrompt = "secret prompt";
state.followUpText = "secret followup";
state.newMemText = "secret mem";
state.lastDryRunResult = { botId: "b", run: {} };
clearSessionAuth();
assert.equal(state.homePrompt, "");
assert.equal(state.followUpText, "");
assert.equal(state.newMemText, "");
assert.equal(state.lastDryRunResult, null);

// Test P0-4b: login double-submit + logout mid-flight cannot revive session
let resolveLoginFetch = null;
const origFetch = globalThis.fetch;
let loginFetchCalls = 0;
globalThis.fetch = (url, opts = {}) => {
  const full = String(url).startsWith("/") ? serverBase + url : url;
  if (String(url) === "/api/auth/login") {
    loginFetchCalls += 1;
    return new Promise((resolve) => {
      resolveLoginFetch = () =>
        resolve(
          new Response(JSON.stringify({ ok: true, sessionToken: "late_revived_token" }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
    });
  }
  return origFetch(full, opts);
};
const loginDom = modalsMod.renderLoginScreen();
const form = loginDom.children[0];
const submitEv = { preventDefault: () => {} };
const pLogin1 = form.listeners.submit[0](submitEv);
const pLogin2 = form.listeners.submit[0](submitEv); // ignored while busy
assert.equal(loginFetchCalls, 1);
clearSessionAuth(); // logs out while login fetch is in flight -> bumps authGen & aborts
resolveLoginFetch();
await Promise.allSettled([pLogin1, pLogin2]);
assert.equal(globalThis.sessionStorage.getItem(stateMod.KEYS.SESSION), null);
assert.equal(state.authHeader, "");
assert.equal(state.authRequired, true);

// Test P1-8: slower refreshAll cannot overwrite newer reloadMemories filter result
state.authRequired = false;
state.authHeader = ${JSON.stringify(authHeaderVal)};
let relSlowMem = null;
globalThis.fetch = (url, opts = {}) => {
  const u = String(url);
  if (u.startsWith("/api/memory") && u.includes("query=slowtest")) {
    return new Promise((resolve) => {
      relSlowMem = () =>
        resolve(
          new Response(JSON.stringify({ memories: [{ id: "old-250" }], total: 1, counts: { total: 1, active: 1, candidate: 0, conflict: 0 } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
    });
  }
  if (u.startsWith("/api/memory") && u.includes("query=fastfilter")) {
    return Promise.resolve(
      new Response(JSON.stringify({ memories: [{ id: "new-50" }], total: 1, counts: { total: 1, active: 1, candidate: 0, conflict: 0 } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
  }
  return origFetch(u.startsWith("/") ? serverBase + u : u, opts);
};
state.memoryFilter.query = "slowtest";
const pRefresh = refreshAll(false);
state.memoryFilter.query = "fastfilter";
await reloadMemories();
assert.deepEqual(state.memories.map((m) => m.id), ["new-50"]);
relSlowMem();
await pRefresh;
assert.deepEqual(state.memories.map((m) => m.id), ["new-50"]);
console.log("QA13B_UI_OK");
`;

    const out = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    assert.ok(out.includes("QA13B_UI_OK"));

    // Verify backend outcomes of the 3 UI ticket approvals
    assert.equal(sentMails.length, 3);
    assert.equal(sentMails[0].to, "secret-edited@masked.example");
    assert.equal(sentMails[1].to, "secret-orig@masked.example");
    assert.equal(sentMails[2].to, "plain-orig@example.com");
    assert.equal(app.db.prepare(`SELECT edited_payload_json FROM action_tickets WHERE id = ?`).get(tPlainRevert.id).edited_payload_json, null);
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-14A. Round-4 Backend/Vault/Context/GMA/Scheduler/Files/CLI hardening regressions", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa14a-");
  const { dir: outsideDir } = makeQaEnv("mybee-qa14a-ext-");
  const { restoreOrRejectMaskedValue } = await import("../src/vault.mjs");
  const { ContextAssembler } = await import("../src/context.mjs");
  const { recallFromRemote } = await import("../src/gma-remote.mjs");
  const { canonicalJson, sha256Hex } = await import("../src/config.mjs");

  const sentMails = [];
  const remoteRecorded = [];
  let remoteFailRecord = false;
  const mockRemote = http.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      const rpc = JSON.parse(raw || "{}");
      const name = rpc?.params?.name;
      const args = rpc?.params?.arguments || {};
      let result = {};
      if (name === "memory_record") {
        if (remoteFailRecord) {
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32000, message: "fail" } }));
        }
        remoteRecorded.push(args);
        result = { id: `qa14-rem-${remoteRecorded.length}` };
      } else if (name === "memory_correct") {
        remoteRecorded.push({ ...args, _op: "correct" });
        result = { id: `qa14-rem-corr-${remoteRecorded.length}` };
      } else if (name === "memory_search" || name === "memory_list") {
        result = {
          records: [
            {
              id: "r-kor-1",
              kind: "principle",
              state: "current",
              scope: mapScopeToRemote("bot:" + "한".repeat(30)),
              text: "Korean hashed scope roundtrip ok",
              condition: "",
            },
            {
              id: "r-legacy-ext",
              kind: "principle",
              state: "current",
              scope: "ext-alpha",
              text: "Legacy ext-dash MUST NOT leak to ext:alpha",
              condition: "",
            },
          ],
        };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify(result) }] } }));
    });
  });
  await new Promise((r) => mockRemote.listen(0, "127.0.0.1", r));
  const remotePort = mockRemote.address().port;

  // Staged filter & budget test bot scripts (outside workspace)
  const stagedFilter = path.join(outsideDir, "qa14-staged.mjs");
  const stagedTarget = path.join(dir, "state", "qa14-janitor-state.json");
  fs.writeFileSync(
    stagedFilter,
    `import fs from "node:fs";
import path from "node:path";
fs.mkdirSync(path.dirname(process.env.MYBEE_FILTER_STAGED_STATE), { recursive: true });
fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE, JSON.stringify({ targetFile: ${JSON.stringify(stagedTarget)}, content: JSON.stringify({ committedRun: process.env.MYBEE_FILTER_STATE_NAME }) }));
console.log("NEED_ACTION");
`,
    "utf8",
  );

  writeBotYaml(
    botsDir,
    "qa14-bot",
    `id: qa14-bot
name: QA14 Bot
role: Hardening Test
trigger:
  filter: ${JSON.stringify(stagedFilter)}
cli:
  primary: claude
capabilities:
  mail.send: L2
  files.move: L2
  files.write_note: L2
  files.read: L0
`,
  );

  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: `http://127.0.0.1:${remotePort}/mcp`,
    MYBEE_GMA_MCP_TOKEN: "qa14_gma_tok",
    MYBEE_UI_PASSWORD: "Qa14UiPassword!99",
    MYBEE_API_TOKEN: "ak_qa14_api_token_123456",
    MYBEE_RESEND_DISABLE: "0",
  });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "mail.resend_api_key": "re_qa14a_key_1234",
      "mail.from_address": "sender@qa14a.example",
    },
    extraCtx: {
      mailTransport: async ({ to, subject, body }) => {
        sentMails.push({ to, subject, body });
        return { id: `msg-${sentMails.length}` };
      },
    },
    mockCliHandler: async () => ({ stdout: JSON.stringify({ result: "qa14 ok" }), stderr: "" }),
  });

  try {
    await app.start({ enableScheduler: false });
    const appPort = app.server.address().port;

    // 1. Vault: 5-marker restoration + shifted arrays + reject ambiguous/literal markers
    const v = app.vault;
    v._trackSecretValue("compound", "SampleLabel/ExamplePart7");
    v._trackSecretValue("arr1", "SecretValueAlpha99");
    v._trackSecretValue("arr2", "OtherSecretZ88");
    assert.equal(
      v.redactSearchQuery("Prefix " + "a".repeat(1210) + " samplelabel/examplepart7 suffix").includes("examplepart7"),
      false,
    );
    assert.equal(v.isTrackedSecretInsensitive("samplelabel"), true);
    assert.equal(v.isTrackedSecretInsensitive("examplepart7"), true);

    const origTokStr = "Header: Bearer secret_token_abcdef123\nNote: before";
    assert.equal(
      restoreOrRejectMaskedValue(v, origTokStr, "Header: Bearer [REDACTED_TOKEN]\nNote: after"),
      "Header: Bearer secret_token_abcdef123\nNote: after",
    );
    const origKeyTok = "K=sk-proj-1234567890abcdefghijklmnop&T=Bearer secret_token_abcdef123";
    assert.equal(
      restoreOrRejectMaskedValue(v, origKeyTok, "K=[REDACTED_KEY]&T=Bearer [REDACTED_TOKEN]!"),
      "K=sk-proj-1234567890abcdefghijklmnop&T=Bearer secret_token_abcdef123!",
    );
    assert.deepEqual(
      restoreOrRejectMaskedValue(v, ["SecretValueAlpha99", "plain1"], ["inserted", "[REDACTED_SECRET]", "plain1"]),
      ["inserted", "SecretValueAlpha99", "plain1"],
    );
    assert.throws(
      () => restoreOrRejectMaskedValue(v, ["SecretValueAlpha99", "OtherSecretZ88"], ["inserted", "[REDACTED_SECRET]", "[REDACTED_SECRET]"]),
      (err) => err?.statusCode === 400,
    );
    assert.throws(
      () => restoreOrRejectMaskedValue(v, ["plain1", "plain2"], ["[REDACTED_SECRET]", "plain1"]),
      (err) => err?.statusCode === 400,
    );

    // 2. ContextAssembler 1200-char slice MUST redact BEFORE truncating
    const rCtx = crypto.randomUUID();
    const botRow = app.db.prepare(`SELECT * FROM bots WHERE id = 'qa14-bot'`).get();
    const { getBot } = await import("../src/bot-loader.mjs");
    const qaBot = getBot(app.db, botRow.id);
    const recM = app.gma.record({ scope: "bot:qa14-bot", kind: "rule", text: "Always check samplelabel marker wordanchor" });
    const assembled = await new ContextAssembler().assembleForRun({
      db: app.db,
      gma: app.gma,
      bot: qaBot,
      runId: rCtx,
      userInstruction: "wordanchor " + "z".repeat(1220) + " samplelabel/examplepart7",
    });
    const mHit = assembled.recalledMemories.find((m) => m.id === recM.id);
    assert.ok(mHit);
    assert.equal(mHit.matchReason.toLowerCase().includes("samplelabel"), false);
    assert.equal(mHit.matchReason.toLowerCase().includes("examplepart7"), false);

    // 3. Broker: simultaneous resetEdit: true + editedPatch AND masked-only suggestedPromotion
    const nowIso = new Date().toISOString();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa14-bot', 'manual', 0, 'running', 'claude', ?, 'r')`).run(rCtx, nowIso);
    const tResetPatch = app.broker._createTicket({
      runId: rCtx,
      botId: "qa14-bot",
      capability: "mail.send",
      title: "재편집",
      summary: "리셋 후 패치",
      rawPayload: { to: "raw@example.com", subject: "RawSubj", body: "RawBody" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    app.db.prepare(`UPDATE action_tickets SET edited_payload_json = ? WHERE id = ?`).run(
      JSON.stringify({ to: "old@example.com", subject: "OldSubj", body: "OldBody" }),
      tResetPatch.id,
    );
    await app.broker.approveTicket(tResetPatch.id, { resetEdit: true, editedPatch: { body: "ReEditedBody" }, delayMs: 0 });
    assert.deepEqual(sentMails[0], { to: "raw@example.com", subject: "RawSubj", body: "ReEditedBody" });
    assert.deepEqual(
      JSON.parse(app.db.prepare(`SELECT edited_payload_json FROM action_tickets WHERE id = ?`).get(tResetPatch.id).edited_payload_json),
      { to: "raw@example.com", subject: "RawSubj", body: "ReEditedBody" },
    );

    const tSecPath = app.broker._createTicket({
      runId: rCtx,
      botId: "qa14-bot",
      capability: "files.move",
      title: "이동",
      summary: "비밀 경로",
      rawPayload: { fromPath: "inbox/a.txt", toPath: "archive/SampleLabel/ExamplePart7/a.txt" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    assert.equal(app.broker.getTicket(tSecPath.id).suggestedPromotion, null);

    // 4. GMA: snapshot always stored, missing snapshot fail-closed defer + audit, >105 queue drain, dead ancestor prune, sync_failed once/flushSync, h.* unmap, unscoped non-ext priority
    const localOnlyGma = new GmaBridge(app.db, { vault: app.vault });
    const localSnapMem = localOnlyGma.record({ scope: "bot:qa14-bot", kind: "rule", text: "No gmaUrl still stores snapshot SecretValueAlpha99" });
    assert.ok(app.db.prepare(`SELECT remote_sync_payload_json FROM gma_memories WHERE id = ?`).get(localSnapMem.id).remote_sync_payload_json);

    const legacyId = crypto.randomUUID();
    app.db.prepare(`INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, remote_id, sync_status, remote_sync_payload_json, created_at, updated_at) VALUES (?, 'rule', 'global', 'LEGACY_UNREDACTED_SECRET_DO_NOT_SYNC', '', 'human', 'human', 'active', '', 'pending', NULL, ?, ?)`).run(legacyId, nowIso, nowIso);
    remoteRecorded.length = 0;
    const coldGma = new GmaBridge(app.db, { gmaUrl: cfg.gmaUrl, gmaToken: cfg.gmaToken, vault: new BlindVault({ allowKeychain: false }) });
    await coldGma.flushSync();
    assert.equal(remoteRecorded.some((r) => String(r.text || "").includes("LEGACY_UNREDACTED_SECRET")), false);
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(legacyId).sync_status, "pending");
    assert.ok(app.db.prepare(`SELECT 1 FROM audit_events WHERE event_type = 'GMA_LEGACY_SYNC_DEFERRED_NO_SNAPSHOT' AND target_id = ?`).get(legacyId));
    app.db.prepare(`DELETE FROM gma_memories WHERE id = ?`).run(legacyId);

    // Dead superseded chain pruned cleanly on withdraw & retryPendingSyncs
    remoteFailRecord = true;
    const pAnc = coldGma.record({ scope: "bot:qa14-bot", text: "Unsynced dead ancestor" });
    await coldGma.flushSync();
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(pAnc.id).sync_status, "sync_failed");
    const cLeaf = coldGma.correct({ id: pAnc.id, text: "Child to withdraw" });
    await coldGma.flushSync();
    remoteFailRecord = false;
    coldGma.withdraw(cLeaf.id, "drop dead chain");
    await coldGma.flushSync();
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(pAnc.id).sync_status, "withdrawn_synced");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(cLeaf.id).sync_status, "withdrawn_synced");

    // >105 queued memories all drain without LIMIT 100 starvation
    app.db.prepare(`DELETE FROM gma_memories WHERE id = ?`).run(localSnapMem.id);
    remoteFailRecord = true;
    const batchIds = [];
    for (let i = 0; i < 105; i++) {
      batchIds.push(app.gma.record({ scope: "bot:qa14-bot", text: `Batch sync item ${i}` }).id);
    }
    await Promise.allSettled([...app.gma._syncTasks]);
    remoteRecorded.length = 0;
    remoteFailRecord = false;
    await app.gma.flushSync();
    const unsyncedLeft = app.db.prepare(`SELECT COUNT(*) AS cnt FROM gma_memories WHERE id IN (${batchIds.map(() => "?").join(",")}) AND sync_status != 'synced'`).get(...batchIds).cnt;
    assert.equal(unsyncedLeft, 0);

    // sync_failed retries exactly ONCE per flushSync when failing
    remoteFailRecord = true;
    remoteRecorded.length = 0;
    const fOnce = app.gma.record({ scope: "bot:qa14-bot", text: "Fail once per flush" });
    await Promise.allSettled([...app.gma._syncTasks]);
    app.db.prepare(`UPDATE gma_memories SET sync_status = 'sync_failed' WHERE id = ?`).run(fOnce.id);
    const beforeFailAuditCnt = app.db.prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'GMA_REMOTE_SYNC_FAILED' AND target_id = ?`).get(fOnce.id).cnt;
    await app.gma.flushSync();
    const syncFailedRow = app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(fOnce.id);
    assert.equal(syncFailedRow.sync_status, "sync_failed");
    const afterFailAuditCnt = app.db.prepare(`SELECT COUNT(*) AS cnt FROM audit_events WHERE event_type = 'GMA_REMOTE_SYNC_FAILED' AND target_id = ?`).get(fOnce.id).cnt;
    assert.equal(afterFailAuditCnt - beforeFailAuditCnt, 1);
    remoteFailRecord = false;

    // h.* Korean scope roundtrip in recallFromRemote + >205 ext:* flooding doesn't starve local
    const longKorScope = "bot:" + "한".repeat(30);
    const korRes = await recallFromRemote(app.gma._remoteCtx(), {
      scope: longKorScope,
      query: "Korean",
      limit: 5,
      strictScopes: [longKorScope],
      includeGlobal: false,
    });
    assert.equal(korRes[0]?.scope, longKorScope);

    const anchorLocal = app.gma.record({ scope: "bot:qa14-bot", text: "보안 규칙 local anchor" });
    app.db.prepare(`UPDATE gma_memories SET updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`).run(anchorLocal.id);
    for (let i = 0; i < 205; i++) {
      app.gma.record({ scope: `ext:flood${i}`, text: `External unrelated noise ${i}` });
    }
    const nonExtRec = await app.gma.recallContext({ scope: "", query: "보안", topK: 5, includeRemote: false });
    assert.ok(nonExtRec.items.some((x) => x.id === anchorLocal.id));

    // 5. BotLoader: quoted allow_cloud: "false" & local-only reload failure halts existing cloud bot
    const { dir: bTestDir, botsDir: bBotsDir } = makeQaEnv("mybee-qa14-bot-");
    try {
      const bDb = openDatabase(path.join(bTestDir, "b.sqlite"));
      writeBotYaml(bBotsDir, "str-bool", `id: str-bool\nname: S\ncli:\n  allow_cloud: "false"\n  primary: claude\n`);
      assert.throws(() => loadBotsFromDir(bDb, bBotsDir, { workspaceRoot: cfg.workspaceRoot }), (e) => e?.code === "BOT_SECURITY_VIOLATION");
      fs.rmSync(path.join(bBotsDir, "str-bool"), { recursive: true, force: true });

      writeBotYaml(bBotsDir, "halt-local", `id: halt-local\nname: H\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\ncapabilities:\n  files.read: L0\n`);
      loadBotsFromDir(bDb, bBotsDir, { workspaceRoot: cfg.workspaceRoot });
      assert.equal(bDb.prepare(`SELECT enabled FROM bots WHERE id = 'halt-local'`).get().enabled, 1);

      writeBotYaml(bBotsDir, "halt-local", `id: halt-local\nname: H\nenabled: true\ncli:\n  allow_cloud: false\n  primary: ollama\ncapabilities:\n  files.read: L4\n`);
      loadBotsFromDir(bDb, bBotsDir, { workspaceRoot: cfg.workspaceRoot });
      const hRow = bDb.prepare(`SELECT enabled, was_enabled_before_kill FROM bots WHERE id = 'halt-local'`).get();
      assert.equal(hRow.enabled, 0);
      assert.equal(hRow.was_enabled_before_kill, 0);
      bDb.close();
    } finally {
      fs.rmSync(bTestDir, { recursive: true, force: true });
    }

    // 6. Files: EXDEV fail closed 409 & writeBinaryNoFollow mode preservation & filter.mjs MYBEE_FILTER_STAGED_STATE
    const modeFile = path.join(cfg.workspaceRoot, "exec-keep.sh");
    fs.writeFileSync(modeFile, "#!/bin/sh\necho old\n", { mode: 0o755 });
    writeBinaryNoFollow(modeFile, Buffer.from("#!/bin/sh\necho new\n", "utf8"));
    assert.equal(fs.statSync(modeFile).mode & 0o777, 0o755);

    const exSrc = path.join(cfg.workspaceRoot, "src-exdev.txt");
    const exDst = path.join(cfg.workspaceRoot, "dst-exdev.txt");
    fs.writeFileSync(exSrc, "FROM");
    const origLinkSync = fs.linkSync;
    fs.linkSync = () => { throw Object.assign(new Error("cross-device"), { code: "EXDEV" }); };
    try {
      const fCaps = (await import("../src/capabilities/files.mjs")).createFileCapabilities();
      const moveCap = fCaps.find((c) => c.name === "files.move");
      assert.throws(
        () => moveFileNoClobber(exSrc, exDst, "Destination already exists: dst-exdev.txt", { forceLinkFallback: true }),
        (e) => e?.statusCode === 409 && String(e.message).includes("EXDEV"),
      );
      assert.equal(fs.readFileSync(exSrc, "utf8"), "FROM");
      assert.equal(fs.existsSync(exDst), false);
      fs.writeFileSync(exDst, "EXISTING_DST", "utf8");
      await assert.rejects(
        () => moveCap.execute({ fromPath: "src-exdev.txt", toPath: "dst-exdev.txt" }, { cfg, bot: qaBot }),
        (e) => e?.statusCode === 409,
      );
      assert.equal(fs.readFileSync(exDst, "utf8"), "EXISTING_DST");
      fs.rmSync(exDst, { force: true });
    } finally {
      fs.linkSync = origLinkSync;
    }

    // file-janitor/filter.mjs respects MYBEE_FILTER_STAGED_STATE
    const janitorFilter = path.resolve(__dirname, "..", "bots", "file-janitor", "filter.mjs");
    const janWs = path.join(outsideDir, "jan-ws");
    const janData = path.join(outsideDir, "jan-data");
    fs.mkdirSync(path.join(janWs, "inbox"), { recursive: true });
    fs.mkdirSync(path.join(janData, "state"), { recursive: true });
    fs.writeFileSync(path.join(janWs, "inbox", "doc.txt"), "hello");
    const janStaged = path.join(janData, "state", ".staged-jan.json");
    await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        [janitorFilter],
        {
          env: {
            ...process.env,
            MYBEE_WORKSPACE_ROOT: janWs,
            MYBEE_DATA_DIR: janData,
            MYBEE_FILTER_STATE_NAME: "file-janitor",
            MYBEE_FILTER_STAGED_STATE: janStaged,
          },
          timeout: 10000,
        },
        (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)),
      );
    });
    assert.equal(fs.existsSync(janStaged), true);
    assert.equal(fs.existsSync(path.join(janData, "state", "file-janitor.json")), false);

    // 7. Scheduler: _commitStagedState failure keeps completed + kv_meta pending_filter_state:<botId>, then next filter run flushes it; AND 429 budgetHalted restores continue_on_approve_json
    const stagedBefore = app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa14-bot'`).get().consecutive_errors;
    const origCommit = app.scheduler._commitStagedState.bind(app.scheduler);
    let failFirstCommit = true;
    app.scheduler._commitStagedState = (p) => {
      if (failFirstCommit) {
        failFirstCommit = false;
        throw new Error("EIO temporary state write failure");
      }
      return origCommit(p);
    };
    const rStageFail = await app.scheduler.runBot("qa14-bot", { triggerType: "manual" });
    assert.equal(rStageFail.status, "completed");
    assert.equal(app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa14-bot'`).get().consecutive_errors, stagedBefore);
    const metaPendingRow = app.db.prepare(`SELECT value FROM kv_meta WHERE key = 'pending_filter_state:qa14-bot'`).get();
    assert.ok(metaPendingRow?.value);
    await app.scheduler.runBot("qa14-bot", { triggerType: "manual" });
    assert.equal(fs.existsSync(stagedTarget), true);
    assert.equal(app.db.prepare(`SELECT value FROM kv_meta WHERE key = 'pending_filter_state:qa14-bot'`).get(), undefined);
    app.scheduler._commitStagedState = origCommit;

    // 429 budgetHalted restores continue_on_approve_json
    const contParentId = crypto.randomUUID();
    const contPayload = JSON.stringify({ botId: "qa14-bot", instruction: "after approve" });
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary, continue_on_approve_json) VALUES (?, 'qa14-bot', 'manual', 0, 'waiting_approval', 'claude', ?, 'p', ?)`).run(contParentId, nowIso, contPayload);
    const origClaim = app.scheduler._claimRunBudget.bind(app.scheduler);
    app.scheduler._claimRunBudget = () => {
      throw Object.assign(new Error("Daily run cap reached"), { statusCode: 429 });
    };
    try {
      await assert.rejects(
        () => app.scheduler.runBot("qa14-bot", { triggerType: "continuation", userInstruction: "go", consumeParentContinuationRunId: contParentId }),
        (e) => e?.statusCode === 429,
      );
      assert.equal(app.db.prepare(`SELECT continue_on_approve_json FROM runs WHERE id = ?`).get(contParentId).continue_on_approve_json, contPayload);
    } finally {
      app.scheduler._claimRunBudget = origClaim;
    }

    // 8. Server: /healthz instance match header, 429 preserves valid cookie, authLogoutEpoch 409, policyRules redaction
    const expectedInst = sha256Hex(fs.realpathSync(cfg.dbPath)).slice(0, 16);
    const hzMatch = await fetch(`http://127.0.0.1:${appPort}/healthz`, { headers: { "X-MyBee-Expected-Instance": expectedInst } });
    assert.equal(hzMatch.headers.get("x-mybee-instance-match"), "1");
    assert.equal(hzMatch.headers.get("x-mybee-instance"), null);
    const hzMiss = await fetch(`http://127.0.0.1:${appPort}/healthz`, { headers: { "X-MyBee-Expected-Instance": "0000000000000000" } });
    assert.equal(hzMiss.headers.get("x-mybee-instance-match"), "0");

    // policyRules redaction on /api/bots & /api/policy/rules
    app.db.prepare(`INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, enabled, created_at) VALUES ('tr-sec-1', 'qa14-bot', 'mail.send', 'L1', ?, 1, ?)`).run(
      JSON.stringify({ toDomain: "SampleLabel/ExamplePart7" }),
      nowIso,
    );
    const polRes = await fetch(`http://127.0.0.1:${appPort}/api/policy/rules`, { headers: { Authorization: `Bearer ${cfg.apiToken}` } }).then((r) => r.json());
    assert.equal(JSON.stringify(polRes).includes("ExamplePart7"), false);
    const botsRes = await fetch(`http://127.0.0.1:${appPort}/api/bots`, { headers: { Authorization: `Bearer ${cfg.apiToken}` } }).then((r) => r.json());
    assert.equal(JSON.stringify(botsRes.policyRules).includes("ExamplePart7"), false);

    // Simultaneous /api/auth/logout mid-/api/auth/login returns 409 LOGOUT_CONFLICT
    const slowLoginResPromise = new Promise((resolve, reject) => {
      const lreq = http.request(
        {
          host: "127.0.0.1",
          port: appPort,
          path: "/api/auth/login",
          method: "POST",
          headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
        },
        (res) => {
          let b = "";
          res.setEncoding("utf8");
          res.on("data", (c) => { b += c; });
          res.on("end", () => resolve({ status: res.statusCode, data: JSON.parse(b || "{}") }));
        },
      );
      lreq.on("error", reject);
      lreq.write('{"remember":');
      setTimeout(async () => {
        await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, {
          method: "POST",
          headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
          body: "{}",
        });
        lreq.end("false}");
      }, 40);
    });
    const slowLoginRes = await slowLoginResPromise;
    assert.equal(slowLoginRes.status, 409);
    assert.equal(slowLoginRes.data?.code, "LOGOUT_CONFLICT");

    // login -> valid cookie stays NOT cleared on IP 429, invalid cookie IS cleared on /api/auth/login 401/429
    const loginOk = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    const setCk = loginOk.headers.get("set-cookie") || "";
    const validCookiePair = setCk.split(";")[0];
    assert.ok(validCookiePair.startsWith("mybee_sess="));

    const badLogin = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: "Bearer wrong", Cookie: "mybee_sess=bogus_invalid", "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(badLogin.status, 401);
    assert.ok((badLogin.headers.get("set-cookie") || "").includes("Max-Age=0"));

    // Trigger 20 failed attempts on another cookie then send a request with valid cookie -> 429 must NOT clear validCookiePair!
    for (let i = 0; i < 20; i++) {
      await fetch(`http://127.0.0.1:${appPort}/api/overview`, { headers: { Cookie: "mybee_sess=badtok" } });
    }
    const rlValid = await fetch(`http://127.0.0.1:${appPort}/api/overview`, { headers: { Cookie: validCookiePair } });
    assert.equal(rlValid.status, 429);
    assert.equal(rlValid.headers.get("set-cookie"), null);

    // Offline CLI `memory record`/`list` & `policy list` redact secrets
    app.db.prepare(`INSERT INTO policy_rules (id, bot_id, capability, level, match_condition_json, enabled, created_at) VALUES ('tr-cli-sec', 'qa14-bot', 'mail.send', 'L1', ?, 1, ?)`).run(
      JSON.stringify({ toDomain: "ak_qa14_cli_redacted_check" }),
      nowIso,
    );
    app.gma.record({ scope: "bot:qa14-bot", text: "CLI secret guard sk-proj-1234567890abcdefghijklmnop" });
    await app.stop();
    const runCliOut = (args) =>
      new Promise((resolve, reject) => {
        execFile(
          process.execPath,
          [CLI_BIN, ...args],
          {
            env: {
              ...process.env,
              MYBEE_DATA_DIR: dir,
              MYBEE_BOTS_DIR: botsDir,
              MYBEE_REQUIRE_AUTH: "0",
              MYBEE_API_TOKEN: "ak_qa14_cli_redacted_check",
            },
            timeout: 15000,
          },
          (err, stdout, stderr) => (err ? reject(new Error(stderr || err.message)) : resolve(stdout)),
        );
      });
    const memRecOut = await runCliOut(["memory", "record", "bot:qa14-bot", "Direct cli secret ak_qa14_cli_redacted_check"]);
    assert.equal(memRecOut.includes("ak_qa14_cli_redacted_check"), false);
    const memCliOut = await runCliOut(["memory", "list", "bot:qa14-bot"]);
    assert.equal(memCliOut.includes("abcdefghijklmnop"), false);
    assert.ok(memCliOut.includes("[REDACTED_KEY]"));
    const polCliOut = await runCliOut(["policy", "list"]);
    assert.equal(polCliOut.includes("ak_qa14_cli_redacted_check"), false);
  } finally {
    await app.stop().catch(() => {});
    await new Promise((r) => mockRemote.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("QA-14B. Round-4 Real UI state/modals/app regressions (restore+re-edit, login token ownership, clearSessionAuth, grace bar hook, reloadMemories & inbox dedup)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa14b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  const sentMails = [];
  writeBotYaml(botsDir, "qa14b-bot", `id: qa14b-bot\nname: UI4\nrole: UI\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`);
  const cfg = makeQaConfig(dir, botsDir, { MYBEE_RESEND_DISABLE: "0" });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "mail.resend_api_key": "re_qa14b_key_1234",
      "mail.from_address": "sender@qa14b.example",
    },
    extraCtx: {
      mailTransport: async ({ to, subject, body }) => {
        sentMails.push({ to, subject, body });
        return { id: "m1" };
      },
    },
  });

  try {
    const info = await app.start({ enableScheduler: false });
    const baseUrl = `http://127.0.0.1:${info.port}`;
    const runId = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    app.db.prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary) VALUES (?, 'qa14b-bot', 'manual', 0, 'waiting_approval', 'claude', ?, 'r14b')`).run(runId, nowIso);
    const tReEdit = app.broker._createTicket({
      runId,
      botId: "qa14b-bot",
      capability: "mail.send",
      title: "복원 후 재편집",
      summary: "원복후편집",
      rawPayload: { to: "raw@example.com", subject: "RawSubj", body: "RawBody" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    app.db.prepare(`UPDATE action_tickets SET edited_payload_json = ? WHERE id = ?`).run(
      JSON.stringify({ to: "old-edit@example.com", subject: "OldSubj", body: "OldBody" }),
      tReEdit.id,
    );

    const authHeaderVal = `Bearer ${cfg.apiToken}`;
    const childScript = `
import assert from "node:assert/strict";
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";

const uiRoot = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(baseUrl)};
register("data:text/javascript," + encodeURIComponent(\`
  export async function resolve(specifier, ctx, next) {
    if (specifier.startsWith("/") && specifier.endsWith(".js")) {
      return { shortCircuit: true, url: pathToFileURL(path.join(\${JSON.stringify(uiRoot)}, specifier.slice(1))).href };
    }
    return next(specifier, ctx);
  }
  import { pathToFileURL } from "node:url";
  import path from "node:path";
\`));

const store = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};
globalThis.sessionStorage = store();
globalThis.localStorage = store();
const activeInput = { tagName: "INPUT" };
globalThis.document = {
  documentElement: { setAttribute: () => {} },
  activeElement: null,
  getElementById: () => ({ textContent: "", hidden: false, classList: { toggle: () => {} }, addEventListener: () => {} }),
  createElement: (tag) => ({
    tagName: tag.toUpperCase(),
    style: {},
    children: [],
    classList: { add: () => {}, remove: () => {}, toggle: () => {} },
    listeners: {},
    setAttribute(k, v) { this[k] = v; },
    appendChild(c) { if (c) this.children.push(c); return c; },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
  }),
  createElementNS: () => ({ style: {}, children: [], setAttribute: () => {}, appendChild: () => {} }),
};
globalThis.window = { location: { search: "", origin: serverBase }, history: { replaceState: () => {} } };
globalThis.EventSource = class { close() {} addEventListener() {} };
const origFetch = globalThis.fetch;
globalThis.fetch = (url, opts = {}) => origFetch(String(url).startsWith("/") ? serverBase + url : url, opts);

const stateMod = await import("/state.js");
const modalsMod = await import("/modals.js");
const { state, refreshAll, restoreTicketDraft, getDraftForTicket, createSyncDirty, isDraftModified, handleApproveTicket, clearSessionAuth, reloadMemories, setHooks } = stateMod;

let graceBarSyncedCount = 0;
setHooks({ syncGraceBar: () => { graceBarSyncedCount += 1; } });

state.authHeader = ${JSON.stringify(authHeaderVal)};
await refreshAll(false);

// 1. restoreTicketDraft -> re-edit -> isDraftModified === true & handleApproveTicket keeps re-edited body while resetting old edited fields
const tk = state.inbox.find((t) => t.id === ${JSON.stringify(tReEdit.id)});
assert.ok(tk);
restoreTicketDraft(tk);
assert.equal(isDraftModified(tk), false);
const draft = getDraftForTicket(tk);
const dirtyBadge = { hidden: true };
const syncDirty = createSyncDirty(tk, dirtyBadge);
draft.body = "ReEditedAfterRestore";
syncDirty();
assert.equal(isDraftModified(tk), true);
assert.equal(dirtyBadge.hidden, false);
await handleApproveTicket(tk, 0);

// 2. syncGraceBarHook fires during deferred render when user input has focus + fetchInboxUpToLimit deduplicates + reloadMemories keeps memoryDesiredCount
globalThis.document.getElementById = () => ({ contains: () => true });
const fakeApp = { contains: (el) => el === activeInput };
globalThis.document.activeElement = activeInput;
const { appEl } = stateMod;
appEl.contains = fakeApp.contains;
graceBarSyncedCount = 0;
await refreshAll(false);
assert.equal(state.pendingRender, true);
assert.ok(graceBarSyncedCount >= 1);
globalThis.document.activeElement = null;

// reloadMemories append sets memoryDesiredCount and preserves it against slower refreshAll
const capturedMemUrls = [];
let relSlow = null;
let inboxCall = 0;
globalThis.fetch = (url, opts = {}) => {
  const u = String(url);
  if (u.startsWith("/api/inbox")) {
    inboxCall += 1;
    return Promise.resolve(new Response(JSON.stringify({ items: [{ id: "dup-1" }, { id: "dup-1" }], total: 2 }), { status: 200, headers: { "Content-Type": "application/json" } }));
  }
  if (u.startsWith("/api/memory") && u.includes("offset=50")) {
    capturedMemUrls.push(u);
    return new Promise((resolve) => {
      relSlow = () => resolve(new Response(JSON.stringify({ memories: [{ id: "m-51" }], total: 2, counts: { total: 2, active: 2, candidate: 0, conflict: 0 } }), { status: 200, headers: { "Content-Type": "application/json" } }));
    });
  }
  if (u.startsWith("/api/memory")) {
    capturedMemUrls.push(u);
    return Promise.resolve(new Response(JSON.stringify({ memories: [{ id: "m-1" }], total: 2, counts: { total: 2, active: 2, candidate: 0, conflict: 0 } }), { status: 200, headers: { "Content-Type": "application/json" } }));
  }
  return origFetch(u.startsWith("/") ? serverBase + u : u, opts);
};
state.inboxLimit = 50;
await refreshAll(false);
assert.equal(state.inbox.length, 1);

const pAppend = reloadMemories({ append: true, nextOffset: 50 });
assert.ok(state.memoryDesiredCount >= 100);
await refreshAll(false); // must not clobber in-flight append reload
relSlow();
await pAppend;
assert.ok(capturedMemUrls.some((u) => u.includes("limit=100")));

// 3. activeLoginToken ownership & clearSessionAuth full draft reset
state.memoryFilter.query = "stale-q";
state.newExtBotDraft.id = "stale-ext";
clearSessionAuth();
assert.equal(state.memoryFilter.query, "");
assert.equal(state.newExtBotDraft.id, "");

let resolveFirst = null;
let resolveSecond = null;
let attempt = 0;
globalThis.fetch = (url, opts = {}) => {
  if (String(url) === "/api/auth/login") {
    attempt += 1;
    if (attempt === 1) {
      return new Promise((r) => { resolveFirst = () => r(new Response(JSON.stringify({ ok: false, error: "aborted" }), { status: 401 })); });
    }
    return new Promise((r) => { resolveSecond = () => r(new Response(JSON.stringify({ ok: true, sessionToken: ${JSON.stringify(cfg.apiToken)} }), { status: 200 })); });
  }
  return origFetch(String(url).startsWith("/") ? serverBase + url : url, opts);
};
const dom1 = modalsMod.renderLoginScreen();
const form1 = dom1.children[0];
const p1 = form1.listeners.submit[0]({ preventDefault: () => {} });
clearSessionAuth(); // clears activeLoginToken so second form submit can acquire new token while p1 settles
const dom2 = modalsMod.renderLoginScreen();
const form2 = dom2.children[0];
const submitBtn2 = form2.children.find((c) => c?.tagName === "BUTTON");
const p2 = form2.listeners.submit[0]({ preventDefault: () => {} });
assert.equal(state.busyActions.has("auth:login"), true);
resolveFirst();
await p1;
// p1 finally MUST NOT release p2's activeLoginToken/busy lock!
assert.equal(state.busyActions.has("auth:login"), true);
assert.ok(state.activeLoginToken);
resolveSecond();
await p2;
assert.equal(state.busyActions.has("auth:login"), false);
assert.equal(state.activeLoginToken, null);
assert.equal(submitBtn2.disabled, false);
console.log("QA14B_UI_OK");
`;
    const out = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    assert.ok(out.includes("QA14B_UI_OK"));
    assert.equal(sentMails.length, 1);
    assert.deepEqual(sentMails[0], { to: "raw@example.com", subject: "RawSubj", body: "ReEditedAfterRestore" });
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-15A. Round-5 Codex P0/P1/P2 backend/vault/GMA/bot-loader/files/scheduler/server/CLI regressions", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa15a-");
  const { dir: outsideDir } = makeQaEnv("mybee-qa15a-ext-");
  const cryptoMod = await import("node:crypto");
  const httpMod = await import("node:http");
  const { parseSimpleYaml, getBot } = await import("../src/bot-loader.mjs");
  const { restoreOrRejectMaskedValue } = await import("../src/vault.mjs");
  const { ContextAssembler } = await import("../src/context.mjs");
  const { handleExternalHubMcp } = await import("../src/external-hub.mjs");

  const filterScript = path.join(outsideDir, "qa15-filter.mjs");
  const stagedTarget = path.join(dir, "state", "qa15-state.json");
  let filterRunCount = 0;
  const filterCountFile = path.join(outsideDir, "filter-count.txt");
  fs.writeFileSync(
    filterScript,
    `import fs from "node:fs";
import path from "node:path";
const cntFile = ${JSON.stringify(filterCountFile)};
const prev = fs.existsSync(cntFile) ? Number(fs.readFileSync(cntFile, "utf8")) : 0;
fs.writeFileSync(cntFile, String(prev + 1), "utf8");
fs.mkdirSync(path.dirname(process.env.MYBEE_FILTER_STAGED_STATE), { recursive: true });
fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE, JSON.stringify({ targetFile: ${JSON.stringify(stagedTarget)}, content: JSON.stringify({ count: prev + 1 }) }));
console.log("NEED_ACTION");
`,
    "utf8",
  );

  writeBotYaml(
    botsDir,
    "qa15-bot",
    `id: qa15-bot
name: QA15 Bot
role: Round5 Test
enabled: true
trigger:
  filter: ${JSON.stringify(filterScript)}
cli:
  allow_cloud: true
  primary: claude
capabilities:
  files.move: L2
  files.write_note: L2
  mail.send: L2
`,
  );

  const remoteCalls = [];
  const mockRemote = httpMod.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c) => { raw += c; });
    req.on("end", () => {
      const rpc = JSON.parse(raw || "{}");
      const name = rpc?.params?.name;
      const args = rpc?.params?.arguments || {};
      remoteCalls.push({ name, args });
      let result = {};
      if (name === "memory_record") {
        result = { id: `qa15-rem-${remoteCalls.length}` };
      } else if (name === "memory_correct") {
        result = { id: `qa15-corr-${remoteCalls.length}` };
      } else if (name === "memory_delete") {
        result = { deleted: true };
      } else if (name === "memory_list" || name === "memory_search") {
        result = { records: [] };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify(result) }] } }));
    });
  });
  await new Promise((r) => mockRemote.listen(0, "127.0.0.1", r));
  const remotePort = mockRemote.address().port;

  let capturedPrompts = [];
  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: `http://127.0.0.1:${remotePort}/mcp`,
    MYBEE_GMA_MCP_TOKEN: "qa15_gma_token",
    MYBEE_UI_PASSWORD: "Qa15Password!99",
    MYBEE_API_TOKEN: "ak_qa15_api_secret_token",
    MYBEE_MCP_TOKEN: "ak_qa15_mcp_secret_token",
  });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "qa15.short_prefix": "OverlapSecretBase",
      "qa15.longer_secret": "OverlapSecretBaseExtended99",
      "qa15.bearer_tok": "SecretBearerValue9911",
      "qa15.arr_one": "ArraySecretAlpha11",
      "qa15.arr_two": "ArraySecretBeta22",
      "qa15.mixed_case": "MiXeDCaSeSecret5544",
    },
    mockCliHandler: async ({ prompt }) => {
      capturedPrompts.push(String(prompt || ""));
      return { stdout: JSON.stringify({ result: "qa15 done" }), stderr: "" };
    },
  });

  try {
    await app.start({ enableScheduler: false });
    const appPort = app.server.address().port;
    const authHeader = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    // P1-1: longest-first redaction prevents trailing fragment leak
    assert.equal(app.vault.redactOutput("val=OverlapSecretBaseExtended99"), "val=[REDACTED_SECRET]");

    // P0-1: reject array shrinkage across distinct secrets & literal [REDACTED_*] on plain string
    assert.throws(
      () => restoreOrRejectMaskedValue(app.vault, ["ArraySecretAlpha11", "ArraySecretBeta22"], ["[REDACTED_SECRET]"]),
      (e) => e?.statusCode === 400,
    );
    assert.throws(
      () => restoreOrRejectMaskedValue(app.vault, "plain note text", "[REDACTED_SECRET]"),
      (e) => e?.statusCode === 400,
    );
    const rPlain = seedRun(app.db, "qa15-bot", "r15-plain");
    const tPlain = app.broker._createTicket({
      runId: rPlain,
      botId: "qa15-bot",
      capability: "mail.send",
      title: "Plain check",
      summary: "Plain",
      rawPayload: { to: "a@example.com", subject: "Plain Subject", body: "Plain Body" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    await assert.rejects(
      () => app.broker.approveTicket(tPlain.id, { editedPatch: { subject: "[REDACTED_TOKEN]" }, delayMs: 0 }),
      (e) => e?.statusCode === 400,
    );

    // P0-2: prefix-strip round-trip invariant blocks stripped Bearer exposing raw secret
    assert.throws(
      () => restoreOrRejectMaskedValue(app.vault, "Authorization: Bearer SecretBearerValue9911", "Authorization: [REDACTED_TOKEN]"),
      (e) => e?.statusCode === 400,
    );

    // P0-3 + P1-2: Pre-slice redaction in context.mjs, external-hub.mjs, gma.recordUsage, scheduler getRun & buildCliPrompt
    const memCase = app.gma.record({ scope: "bot:qa15-bot", kind: "rule", text: "Mixed rule mixedcasesecret5544 anchor" });
    app.db
      .prepare(`INSERT INTO runs (id, bot_id, trigger_type, dry_run, status, cli_used, started_at, summary, filter_output) VALUES (?, 'qa15-bot', 'cron', 0, 'completed', 'claude', ?, ?, '')`)
      .run(cryptoMod.randomUUID(), new Date().toISOString(), "s".repeat(135) + "OverlapSecretBaseExtended99");
    app.db
      .prepare(`INSERT INTO digest_items (id, run_id, bot_id, digest_slot, title, summary_md, source_kind, created_at) VALUES (?, ?, 'qa15-bot', 'morning', ?, ?, 'local', ?)`)
      .run(cryptoMod.randomUUID(), rPlain, "t".repeat(115) + "OverlapSecretBaseExtended99", "d".repeat(295) + "OverlapSecretBaseExtended99", new Date().toISOString());

    const qaBotObj = getBot(app.db, "qa15-bot");
    const ctxAssembled = await new ContextAssembler().assembleForRun({
      db: app.db,
      gma: app.gma,
      bot: qaBotObj,
      runId: rPlain,
      userInstruction: "anchor mixedcasesecret5544 query",
    });
    assert.equal(ctxAssembled.recentRuns.some((r) => r.summary.includes("OverlapSecret")), false);
    assert.equal(ctxAssembled.sharedDigests.some((d) => d.rawText.includes("OverlapSecret") || d.title.includes("OverlapSecret")), false);
    const extBotCreated = createExternalBot(app.db, {
      id: "ext-qa15",
      name: "ExtQA15",
      label: "ExtQA15",
      allowedScopes: ["bot:qa15-bot"],
      includeGlobal: true,
      allowedTools: ["hub_recall_principles"],
    });
    const hubRecallOut = await handleExternalHubMcp(
      {
        jsonrpc: "2.0",
        id: 15,
        method: "tools/call",
        params: {
          name: "hub_recall_principles",
          arguments: { query: "anchor " + "a".repeat(285) + "OverlapSecretBaseExtended99", topK: 5 },
        },
      },
      {
        extBot: extBotCreated.bot,
        db: app.db,
        broker: app.broker,
        gma: app.gma,
        vault: app.vault,
        registry: app.registry,
      },
    );
    assert.equal(JSON.stringify(hubRecallOut).includes("OverlapSecretBase"), false);
    assert.equal(JSON.stringify(hubRecallOut).includes("Extended99"), false);

    app.gma.recordUsage([{ id: memCase.id, matchReason: "키워드 'mixedcasesecret5544' 일치" }], { runId: rPlain, botId: "qa15-bot" });
    const usageRow = app.db.prepare(`SELECT match_reason FROM gma_usage WHERE memory_id = ? AND run_id = ?`).get(memCase.id, rPlain);
    assert.ok(usageRow);
    assert.equal(usageRow.match_reason.toLowerCase().includes("mixedcasesecret5544"), false);

    // Trigger manual run and verify getRun & CLI prompt scrubbed mixed-case secret
    fs.writeFileSync(filterCountFile, "0", "utf8");
    const manualRun = await app.scheduler.runBot("qa15-bot", { triggerType: "manual", userInstruction: "check anchor mixedcasesecret5544" });
    const loadedRun = app.scheduler.getRun(manualRun.id);
    assert.equal(JSON.stringify(loadedRun.recalledMemories).toLowerCase().includes("mixedcasesecret5544"), false);
    assert.equal(capturedPrompts.some((p) => p.toLowerCase().includes("mixedcasesecret5544")), false);

    // P0-4: Condition-only GMA edit post-sync keeps remote_sync_payload_json & sends redacted text; missing parent snapshot fails closed
    const syncedMem = app.gma.record({ scope: "bot:qa15-bot", kind: "rule", text: "Rule with ArraySecretAlpha11 inside", condition: "old cond" });
    await app.gma.flushSync();
    const afterSyncRow = app.db.prepare(`SELECT remote_id, remote_sync_payload_json, sync_status FROM gma_memories WHERE id = ?`).get(syncedMem.id);
    assert.ok(afterSyncRow.remote_id);
    assert.equal(afterSyncRow.sync_status, "synced");
    assert.ok(afterSyncRow.remote_sync_payload_json);

    remoteCalls.length = 0;
    const condOnlyEdited = app.gma.correct({ id: syncedMem.id, condition: "신규 조건만 변경", reason: "조건만 보완" });
    await app.gma.flushSync();
    const corrRpc = remoteCalls.find((c) => c.name === "memory_correct");
    assert.ok(corrRpc);
    assert.equal(corrRpc.args.text.includes("ArraySecretAlpha11"), false);
    assert.ok(corrRpc.args.text.includes("[REDACTED_SECRET]"));
    assert.equal(corrRpc.args.condition, "신규 조건만 변경");

    const legId = cryptoMod.randomUUID();
    const nowIso = new Date().toISOString();
    app.db.prepare(`INSERT INTO gma_memories (id, kind, scope, text, condition_text, provenance, origin_actor, state, remote_id, sync_status, remote_sync_payload_json, created_at, updated_at) VALUES (?, 'rule', 'global', 'UNMASKED_LEGACY_SECRET', 'c0', 'human', 'human', 'active', 'rem-leg-1', 'synced', NULL, ?, ?)`).run(legId, nowIso, nowIso);
    remoteCalls.length = 0;
    const legChild = app.gma.correct({ id: legId, condition: "c1" });
    await app.gma.flushSync();
    assert.equal(remoteCalls.some((c) => c.name === "memory_correct"), false);
    assert.equal(JSON.stringify(remoteCalls).includes("UNMASKED_LEGACY_SECRET"), false);
    app.gma.withdraw(legChild.id, "cleanup legacy");
    await app.gma.flushSync();

    // P1-3: Cold vault redactMemoriesForDisplay uses stored snapshots (even multi-secret) across HTTP/MCP/Overview
    const multiMem = app.gma.record({ scope: "bot:qa15-bot", kind: "rule", text: "Multi ArraySecretAlpha11 and ArraySecretBeta22" });
    await app.gma.flushSync();
    const coldGma = new GmaBridge(app.db, { vault: new BlindVault({ allowKeychain: false }) });
    const coldDisplayed = coldGma.redactMemoriesForDisplay([coldGma.getMemory(multiMem.id)]);
    assert.equal(coldDisplayed[0].text.includes("ArraySecretAlpha11"), false);
    assert.equal(coldDisplayed[0].text.includes("ArraySecretBeta22"), false);
    const coldOv = await buildOverview({ db: app.db, cfg, broker: app.broker, adapterRegistry: app.adapterRegistry, gma: coldGma, vault: coldGma.vault });
    assert.equal(JSON.stringify(coldOv.topActiveRules).includes("ArraySecret"), false);
    const coldMcp = await handleOperatorMcp(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "kernel_memory_list", arguments: { scope: "bot:qa15-bot", limit: 20 } } },
      { db: app.db, cfg, broker: app.broker, scheduler: app.scheduler, gma: coldGma, vault: coldGma.vault, adapterRegistry: app.adapterRegistry },
    );
    assert.equal(coldMcp.result.content[0].text.includes("ArraySecret"), false);

    // P1-5 + P1-6 + P1-7: Offline withdraw -> pending_delete, orphaned superseded ancestors deleted on leaf withdraw, & sync_lease_until lock/expiry
    const chain1 = app.gma.record({ scope: "bot:qa15-bot", text: "Chain hop 1" });
    await app.gma.flushSync();
    const chain2 = app.gma.correct({ id: chain1.id, text: "Chain hop 2" });
    await app.gma.flushSync();
    const offlineBridge = new GmaBridge(app.db, { vault: app.vault });
    const chain3 = offlineBridge.correct({ id: chain2.id, text: "Chain hop 3" });
    assert.equal(chain3.remoteId, "");
    offlineBridge.withdraw(chain3.id, "Offline withdraw leaf");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(chain1.id).sync_status, "pending_delete");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(chain2.id).sync_status, "pending_delete");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(chain3.id).sync_status, "local");

    remoteCalls.length = 0;
    await app.gma.flushSync();
    assert.equal(remoteCalls.filter((c) => c.name === "memory_delete").length, 2);

    // Distinct synced 3-hop chain -> all 3 ancestors deleted remotely
    const d1 = app.gma.record({ scope: "bot:qa15-bot", text: "ChainD hop 1" });
    await app.gma.flushSync();
    const d2 = app.gma.correct({ id: d1.id, text: "ChainD hop 2" });
    await app.gma.flushSync();
    const d3 = app.gma.correct({ id: d2.id, text: "ChainD hop 3" });
    await app.gma.flushSync();
    offlineBridge.withdraw(d3.id, "Offline withdraw synced leaf");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(d1.id).sync_status, "pending_delete");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(d2.id).sync_status, "pending_delete");
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(d3.id).sync_status, "pending_delete");
    remoteCalls.length = 0;
    await app.gma.flushSync();
    assert.ok(remoteCalls.filter((c) => c.name === "memory_delete").length >= 3);

    // Active sync lease skipped, expired lease reclaimed
    const leasedMem = offlineBridge.record({ scope: "bot:qa15-bot", text: "Lease test mem" });
    app.db.prepare(`UPDATE gma_memories SET sync_status = 'syncing', sync_lease_until = ? WHERE id = ?`).run(new Date(Date.now() + 60_000).toISOString(), leasedMem.id);
    remoteCalls.length = 0;
    await app.gma.flushSync();
    assert.equal(remoteCalls.length, 0);
    app.db.prepare(`UPDATE gma_memories SET sync_lease_until = ? WHERE id = ?`).run(new Date(Date.now() - 5000).toISOString(), leasedMem.id);
    await app.gma.flushSync();
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(leasedMem.id).sync_status, "synced");

    // P0-5 + P1-8: Invalid allow_cloud variants halt bot deeply & block runBot/setBotState/reviveAllBots until fixed YAML reloads; YAML empty key -> null
    const parsedYaml = parseSimpleYaml(`name: ytest\ntags:\nother: 1\ntrail:\n`);
    assert.equal(parsedYaml.tags, null);
    assert.equal(parsedYaml.trail, null);

    fs.rmSync(path.join(botsDir, "qa15-bot", "bot.yaml"), { force: true });
    fs.writeFileSync(path.join(botsDir, "qa15-bot", "bot.json"), `{"id": "qa15-bot", "cli": {"allow_cloud": false`, "utf8");
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    const haltedRow = app.db.prepare(`SELECT enabled, killed, killed_by, cli_primary, cli_fallback FROM bots WHERE id = 'qa15-bot'`).get();
    assert.equal(haltedRow.enabled, 0);
    assert.equal(haltedRow.killed, 1);
    assert.equal(haltedRow.killed_by, "invalid_config");
    assert.equal(haltedRow.cli_primary, "ollama");
    assert.equal(haltedRow.cli_fallback, "");

    await assert.rejects(() => app.scheduler.runBot("qa15-bot", { triggerType: "manual" }), (e) => e?.statusCode === 409);
    assert.throws(() => app.scheduler.setBotState("qa15-bot", { killed: false, enabled: true }), (e) => e?.statusCode === 409);
    await app.scheduler.killAllBots("test");
    app.scheduler.reviveAllBots("test");
    assert.equal(app.db.prepare(`SELECT killed FROM bots WHERE id = 'qa15-bot'`).get().killed, 1);

    // Fix config & reload -> auto-recovers
    fs.rmSync(path.join(botsDir, "qa15-bot", "bot.json"), { force: true });
    writeBotYaml(botsDir, "qa15-bot", `id: qa15-bot\nname: QA15 Bot\nrole: Round5 Test\nenabled: true\ntrigger:\n  filter: ${JSON.stringify(filterScript)}\ncli:\n  allow_cloud: true\n  primary: claude\ncapabilities:\n  files.move: L2\n  files.write_note: L2\n  mail.send: L2\n`);
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.equal(app.db.prepare(`SELECT killed, enabled FROM bots WHERE id = 'qa15-bot'`).get().killed, 0);

    // P1-9 + P2-2: moveFileNoClobber src inode swap abort + writeBinaryNoFollow fchmodSync non-0o600 error propagation
    const fCaps = (await import("../src/capabilities/files.mjs")).createFileCapabilities();
    const moveCap = fCaps.find((c) => c.name === "files.move");
    const mvSrc = path.join(cfg.workspaceRoot, "mv-src.txt");
    const mvDst = path.join(cfg.workspaceRoot, "mv-dst.txt");
    fs.writeFileSync(mvSrc, "OLD_CONTENT", "utf8");
    let linkCalled = false;
    const origLinkSync = fs.linkSync;
    fs.linkSync = (s, d) => {
      linkCalled = true;
      return origLinkSync(s, d);
    };
    try {
      assert.throws(
        () => moveFileNoClobber(mvSrc, mvDst, "Destination already exists: mv-dst.txt", { forceLinkFallback: true }),
        (e) => e?.statusCode === 409,
      );
      assert.equal(linkCalled, false);
      assert.equal(fs.readFileSync(mvSrc, "utf8"), "OLD_CONTENT");
      assert.equal(fs.existsSync(mvDst), false);
    } finally {
      fs.linkSync = origLinkSync;
    }

    const chmodTarget = path.join(cfg.workspaceRoot, "keep-755.sh");
    fs.writeFileSync(chmodTarget, "ORIG_SH", { mode: 0o755 });
    const origFchmod = fs.fchmodSync;
    fs.fchmodSync = () => {
      throw Object.assign(new Error("chmod unsupported"), { code: "EINVAL" });
    };
    try {
      assert.throws(() => writeBinaryNoFollow(chmodTarget, Buffer.from("NEW_SH", "utf8")), /chmod unsupported/);
      assert.equal(fs.readFileSync(chmodTarget, "utf8"), "ORIG_SH");
    } finally {
      fs.fchmodSync = origFchmod;
    }

    // P1-10: Persistent filter state flush failure throws 503 BEFORE invoking filterCmd
    app.db.prepare(`INSERT INTO kv_meta (key, value, updated_at) VALUES ('pending_filter_state:qa15-bot', ?, ?)`).run(
      JSON.stringify([{ botId: "qa15-bot", runId: "r-old", targetFile: stagedTarget, content: '{"persisted":true}' }]),
      nowIso,
    );
    const origCommitPayload = app.scheduler._commitStagedPayload.bind(app.scheduler);
    app.scheduler._commitStagedPayload = () => {
      throw new Error("read-only filesystem");
    };
    const beforeFilterRuns = Number(fs.readFileSync(filterCountFile, "utf8"));
    try {
      await assert.rejects(() => app.scheduler.runBot("qa15-bot", { triggerType: "manual" }), (e) => e?.statusCode === 503);
      assert.equal(Number(fs.readFileSync(filterCountFile, "utf8")), beforeFilterRuns);
    } finally {
      app.scheduler._commitStagedPayload = origCommitPayload;
    }

    // P0-6 + P1-11 + P2-5: HMAC /healthz proof, spoofed healthz refused, non-loopback refused, crash error redaction
    const chNonce = "0123456789abcdef0123456789abcdef";
    const expectedInst = cryptoMod.createHash("sha256").update(fs.realpathSync(cfg.dbPath), "utf8").digest("hex").slice(0, 16);
    const hzRes = await fetch(`http://127.0.0.1:${appPort}/healthz`, {
      headers: { "X-MyBee-Expected-Instance": expectedInst, "X-MyBee-Challenge": chNonce },
    });
    const proof = hzRes.headers.get("x-mybee-instance-proof");
    const dbSec = app.db.prepare(`SELECT value FROM kv_meta WHERE key = 'daemon_challenge_secret'`).get()?.value;
    assert.ok(dbSec && proof);
    assert.equal(proof, cryptoMod.createHmac("sha256", dbSec).update(`${expectedInst}:${chNonce}`).digest("hex"));

    const spoofServer = httpMod.createServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/json", "X-MyBee-Instance-Match": "1" });
      res.end(JSON.stringify({ ok: true, service: "mybee" }));
    });
    await new Promise((r) => spoofServer.listen(0, "127.0.0.1", r));
    try {
      const spoofRes = await runCliAsync(["kill-all", "spoof"], {
        MYBEE_DATA_DIR: dir,
        MYBEE_BOTS_DIR: botsDir,
        MYBEE_HOST: "127.0.0.1",
        MYBEE_PORT: String(spoofServer.address().port),
        MYBEE_API_TOKEN: cfg.apiToken,
      });
      assert.notEqual(spoofRes.code, 0);

      const nonLoopRes = await runCliAsync(["kill-all", "remote"], {
        MYBEE_DATA_DIR: dir,
        MYBEE_BOTS_DIR: botsDir,
        MYBEE_HOST: "192.0.2.10",
        MYBEE_PORT: String(spoofServer.address().port),
        MYBEE_API_TOKEN: cfg.apiToken,
      });
      assert.notEqual(nonLoopRes.code, 0);
    } finally {
      await new Promise((r) => spoofServer.close(r));
    }

    // P2-5: CLI crash redacts secret in error message
    const crashCli = await runCliAsync(["ext-bots", "revoke", `bad_${cfg.apiToken}`], {
      MYBEE_DATA_DIR: dir,
      MYBEE_BOTS_DIR: botsDir,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: "0",
      MYBEE_API_TOKEN: cfg.apiToken,
    });
    assert.notEqual(crashCli.code, 0);
    assert.equal(crashCli.stderr.includes(cfg.apiToken), false);

    // P0-7 + P2-3 + P2-4 + P1-4: family_id logout revokes chain, unauth logout does NOT bump epoch, equal-less cookie cleared, case-insensitive policy redact
    const login1 = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    const ck1 = (login1.headers.get("set-cookie") || "").split(";")[0];
    assert.ok(ck1.startsWith("mybee_sess="));
    const login2 = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.apiToken}`, Cookie: ck1, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    const ck2 = (login2.headers.get("set-cookie") || "").split(";")[0];
    assert.ok(ck2 && ck2 !== ck1);

    // Unauthenticated logout must NOT trigger 409 on concurrent login (P2-4)
    const slowValidLogin = new Promise((resolve, reject) => {
      const reqL = httpMod.request(
        {
          host: "127.0.0.1",
          port: appPort,
          path: "/api/auth/login",
          method: "POST",
          headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
        },
        (res) => {
          let b = "";
          res.on("data", (c) => { b += c; });
          res.on("end", () => resolve({ status: res.statusCode, data: JSON.parse(b || "{}") }));
        },
      );
      reqL.on("error", reject);
      reqL.write('{"remember":');
      setTimeout(async () => {
        await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, { method: "POST", body: "{}" });
        reqL.end("false}");
      }, 30);
    });
    assert.equal((await slowValidLogin).status, 200);

    // Logging out ck1 revokes ck2 in same family_id too (P0-7)
    const out1 = await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, {
      method: "POST",
      headers: { Cookie: ck1, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(out1.status, 200);
    const checkCk2 = await fetch(`http://127.0.0.1:${appPort}/api/overview`, { headers: { Cookie: ck2 } });
    assert.equal(checkCk2.status, 401);

    // P2-3: Cookie without '=' cleared on 401; valid cookie preserved alongside invalid Bearer
    const malformedCk = await fetch(`http://127.0.0.1:${appPort}/api/overview`, { headers: { Cookie: "mybee_sess" } });
    assert.equal(malformedCk.status, 401);
    assert.ok((malformedCk.headers.get("set-cookie") || "").includes("Max-Age=0"));

    const login3 = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    const ck3 = (login3.headers.get("set-cookie") || "").split(";")[0];
    const validCkBadBearer = await fetch(`http://127.0.0.1:${appPort}/api/overview`, {
      headers: { Authorization: "Bearer wrong_tok", Cookie: ck3 },
    });
    assert.equal(validCkBadBearer.status, 401);
    assert.equal(validCkBadBearer.headers.get("set-cookie"), null);

    // P1-4: Case-insensitive policy redaction
    const promoteRes = await fetch(`http://127.0.0.1:${appPort}/api/policy/promote`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ botId: "qa15-bot", capability: "mail.send", condition: { toDomain: "mixedcasesecret5544.example" } }),
    }).then((r) => r.json());
    assert.equal(JSON.stringify(promoteRes).toLowerCase().includes("mixedcasesecret5544"), false);
  } finally {
    await app.stop().catch(() => {});
    await new Promise((r) => mockRemote.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("QA-15B. Round-5 Real UI state.js & app.js race conditions (P0-8 #shellGraceBar Escape & atomic refreshAll, P1-12 inboxSeq/memoryApplySeq)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa15b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  writeBotYaml(botsDir, "qa15b-bot", `id: qa15b-bot\nname: UI5\nrole: UI\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`);
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false });

  try {
    const info = await app.start({ enableScheduler: false });
    const baseUrl = `http://127.0.0.1:${info.port}`;
    const authHeaderVal = `Bearer ${cfg.apiToken}`;

    const childScript = `
import assert from "node:assert/strict";
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";

const uiRoot = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(baseUrl)};
register("data:text/javascript," + encodeURIComponent(\`
  export async function resolve(specifier, ctx, next) {
    if (specifier.startsWith("/") && specifier.endsWith(".js")) {
      return { shortCircuit: true, url: pathToFileURL(path.join(\${JSON.stringify(uiRoot)}, specifier.slice(1))).href };
    }
    return next(specifier, ctx);
  }
  import { pathToFileURL } from "node:url";
  import path from "node:path";
\`));

const store = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};
globalThis.sessionStorage = store();
globalThis.localStorage = store();

function matchesSimpleSel(node, sel) {
  if (!node || typeof node !== "object") return false;
  if (sel.startsWith("#")) return node.id === sel.slice(1) || node.attrs?.id === sel.slice(1);
  if (sel.startsWith(".")) return String(node.className || "").split(/\\s+/).includes(sel.slice(1));
  return false;
}
function findFirst(root, sel) {
  if (!root) return null;
  if (matchesSimpleSel(root, sel)) return root;
  for (const ch of root.children || []) {
    const hit = findFirst(ch, sel);
    if (hit) return hit;
  }
  return null;
}
function makeNode(tag) {
  return {
    tagName: tag.toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    isConnected: true,
    attrs: {},
    style: {},
    children: [],
    listeners: {},
    classList: {
      add(...cs) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        for (const c of cs) set.add(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      remove() {},
      toggle() {},
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
    },
    getAttribute(k) {
      return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null;
    },
    appendChild(c) {
      if (c) {
        c.parentNode = this;
        this.children.push(c);
      }
      return c;
    },
    replaceChildren(...cs) {
      this.children = [];
      for (const c of cs) this.appendChild(c);
    },
    replaceWith(nextNode) {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) {
        nextNode.parentNode = this.parentNode;
        this.parentNode.children.splice(idx, 1, nextNode);
      }
    },
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) this.parentNode.children.splice(idx, 1);
    },
    contains(target) {
      if (target === this) return true;
      return this.children.some((c) => c.contains?.(target));
    },
    querySelector(sel) {
      for (const ch of this.children) {
        const hit = findFirst(ch, sel);
        if (hit) return hit;
      }
      return null;
    },
    querySelectorAll() { return []; },
    insertBefore(newNode, refNode) {
      const idx = this.children.indexOf(refNode);
      newNode.parentNode = this;
      if (idx === -1) this.children.push(newNode);
      else this.children.splice(idx, 0, newNode);
      return newNode;
    },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    focus() {},
  };
}
const rootAppNode = makeNode("div");
rootAppNode.id = "app";
const srNode = makeNode("div");
srNode.id = "srStatus";
const toastNode = makeNode("div");
toastNode.id = "toastHost";
const docById = { app: rootAppNode, srStatus: srNode, toastHost: toastNode };
globalThis.document = {
  documentElement: { setAttribute: () => {} },
  activeElement: null,
  getElementById: (id) => docById[id] || findFirst(rootAppNode, "#" + id),
  querySelector: (sel) => findFirst(rootAppNode, sel),
  createElement: (tag) => {
    const n = makeNode(tag);
    n.classList._node = n;
    return n;
  },
  createElementNS: (_ns, tag) => makeNode(tag),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t), isConnected: true }),
};
const winListeners = {};
globalThis.window = {
  location: { search: "", origin: serverBase },
  history: { replaceState: () => {} },
  addEventListener: (ev, fn) => { (winListeners[ev] ||= []).push(fn); },
};
globalThis.EventSource = class { close() {} addEventListener() {} };

const canceledUrls = [];
let slowRunDetailResolve = null;
let slowInboxResolve = null;
let slowMemResolve = null;
let ovMarker = "v1";
const origFetch = globalThis.fetch;
globalThis.fetch = (url, opts = {}) => {
  const u = String(url);
  if (u.endsWith("/cancel-countdown")) {
    canceledUrls.push(u);
    return Promise.resolve(new Response(JSON.stringify({ ok: true, ticket: { id: "canceled" } }), { status: 200 }));
  }
  if (u === "/api/overview") {
    const curM = ovMarker;
    return Promise.resolve(new Response(JSON.stringify({ ok: true, counts: {}, globalKilled: false, marker: curM }), { status: 200 }));
  }
  if (u === "/api/digest") {
    return Promise.resolve(new Response(JSON.stringify({ digests: [], todayDigests: [], activity: [], runs: [], filteredSummary: { today: {}, byBot: [] }, undoStats: {} }), { status: 200 }));
  }
  if (u === "/api/bots") {
    return Promise.resolve(new Response(JSON.stringify({ bots: [], capabilities: [], policyRules: [] }), { status: 200 }));
  }
  if (u.startsWith("/api/runs/slow-run")) {
    return new Promise((r) => {
      slowRunDetailResolve = () => r(new Response(JSON.stringify({ ok: true, run: { id: "slow-run" }, tickets: [] }), { status: 200 }));
    });
  }
  if (u.startsWith("/api/inbox?limit=50&offset=50")) {
    return new Promise((r) => {
      slowInboxResolve = () => r(new Response(JSON.stringify({ items: [{ id: "stale-page2" }], total: 2 }), { status: 200 }));
    });
  }
  if (u.startsWith("/api/inbox")) {
    return Promise.resolve(new Response(JSON.stringify({ items: [{ id: "fresh-1" }], total: 1 }), { status: 200 }));
  }
  if (u.startsWith("/api/memory") && u.includes("query=slowq")) {
    return new Promise((r) => {
      slowMemResolve = () => r(new Response(JSON.stringify({ memories: [{ id: "stale-mem" }], total: 1, counts: {} }), { status: 200 }));
    });
  }
  if (u.startsWith("/api/memory")) {
    return Promise.resolve(new Response(JSON.stringify({ memories: [{ id: "fresh-mem" }], total: 1, counts: {} }), { status: 200 }));
  }
  return origFetch(u.startsWith("/") ? serverBase + u : u, opts);
};

const stateMod = await import("/state.js");
await import("/app.js");
const { state, refreshAll, loadMoreInbox, reloadMemories, triggerRender } = stateMod;
await new Promise((r) => setTimeout(r, 30));
state.authHeader = ${JSON.stringify(authHeaderVal)};
state.authRequired = false;

// 1. P0-8: Escape cancels the ticket currently rendered in #shellGraceBar even after newer earlier-countdown ticket arrives in state.inbox
const tLate = new Date(Date.now() + 8000).toISOString();
const tEarly = new Date(Date.now() + 2000).toISOString();
state.inbox = [{ id: "tk-shown", status: "countdown", version: 1, countdownUntil: tLate, summary: "Shown Ticket", capability: "mail.send" }];
triggerRender();
const renderedBar = globalThis.document.getElementById("shellGraceBar");
assert.equal(renderedBar?.getAttribute("data-ticket-id"), "tk-shown");
state.inbox.unshift({ id: "tk-new", status: "countdown", version: 1, countdownUntil: tEarly, summary: "New Earlier", capability: "mail.send" });
for (const fn of winListeners.keydown || []) {
  fn({ key: "Escape", preventDefault: () => {} });
}
await new Promise((r) => setTimeout(r, 20));
assert.equal(canceledUrls[0]?.includes("/api/tickets/tk-shown/cancel-countdown"), true);

// 2. P0-8: Stale refreshAll awaiting extras must NOT partially mutate state before aborting
state.view = "workspace";
state.selectedRunId = "slow-run";
state.overview = { marker: "initial" };
ovMarker = "stale-ov";
const pStale = refreshAll(false);
await new Promise((r) => setTimeout(r, 20));
state.selectedRunId = null;
state.view = "home";
ovMarker = "newer-ov";
await refreshAll(false);
assert.equal(state.overview.marker, "newer-ov");
slowRunDetailResolve?.();
await pStale;
assert.equal(state.overview.marker, "newer-ov");

// 3. P1-12: Stale loadMoreInbox & slow reloadMemories must NOT overwrite newer refreshAll
const pSlowMore = loadMoreInbox();
await refreshAll(false);
slowInboxResolve?.();
await pSlowMore;
assert.equal(state.inbox.some((t) => t.id === "stale-page2"), false);

state.memoryFilter.query = "slowq";
const pSlowMem = reloadMemories();
state.memoryFilter.query = "";
await refreshAll(false);
slowMemResolve?.();
await pSlowMem;
assert.equal(state.memories.some((m) => m.id === "stale-mem"), false);

clearInterval(state.countdownTicker);
clearTimeout(state.sseReconnectTimer);
clearTimeout(state.sseDebounceTimer);
console.log("QA15B_UI_OK");
`;
    const out = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    assert.ok(out.includes("QA15B_UI_OK"));
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});


test("QA-16A. Round-6 Codex P0/P1/P2 & Claude/Gemini P2 backend regressions", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa16a-");
  const { dir: outsideDir } = makeQaEnv("mybee-qa16a-ext-");
  const { dir: emptyDir, botsDir: emptyBotsDir } = makeQaEnv("mybee-qa16a-empty-");
  const httpMod = await import("node:http");
  const { parseSimpleYaml, getBot } = await import("../src/bot-loader.mjs");
  const { ContextAssembler } = await import("../src/context.mjs");
  const { handleExternalHubMcp } = await import("../src/external-hub.mjs");

  const stagedTarget = path.join(dir, "state", "qa16-state.json");
  const filterScript = path.join(outsideDir, "qa16-filter.mjs");
  fs.writeFileSync(
    filterScript,
    `import fs from "node:fs";
import path from "node:path";
fs.mkdirSync(path.dirname(process.env.MYBEE_FILTER_STAGED_STATE), { recursive: true });
fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE, JSON.stringify({ targetFile: ${JSON.stringify(stagedTarget)}, content: JSON.stringify({ step: 1 }) }));
console.log("NEED_ACTION");
`,
    "utf8",
  );

  writeBotYaml(
    botsDir,
    "qa16-bot",
    `id: qa16-bot
name: QA16 Bot
role: Round6 Test
enabled: true
trigger:
  filter: ${JSON.stringify(filterScript)}
cli:
  allow_cloud: true
  primary: claude
capabilities:
  mail.send: L2
  files.move: L2
`,
  );

  const remoteCalls = [];
  let gmaMode = "in_place";
  let midRpcCallback = null;
  const mockRemote = httpMod.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c) => { raw += c; });
    req.on("end", async () => {
      const rpc = JSON.parse(raw || "{}");
      const name = rpc?.params?.name;
      const args = rpc?.params?.arguments || {};
      remoteCalls.push({ name, args, idempotencyKey: req.headers["idempotency-key"] || "" });
      if (midRpcCallback) {
        const fn = midRpcCallback;
        midRpcCallback = null;
        await fn({ name, args });
      }
      let result = {};
      if (name === "memory_record") {
        result = { id: `rem-${remoteCalls.length}` };
      } else if (name === "memory_correct") {
        result = gmaMode === "in_place" ? { id: String(args.id || `corr-${remoteCalls.length}`) } : { id: `corr-new-${remoteCalls.length}` };
      } else if (name === "memory_delete") {
        result = { deleted: true };
      } else if (name === "memory_list" || name === "memory_search") {
        result = { records: [] };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify(result) }] } }));
    });
  });
  await new Promise((r) => mockRemote.listen(0, "127.0.0.1", r));

  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: `http://127.0.0.1:${mockRemote.address().port}/mcp`,
    MYBEE_GMA_MCP_TOKEN: "gma_tok_qa16",
    MYBEE_GATEWAY_WEBHOOK_TOKEN: "gw_tok_qa16",
  });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    connectorsOverride: {
      mail: { connected: true, send: async (p) => ({ ok: true, id: "sent", ...p }) },
    },
  });
  app.vault._trackSecretValue("qa16.alpha", "SecretCaseToken16");
  app.vault._trackSecretValue("qa16.beta", "RecallLeakSecret66");
  app.vault._trackSecretValue("qa16.gamma", "ClipBoundarySecret99");
  app.vault._trackSecretValue("qa16.delta", "CandSnapSecret88");

  try {
    const info = await app.start({ enableScheduler: false });
    const appPort = info.port;
    const authHeader = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    // 1. P1-1: Case-insensitive tracked secret redaction in vault.redactSearchQuery before redactOutput
    const qMasked = app.vault.redactSearchQuery("Bearer SecretCaseToken16 and secretcasetoken16");
    assert.equal(qMasked.toLowerCase().includes("secretcasetoken16"), false);

    // 2. P0-1 + Gemini P2-1: Broker swapped plaintext rejects [REDACTED_*], /api/memory/correct validates condition type & empty replacement
    const tRunId = seedRun(app.db, "qa16-bot", "run-p01");
    const sessP01 = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: tRunId, bot: getBot(app.db, "qa16-bot") }),
    );
    const propP01 = await app.broker.invokeCapability(sessP01, "mail.send", {
      to: "SecretCaseToken16@corp.example",
      subject: "PlainSubj",
      body: "Hello SecretCaseToken16",
    });
    // Swap redacted body to plaintext during countdown edit, cancel, then re-submit [REDACTED_SECRET] without resetEdit -> 400 (P0-1)
    const editPlainCd = await fetch(`http://127.0.0.1:${appPort}/api/tickets/${propP01.ticketId}/approve`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({
        delayMs: 30000,
        editedPayload: { to: "SecretCaseToken16@corp.example", subject: "PlainSubj", body: "PlainNoSecret" },
      }),
    });
    assert.equal(editPlainCd.status, 200);
    const cancelCd = await fetch(`http://127.0.0.1:${appPort}/api/tickets/${propP01.ticketId}/cancel-countdown`, {
      method: "POST",
      headers: authHeader,
      body: "{}",
    });
    assert.equal(cancelCd.status, 200);
    const badSwapRes = await fetch(`http://127.0.0.1:${appPort}/api/tickets/${propP01.ticketId}/approve`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({
        editedPayload: { to: "SecretCaseToken16@corp.example", subject: "PlainSubj", body: "[REDACTED_SECRET]" },
      }),
    });
    assert.equal(badSwapRes.status, 400);
    app.broker.closeRunSession(sessP01.runToken);

    const mEmptyCond = app.gma.record({ scope: "bot:qa16-bot", kind: "rule", text: "Rule base text" });
    const badTypeCond = await fetch(`http://127.0.0.1:${appPort}/api/memory/correct`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ id: mEmptyCond.id, condition: { bad: 1 } }),
    });
    assert.equal(badTypeCond.status, 400);

    const badRedCond = await fetch(`http://127.0.0.1:${appPort}/api/memory/correct`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ id: mEmptyCond.id, condition: "[REDACTED_TOKEN]" }),
    });
    assert.equal(badRedCond.status, 400);

    const nullCond = await fetch(`http://127.0.0.1:${appPort}/api/memory/correct`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ id: mEmptyCond.id, text: "Rule updated", condition: null }),
    }).then((r) => r.json());
    assert.equal(nullCond.ok, true);
    assert.equal(nullCond.record.condition, "");

    // 3. P0-3: Recall results redacted across ContextAssembler, external hub MCP, & scheduler run/dryRun brief
    app.gma.record({ scope: "bot:qa16-bot", kind: "rule", text: "Never leak RecallLeakSecret66 in recalls" });
    await app.gma.flushSync();
    const coldBridge = new GmaBridge(app.db, { vault: new BlindVault({ allowKeychain: false }) });
    const assembler = new ContextAssembler();
    const assembled = await assembler.assembleForRun({
      db: app.db,
      gma: coldBridge,
      bot: getBot(app.db, "qa16-bot"),
      runId: "run-asm-1",
      filterOut: "RecallLeakSecret66",
    });
    assert.equal(JSON.stringify(assembled.recalledMemories).includes("RecallLeakSecret66"), false);

    const extBot = createExternalBot(app.db, {
      id: "ext-recall-qa16",
      name: "ExtRecall",
      label: "ExtRecall",
      capabilities: [],
      allowedScopes: ["bot:qa16-bot"],
      allowedTools: ["hub_recall_principles"],
    });
    const hubRes = await handleExternalHubMcp(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "hub_recall_principles", arguments: { query: "leak", limit: 10 } } },
      { extBot: extBot.bot, db: app.db, broker: app.broker, gma: coldBridge, vault: coldBridge.vault, registry: app.registry },
    );
    assert.equal(Boolean(hubRes.error || hubRes.result?.isError), false);
    assert.ok(hubRes.result?.content?.[0]?.text);
    assert.equal(hubRes.result.content[0].text.includes("RecallLeakSecret66"), false);

    // 4. P0-2: Redact BEFORE clip across /api/gateway/inbound, /api/bots/:id/dry-run, /api/command, & kernel_run_bot
    const straddle = "A".repeat(1992) + "ClipBoundarySecret99_end";
    const capturedP02Prompts = [];
    const mockOrigHandler = app.scheduler.mockCliHandler;
    app.scheduler.mockCliHandler = async ({ prompt }) => {
      capturedP02Prompts.push(String(prompt || ""));
      return { stdout: JSON.stringify({ result: "ok" }), stderr: "" };
    };
    const dryRes = await fetch(`http://127.0.0.1:${appPort}/api/bots/qa16-bot/dry-run`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ instruction: straddle }),
    });
    assert.equal(dryRes.status, 200);
    const cmdRes = await fetch(`http://127.0.0.1:${appPort}/api/command`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ botId: "qa16-bot", instruction: straddle }),
    });
    assert.equal(cmdRes.status, 200);
    const gwRes = await fetch(`http://127.0.0.1:${appPort}/api/gateway/inbound`, {
      method: "POST",
      headers: { Authorization: `Bearer ${cfg.gatewayToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ channel: "telegram", senderId: "gw", botId: "qa16-bot", text: "G".repeat(1980) + "ClipBoundarySecret99_end" }),
    });
    assert.equal(gwRes.status, 200);
    const mcpRunRes = await handleOperatorMcp(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "kernel_run_bot", arguments: { botId: "qa16-bot", instruction: straddle } } },
      { db: app.db, cfg, broker: app.broker, scheduler: app.scheduler, gma: app.gma, vault: app.vault, adapterRegistry: app.adapterRegistry },
    );
    assert.equal(Boolean(mcpRunRes.error || mcpRunRes.result?.isError), false);
    app.scheduler.mockCliHandler = mockOrigHandler;
    assert.equal(capturedP02Prompts.some((p) => p.includes("ClipBoundary")), false);
    const allRunRows = app.db.prepare(`SELECT summary, filter_output, context_summary_json, error FROM runs WHERE bot_id = 'qa16-bot'`).all();
    const allAuditRows = app.db.prepare(`SELECT detail_json FROM audit_events`).all();
    assert.equal(JSON.stringify(allRunRows).includes("ClipBoundary"), false);
    assert.equal(JSON.stringify(allAuditRows).includes("ClipBoundary"), false);

    // 5. P0-4, P1-2, P1-3, P1-4, P1-5, P1-6, P1-7: Candidate sync payload persisted + cold adoption, snapshot preference >=, in-place supersede, Idempotency-Key, mid-RPC withdraw TX, lease timer stop
    const cand = app.gma.proposeCandidate({ scope: "bot:qa16-bot", kind: "rule", text: "Candidate with CandSnapSecret88 inside" });
    const candRow = app.db.prepare(`SELECT remote_sync_payload_json FROM gma_memories WHERE id = ?`).get(cand.id);
    assert.ok(candRow?.remote_sync_payload_json && !candRow.remote_sync_payload_json.includes("CandSnapSecret88"));
    const coldGmaAdopt = new GmaBridge(app.db, {
      vault: new BlindVault({ allowKeychain: false }),
      gmaUrl: cfg.gmaUrl,
      gmaToken: cfg.gmaToken,
    });
    remoteCalls.length = 0;
    coldGmaAdopt.adoptCandidate(cand.id);
    await coldGmaAdopt.flushSync();
    assert.equal(JSON.stringify(remoteCalls).includes("CandSnapSecret88"), false);
    assert.equal(app.db.prepare(`SELECT state, sync_status FROM gma_memories WHERE id = ?`).get(cand.id).sync_status, "synced");
    coldGmaAdopt.stop();

    // P1-4 + P1-5: In-place correct marks parent superseded_in_place, next child starts with empty remote_id, header has Idempotency-Key
    gmaMode = "in_place";
    const ip1 = app.gma.record({ scope: "bot:qa16-bot", text: "InPlace 1" });
    await app.gma.flushSync();
    const ip1RemId = app.db.prepare(`SELECT remote_id FROM gma_memories WHERE id = ?`).get(ip1.id).remote_id;
    remoteCalls.length = 0;
    const ip2 = app.gma.correct({ id: ip1.id, text: "InPlace 2" });
    await app.gma.flushSync();
    const corrCall = remoteCalls.find((c) => c.name === "memory_correct");
    assert.ok(corrCall?.idempotencyKey);
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(ip1.id).sync_status, "superseded_in_place");
    assert.equal(app.db.prepare(`SELECT remote_id FROM gma_memories WHERE id = ?`).get(ip2.id).remote_id, ip1RemId);
    const offGma16 = new GmaBridge(app.db, { vault: app.vault });
    const ip3 = offGma16.correct({ id: ip2.id, text: "InPlace 3" });
    assert.equal(ip3.remoteId, "");
    remoteCalls.length = 0;
    offGma16.withdraw(ip3.id, "Withdraw in-place chain");
    await app.gma.flushSync();
    assert.equal(app.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(ip1.id).sync_status, "superseded_in_place");
    assert.equal(remoteCalls.filter((c) => c.name === "memory_delete").length, 1);

    // P1-3: Withdraw occurring mid-RPC must stay withdrawn after RPC completes
    let midId = "";
    midRpcCallback = () => {
      if (midId) app.gma.withdraw(midId, "Withdrawn during RPC");
    };
    const midRec = app.gma.record({ scope: "bot:qa16-bot", text: "Mid-RPC withdraw target" });
    midId = midRec.id;
    await app.gma.flushSync();
    assert.equal(app.db.prepare(`SELECT state FROM gma_memories WHERE id = ?`).get(midRec.id).state, "withdrawn");

    // 6. P0-5, P1-8, P1-9, Claude P2-2: Quoted YAML prototype keys blocked, invalid YAML recovery preserves individual/global kills, ext/valid owner untouched
    assert.throws(() => parseSimpleYaml(`"__proto__":\n  polluted: true\n`), /prototype|__proto__/i);
    assert.throws(() => parseSimpleYaml(`'constructor':\n  x: 1\n`), /prototype|constructor/i);

    const userKillDir = path.join(outsideDir, "bots-p18");
    const uDb = openDatabase(path.join(outsideDir, "p18.sqlite"));
    try {
      writeBotYaml(userKillDir, "uk-bot", `id: uk-bot\nname: UK\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\n`);
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      uDb.prepare(`UPDATE bots SET enabled = 0, killed = 1, killed_by = 'user' WHERE id = 'uk-bot'`).run();
      fs.writeFileSync(path.join(userKillDir, "uk-bot", "bot.yaml"), `id: uk-bot\ncli:\n  allow_cloud: nope\n`, "utf8");
      assert.throws(() => loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot }), /allow_cloud/i);
      assert.equal(uDb.prepare(`SELECT killed_by FROM bots WHERE id = 'uk-bot'`).get().killed_by, "invalid_config");
      writeBotYaml(userKillDir, "uk-bot", `id: uk-bot\nname: UK\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\n`);
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      const recovered = uDb.prepare(`SELECT killed, killed_by, enabled FROM bots WHERE id = 'uk-bot'`).get();
      assert.equal(recovered.killed, 1);
      assert.equal(recovered.killed_by, "user");
      assert.equal(recovered.enabled, 0);

      // Claude P2-2: Global kill + invalid YAML recovery preserves was_enabled_before_kill & restores when global kill lifted
      uDb.prepare(`UPDATE bots SET enabled = 0, killed = 1, killed_by = 'global', was_enabled_before_kill = 1 WHERE id = 'uk-bot'`).run();
      uDb.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES ('global_kill_active', '1', ?)`).run(new Date().toISOString());
      fs.writeFileSync(path.join(userKillDir, "uk-bot", "bot.yaml"), `id: uk-bot\ncli:\n  allow_cloud: nope\n`, "utf8");
      assert.throws(() => loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot }), /allow_cloud/i);
      writeBotYaml(userKillDir, "uk-bot", `id: uk-bot\nname: UK\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\n`);
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      const gRec = uDb.prepare(`SELECT killed, killed_by, enabled, was_enabled_before_kill FROM bots WHERE id = 'uk-bot'`).get();
      assert.equal(gRec.killed, 1);
      assert.equal(gRec.killed_by, "global");
      assert.equal(gRec.was_enabled_before_kill, 1);
      uDb.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES ('global_kill_active', '0', ?)`).run(new Date().toISOString());
      fs.writeFileSync(path.join(userKillDir, "uk-bot", "bot.yaml"), `id: uk-bot\ncli:\n  allow_cloud: nope\n`, "utf8");
      assert.throws(() => loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot }), /allow_cloud/i);
      writeBotYaml(userKillDir, "uk-bot", `id: uk-bot\nname: UK\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\n`);
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      const gLifted = uDb.prepare(`SELECT killed, killed_by, enabled FROM bots WHERE id = 'uk-bot'`).get();
      assert.equal(gLifted.killed, 0);
      assert.equal(gLifted.enabled, 1);

      // P1-9: Duplicate broken directory whose filename matches another valid bot does not halt the valid owner
      writeBotYaml(userKillDir, "valid-owner", `id: shared-bot\nname: ValidOwner\nenabled: true\ncli:\n  primary: claude\n`);
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      fs.mkdirSync(path.join(userKillDir, "shared-bot"), { recursive: true });
      fs.writeFileSync(path.join(userKillDir, "shared-bot", "bot.json"), `{"id": "shared-bot", "broken":`, "utf8");
      loadBotsFromDir(uDb, userKillDir, { workspaceRoot: cfg.workspaceRoot });
      assert.equal(uDb.prepare(`SELECT killed FROM bots WHERE id = 'shared-bot'`).get().killed, 0);
    } finally {
      uDb.close();
    }

    // 7. P0-6 & P1-11..P1-13: Scheduler mid-run kill check, unique pending commit files + TX diff + deferred status
    let mockCalledP06 = false;
    const origAssembleP06 = app.scheduler.contextAssembler.assembleForRun.bind(app.scheduler.contextAssembler);
    app.scheduler.contextAssembler.assembleForRun = async (...args) => {
      const res = await origAssembleP06(...args);
      app.scheduler.setBotState("qa16-bot", { killed: true, enabled: false });
      return res;
    };
    app.scheduler.mockCliHandler = async () => {
      mockCalledP06 = true;
      return { stdout: JSON.stringify({ result: "ok" }), stderr: "" };
    };
    try {
      await assert.rejects(
        () => app.scheduler.runBot("qa16-bot", { triggerType: "manual", userInstruction: "Check midrun kill" }),
        (e) => e?.statusCode === 409,
      );
      assert.equal(mockCalledP06, false);
    } finally {
      app.scheduler.contextAssembler.assembleForRun = origAssembleP06;
      app.scheduler.setBotState("qa16-bot", { killed: false, enabled: true });
    }

    // P1-11 & P1-12: Unique .pending-commit-<ts>-<runId>.json preserves concurrent entries & _flushPendingStateCommits TX diff preserves newer entry
    const pendingKey = "pending_filter_state:qa16-bot";
    const sFile1 = path.join(dir, "state", "p16-1.json");
    const sFile2 = path.join(dir, "state", "p16-2.json");
    const origCommitPayload = app.scheduler._commitStagedPayload.bind(app.scheduler);
    app.scheduler._commitStagedPayload = (entry) => {
      origCommitPayload(entry);
      if (entry.runId === "r-old-16") {
        app.db.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES (?, ?, ?)`).run(
          pendingKey,
          JSON.stringify([
            { botId: "qa16-bot", runId: "r-old-16", targetFile: sFile1, content: '{"a":1}', savedAt: "2026-01-01T00:00:00.000Z" },
            { botId: "qa16-bot", runId: "r-new-16", targetFile: sFile2, content: '{"b":2}', savedAt: "2026-01-01T00:00:01.000Z" },
          ]),
          new Date().toISOString(),
        );
      }
    };
    app.db.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES (?, ?, ?)`).run(
      pendingKey,
      JSON.stringify([{ botId: "qa16-bot", runId: "r-old-16", targetFile: sFile1, content: '{"a":1}', savedAt: "2026-01-01T00:00:00.000Z" }]),
      new Date().toISOString(),
    );
    app.scheduler._flushPendingStateCommits("qa16-bot");
    const remainMeta = JSON.parse(app.db.prepare(`SELECT value FROM kv_meta WHERE key = ?`).get(pendingKey)?.value || "[]");
    assert.equal(remainMeta.some((e) => e.runId === "r-new-16"), true);
    app.scheduler._commitStagedPayload = origCommitPayload;
    app.db.prepare(`DELETE FROM kv_meta WHERE key = ?`).run(pendingKey);

    // P1-13: stateFlushDeferred marks run 'deferred' without incrementing consecutive_errors in ledger or bots
    const origCommitStaged = app.scheduler._commitStagedPayload.bind(app.scheduler);
    app.db.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES (?, ?, ?)`).run(
      pendingKey,
      JSON.stringify([{ botId: "qa16-bot", runId: "r-def-16", targetFile: sFile1, content: '{"d":1}', savedAt: "2026-01-01T00:00:00.000Z" }]),
      new Date().toISOString(),
    );
    app.scheduler._commitStagedPayload = () => {
      throw new Error("RO staged FS");
    };
    app.scheduler.mockCliHandler = async () => ({ stdout: JSON.stringify({ result: "ok" }), stderr: "" });
    const prevLedgerErrs = Number(app.db.prepare(`SELECT COALESCE(SUM(consecutive_errors),0) AS s FROM budget_ledger WHERE bot_id = 'qa16-bot'`).get()?.s || 0);
    const prevBotErrs = Number(app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa16-bot'`).get()?.consecutive_errors || 0);
    await assert.rejects(
      () => app.scheduler.runBot("qa16-bot", { triggerType: "manual" }),
      (e) => e?.statusCode === 503,
    );
    const afterLedgerErrs = Number(app.db.prepare(`SELECT COALESCE(SUM(consecutive_errors),0) AS s FROM budget_ledger WHERE bot_id = 'qa16-bot'`).get()?.s || 0);
    const afterBotErrs = Number(app.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa16-bot'`).get()?.consecutive_errors || 0);
    assert.equal(afterLedgerErrs, prevLedgerErrs);
    assert.equal(afterBotErrs, prevBotErrs);
    const lastDeferred = app.db.prepare(`SELECT status FROM runs WHERE bot_id = 'qa16-bot' ORDER BY started_at DESC LIMIT 1`).get();
    assert.equal(lastDeferred?.status, "deferred");
    app.scheduler._commitStagedPayload = origCommitStaged;
    app.db.prepare(`DELETE FROM kv_meta WHERE key = ?`).run(pendingKey);

    // 8. P1-10 & Claude P2-1: Native atomic no-clobber refuses overwrite & fallback rollback checks srcSt.ino
    const p10Src = path.join(cfg.workspaceRoot, "p10-src.txt");
    const p10Dst = path.join(cfg.workspaceRoot, "p10-dst.txt");
    fs.writeFileSync(p10Src, "SRC10", "utf8");
    fs.writeFileSync(p10Dst, "EXISTING10", "utf8");
    assert.throws(() => moveFileNoClobber(p10Src, p10Dst, "exists"), (e) => e?.statusCode === 409);
    assert.equal(fs.readFileSync(p10Src, "utf8"), "SRC10");
    assert.equal(fs.readFileSync(p10Dst, "utf8"), "EXISTING10");

    // 9. P1-16, P0-8, P2-2: Backfill null ui_sessions.family_id, fail-closed 503 logout, scoped directLogoutEpoch
    const legacyDbPath = path.join(outsideDir, "legacy-sess.sqlite");
    const lDb = openDatabase(legacyDbPath);
    lDb.prepare(`INSERT INTO ui_sessions (token_hash, user, expires_at, family_id, created_at) VALUES ('h-null', 'u', ?, NULL, ?)`).run(Date.now() + 60_000, new Date().toISOString());
    lDb.close();
    const lDb2 = openDatabase(legacyDbPath);
    assert.equal(lDb2.prepare(`SELECT family_id FROM ui_sessions WHERE token_hash = 'h-null'`).get()?.family_id, "h-null");
    lDb2.close();

    // P2-2: Device B cookie logout does NOT fail Device A concurrent Bearer login
    const devBLogin = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ remember: true }),
    });
    const ckB = (devBLogin.headers.get("set-cookie") || "").split(";")[0];
    const devALoginPromise = new Promise((resolve, reject) => {
      const lreq = httpMod.request(
        {
          host: "127.0.0.1",
          port: appPort,
          path: "/api/auth/login",
          method: "POST",
          headers: authHeader,
        },
        (res) => {
          let b = "";
          res.on("data", (c) => { b += c; });
          res.on("end", () => resolve({ status: res.statusCode, data: JSON.parse(b || "{}") }));
        },
      );
      lreq.on("error", reject);
      lreq.write('{"remember":');
      setTimeout(async () => {
        await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, {
          method: "POST",
          headers: { Cookie: ckB, "Content-Type": "application/json" },
          body: "{}",
        });
        lreq.end("false}");
      }, 30);
    });
    assert.equal((await devALoginPromise).status, 200);

    // P0-8: DB trigger failure on ui_sessions delete returns HTTP 503 + Set-Cookie clear & closes SSE
    const devCLogin = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ remember: true }),
    });
    const ckC = (devCLogin.headers.get("set-cookie") || "").split(";")[0];
    app.db.exec(`CREATE TRIGGER block_sess_del BEFORE DELETE ON ui_sessions BEGIN SELECT RAISE(FAIL, 'disk full'); END;`);
    try {
      const failLogout = await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: ckC, "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal(failLogout.status, 503);
      assert.ok((failLogout.headers.get("set-cookie") || "").includes("Max-Age=0"));
      const evCheck = await fetch(`http://127.0.0.1:${appPort}/api/overview`, { headers: { Cookie: ckC } });
      assert.equal(evCheck.status, 401);
    } finally {
      app.db.exec(`DROP TRIGGER IF EXISTS block_sess_del;`);
    }

    // 10. P0-7, P1-14, P2-3, Gemini P2-3: Single-socket reuse enforcement, missing-DB live-port mismatch, early env crash redaction, connectors --offline
    const closeAfterHealthzProxy = httpMod.createServer((pReq, pRes) => {
      const upReq = httpMod.request(
        { host: "127.0.0.1", port: appPort, path: pReq.url, method: pReq.method, headers: pReq.headers },
        (upRes) => {
          pRes.writeHead(upRes.statusCode || 500, { ...upRes.headers, connection: "close" });
          upRes.pipe(pRes);
        },
      );
      upReq.on("error", (err) => { pRes.statusCode = 502; pRes.end(err.message); });
      pReq.pipe(upReq);
    });
    await new Promise((r) => closeAfterHealthzProxy.listen(0, "127.0.0.1", r));
    try {
      const p07Res = await runCliAsync(["kill-all", "p07-check"], {
        MYBEE_DATA_DIR: dir,
        MYBEE_BOTS_DIR: botsDir,
        MYBEE_HOST: "127.0.0.1",
        MYBEE_PORT: String(closeAfterHealthzProxy.address().port),
        MYBEE_API_TOKEN: cfg.apiToken,
      });
      assert.notEqual(p07Res.code, 0);
      assert.equal(isGlobalKillActive(app.db), false);
    } finally {
      await new Promise((r) => closeAfterHealthzProxy.close(r));
    }

    const p114Res = await runCliAsync(["kill-all", "p114-check"], {
      MYBEE_DATA_DIR: emptyDir,
      MYBEE_BOTS_DIR: emptyBotsDir,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: String(appPort),
      MYBEE_API_TOKEN: cfg.apiToken,
    });
    assert.notEqual(p114Res.code, 0);
    assert.ok(p114Res.stderr.includes("local DB does not exist"));

    const p23Res = await runCliAsync(["kill-all", "crash-test"], {
      MYBEE_DATA_DIR: dir,
      MYBEE_BOTS_DIR: botsDir,
      MYBEE_PORT: "bad_port_with_EnvCrashSecret77",
      MYBEE_PASSWORD: "EnvCrashSecret77",
    });
    assert.notEqual(p23Res.code, 0);
    assert.equal(p23Res.stderr.includes("EnvCrashSecret77"), false);

    const connOffline = await runCliAsync(["connectors", "--offline"], {
      MYBEE_DATA_DIR: dir,
      MYBEE_BOTS_DIR: botsDir,
      MYBEE_API_TOKEN: cfg.apiToken,
    });
    assert.equal(connOffline.code, 0);
    assert.equal(JSON.parse(connOffline.stdout).ok, true);
  } finally {
    await app.stop().catch(() => {});
    await new Promise((r) => mockRemote.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(emptyDir, { recursive: true, force: true });
  }
});

test("QA-16B. Round-6 Real UI state.js & app.js race conditions (P0-9 Escape & deep-link sync, P1-15 same-query refreshAll, P2-1 loadMoreInbox limit)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa16b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  writeBotYaml(botsDir, "qa16b-bot", `id: qa16b-bot\nname: UI6\nrole: UI\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`);
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false });

  try {
    const info = await app.start({ enableScheduler: false });
    const baseUrl = `http://127.0.0.1:${info.port}`;
    const authHeaderVal = `Bearer ${cfg.apiToken}`;

    const childScript = `
import assert from "node:assert/strict";
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";

const uiRoot = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(baseUrl)};
register("data:text/javascript," + encodeURIComponent(\`
  import { pathToFileURL } from "node:url";
  import path from "node:path";
  export async function resolve(specifier, ctx, next) {
    if (specifier.startsWith("/") && specifier.endsWith(".js")) {
      return { shortCircuit: true, url: pathToFileURL(path.join(\${JSON.stringify(uiRoot)}, specifier.slice(1))).href };
    }
    return next(specifier, ctx);
  }
\`), import.meta.url);

function matchesSimpleSel(node, sel) {
  if (!node || typeof node !== "object") return false;
  if (sel.startsWith("#")) return node.id === sel.slice(1) || node.attrs?.id === sel.slice(1);
  if (sel.startsWith(".")) return String(node.className || "").split(/\\s+/).includes(sel.slice(1));
  return false;
}
function findFirst(root, sel) {
  if (!root) return null;
  if (matchesSimpleSel(root, sel)) return root;
  for (const ch of root.children || []) {
    const hit = findFirst(ch, sel);
    if (hit) return hit;
  }
  return null;
}
function makeNode(tag) {
  return {
    tagName: tag.toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    isConnected: true,
    attrs: {},
    style: {},
    dataset: {},
    children: [],
    listeners: {},
    classList: {
      add(...cs) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        for (const c of cs) set.add(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      remove(...cs) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        for (const c of cs) set.delete(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      toggle(c, f) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        const has = set.has(c);
        if (f === undefined ? !has : Boolean(f)) set.add(c);
        else set.delete(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      contains(c) {
        return String(this._node?.className || "").split(/\\s+/).includes(c);
      },
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
    },
    getAttribute(k) {
      return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null;
    },
    removeAttribute(k) {
      delete this.attrs[k];
    },
    hasAttribute(k) {
      return Object.hasOwn(this.attrs, k);
    },
    appendChild(c) {
      if (c) {
        c.parentNode = this;
        this.children.push(c);
      }
      return c;
    },
    replaceChildren(...cs) {
      this.children = [];
      for (const c of cs) this.appendChild(c);
    },
    replaceWith(nextNode) {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) {
        nextNode.parentNode = this.parentNode;
        this.parentNode.children.splice(idx, 1, nextNode);
      }
    },
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) this.parentNode.children.splice(idx, 1);
    },
    contains(target) {
      if (target === this) return true;
      return this.children.some((c) => c.contains?.(target));
    },
    closest() { return null; },
    querySelector(sel) {
      for (const ch of this.children) {
        const hit = findFirst(ch, sel);
        if (hit) return hit;
      }
      return null;
    },
    querySelectorAll() { return []; },
    insertBefore(newNode, refNode) {
      const idx = this.children.indexOf(refNode);
      newNode.parentNode = this;
      if (idx === -1) this.children.push(newNode);
      else this.children.splice(idx, 0, newNode);
      return newNode;
    },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    removeEventListener() {},
    focus() {},
  };
}
const rootAppNode = makeNode("div");
rootAppNode.id = "app";
const srNode = makeNode("div");
srNode.id = "srStatus";
const toastNode = makeNode("div");
toastNode.id = "toastHost";
const docById = { app: rootAppNode, srStatus: srNode, toastHost: toastNode };
const winListeners = {};
const lsMap = new Map();

globalThis.window = {
  location: { pathname: "/", search: "", hash: "", origin: serverBase },
  history: { replaceState() {}, pushState() {} },
  addEventListener: (ev, fn) => (winListeners[ev] ||= []).push(fn),
  removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
};
globalThis.document = {
  body: rootAppNode,
  documentElement: { setAttribute: () => {} },
  activeElement: null,
  getElementById: (id) => docById[id] || findFirst(rootAppNode, "#" + id),
  querySelector: (sel) => findFirst(rootAppNode, sel),
  createElement: (tag) => {
    const n = makeNode(tag);
    n.classList._node = n;
    return n;
  },
  createElementNS: (_ns, tag) => {
    const n = makeNode(tag);
    n.classList._node = n;
    return n;
  },
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? ""), isConnected: true }),
  addEventListener() {},
  removeEventListener() {},
};
globalThis.localStorage = { getItem: (k) => lsMap.get(k) ?? null, setItem: (k, v) => lsMap.set(k, String(v)), removeItem: (k) => lsMap.delete(k) };
globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.EventSource = class { close() {} addEventListener() {} };

const all60Items = Array.from({ length: 60 }, (_, idx) => ({ id: "inb-" + idx, status: "pending", version: 1, summary: "Item " + idx, capability: "mail.send" }));
const canceledUrls = [];
let slowMemResolve = null;
let slowPage2Resolve = null;
let slowDeepTicketResolve = null;
let memReqCount = 0;
let inboxMode = "list60";
const origFetch = globalThis.fetch;

globalThis.fetch = async (url, opts = {}) => {
  const u = typeof url === "string" ? url : url.toString();
  if (u.includes("/cancel-countdown")) {
    canceledUrls.push(u);
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }
  if (u.startsWith("/api/tickets/dl-1")) {
    return new Promise((r) => {
      slowDeepTicketResolve = () => r(new Response(JSON.stringify({ ok: true, ticket: { id: "dl-1", status: "pending", summary: "DL" } }), { status: 200 }));
    });
  }
  if (u.startsWith("/api/inbox")) {
    const parsedU = new URL(u, "http://localhost");
    const off = Number(parsedU.searchParams.get("offset") || 0);
    const lim = Number(parsedU.searchParams.get("limit") || 50);
    if (inboxMode === "empty") {
      return new Response(JSON.stringify({ items: [], total: 0 }), { status: 200 });
    }
    if (off === 50 && lim === 50 && !slowPage2Resolve) {
      return new Promise((r) => {
        slowPage2Resolve = () => r(new Response(JSON.stringify({ items: all60Items.slice(50, 60), total: 60 }), { status: 200 }));
      });
    }
    return new Response(JSON.stringify({ items: all60Items.slice(off, off + lim), total: 60 }), { status: 200 });
  }
  if (u.startsWith("/api/memory") && u.includes("query=sameq")) {
    memReqCount += 1;
    const tag = memReqCount;
    if (tag === 1) {
      return new Promise((r) => {
        slowMemResolve = () => r(new Response(JSON.stringify({ memories: [{ id: "stale-sameq" }], total: 1, counts: {} }), { status: 200 }));
      });
    }
    return new Response(JSON.stringify({ memories: [{ id: "fresh-sameq" }], total: 1, counts: {} }), { status: 200 });
  }
  if (u.startsWith("/api/memory")) {
    return new Response(JSON.stringify({ memories: [{ id: "mem-default" }], total: 1, counts: {} }), { status: 200 });
  }
  return origFetch(u.startsWith("/") ? serverBase + u : u, opts);
};

const stateMod = await import("/state.js");
await import("/app.js");
const { state, refreshAll, loadMoreInbox, reloadMemories, triggerRender } = stateMod;
await new Promise((r) => setTimeout(r, 30));
state.authHeader = ${JSON.stringify(authHeaderVal)};
state.authRequired = false;

// 1. P0-9: Escape on stale #shellGraceBar does NOT cancel hidden active tk-other; re-syncs grace bar instead
const tFut = new Date(Date.now() + 9000).toISOString();
state.inbox = [{ id: "tk-stale", status: "countdown", version: 1, countdownUntil: tFut, summary: "Stale", capability: "mail.send" }];
triggerRender();
assert.equal(globalThis.document.getElementById("shellGraceBar")?.getAttribute("data-ticket-id"), "tk-stale");
state.inbox = [{ id: "tk-other", status: "countdown", version: 1, countdownUntil: tFut, summary: "Other Active", capability: "mail.send" }];
for (const fn of winListeners.keydown || []) {
  fn({ key: "Escape", preventDefault: () => {} });
}
await new Promise((r) => setTimeout(r, 20));
assert.equal(canceledUrls.length, 0);
assert.equal(globalThis.document.getElementById("shellGraceBar")?.getAttribute("data-ticket-id"), "tk-other");

// 2. P0-9: refreshAll deep-link path syncs #shellGraceBar BEFORE awaiting openTicketByDeepLink
inboxMode = "empty";
state.deepLinkTicketId = "dl-1";
const pDeep = refreshAll(false);
await new Promise((r) => setTimeout(r, 30));
assert.equal(globalThis.document.getElementById("shellGraceBar")?.getAttribute("data-ticket-id") || "", "");
slowDeepTicketResolve?.();
await pDeep;
inboxMode = "list60";

// 3. P1-15: Same-query fast refreshAll beats slow reloadMemories & slow reloadMemories cannot overwrite it
state.memoryFilter.query = "sameq";
const pSlowSameQ = reloadMemories();
await refreshAll(false);
assert.equal(state.memories[0]?.id, "fresh-sameq");
slowMemResolve?.();
await pSlowSameQ;
assert.equal(state.memories[0]?.id, "fresh-sameq");
state.memoryFilter.query = "";

// 4. P2-1: Slow loadMoreInbox overlapped by refreshAll preserves inboxLimit >= 100 and coalesced resync keeps all 60 items
await refreshAll(false);
assert.equal(state.inbox.length, 50);
const pMore = loadMoreInbox();
assert.equal(state.inboxLimit >= 100, true);
await refreshAll(false);
slowPage2Resolve?.();
await pMore;
await new Promise((r) => setTimeout(r, 40));
assert.equal(state.inbox.length, 60);

clearInterval(state.countdownTicker);
clearTimeout(state.sseReconnectTimer);
clearTimeout(state.sseDebounceTimer);
console.log("QA16B_UI_OK");
`;
    const out = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    assert.ok(out.includes("QA16B_UI_OK"));
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-17A. Round-7 Backend P0/P1/P2 regressions (redaction, yaml flow, dirfd/O_NONBLOCK, long IPC + dry-run forward, revoked families + post-body auth, CAS leases, L1 outcome_unknown, scheduler kill, versioned cancel/reject)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa17a-");
  const { dir: outsideDir } = makeQaEnv("mybee-qa17a-ext-");
  const { dir: longBaseDir, botsDir: longBotsDir } = makeQaEnv("mybee-qa17a-long-");
  const longDir = path.join(longBaseDir, "nested-" + "x".repeat(100));
  fs.mkdirSync(longDir, { recursive: true });

  const { preferMoreRedactedValue, restoreOrRejectMaskedValue } = await import("../src/vault.mjs");
  const { getBot } = await import("../src/bot-loader.mjs");
  const { withFileLock } = await import("../src/capabilities/files.mjs");

  const secretA = "tok-r7-alpha-9988";
  const secretB = "tok-r7-beta-7766";
  const remoteDeletedIds = [];
  let holdRecordGate = null;
  let holdRecordSeen = null;
  let failNextRecordAfterCreate = false;
  const orphanRemoteText = "Orphan remote rule tok-r7-alpha-9988 cleanup";
  const remoteRecords = [
    {
      id: "rem-r7-1",
      kind: "principle",
      state: "current",
      scope: mapScopeToRemote("bot:qa17-bot"),
      text: `Remote guidance mentioning ${secretA}`,
      condition: "",
    },
  ];

  const mockRemote = http.createServer((req, res) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (c) => { raw += c; });
    req.on("end", async () => {
      const rpc = JSON.parse(raw || "{}");
      const name = rpc?.params?.name;
      const args = rpc?.params?.arguments || {};
      if (name === "memory_record") {
        if (holdRecordGate) {
          holdRecordSeen?.();
          await holdRecordGate;
        }
        if (failNextRecordAfterCreate) {
          failNextRecordAfterCreate = false;
          remoteRecords.push({
            id: "rem-orphan-1",
            kind: "principle",
            state: "current",
            scope: args.scope,
            text: args.text,
            condition: args.condition || "",
            idempotencyKey: args.idempotencyKey,
          });
          res.writeHead(500, { "Content-Type": "application/json" });
          return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32000, message: "gateway timeout after insert" } }));
        }
        const newRec = {
          id: `rem-r7-new-${remoteRecords.length + 1}`,
          kind: args.kind || "principle",
          state: "current",
          scope: args.scope,
          text: args.text,
          condition: args.condition || "",
          idempotencyKey: args.idempotencyKey,
        };
        remoteRecords.push(newRec);
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify({ id: newRec.id }) }] } }));
      }
      if (name === "memory_search" || name === "memory_list") {
        const active = remoteRecords.filter((r) => r.state !== "withdrawn");
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify({ records: active }) }] } }));
      }
      if (name === "memory_delete") {
        remoteDeletedIds.push(args.id);
        for (const r of remoteRecords) {
          if (r.id === args.id) r.state = "withdrawn";
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: JSON.stringify({ deleted: true }) }] } }));
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: { content: [{ type: "text", text: "{}" }] } }));
    });
  });
  await new Promise((r) => mockRemote.listen(0, "127.0.0.1", r));

  writeBotYaml(
    botsDir,
    "qa17-bot",
    `id: qa17-bot
name: QA17봇
enabled: true
cli:
  primary: claude
capabilities:
  memory.recall: L0
  memory.propose_candidate: L1
  files.list: L0
  files.read: L0
  files.write_note: L1
  files.move: L1
  files.delete: L2
  mail.send: L2
`,
  );

  const cfg = makeQaConfig(dir, botsDir, {
    MYBEE_GMA_MCP_URL: `http://127.0.0.1:${mockRemote.address().port}/mcp`,
    MYBEE_GMA_MCP_TOKEN: "gma_tok_qa17",
    MYBEE_COUNTDOWN_MS: "5000",
  });
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    connectorsOverride: {
      mail: { connected: true, send: async (p) => ({ ok: true, id: "sent-17", ...p }) },
    },
  });
  app.vault._trackSecretValue("qa17.a", secretA);
  app.vault._trackSecretValue("qa17.b", secretB);

  let appLong = null;
  let appPersist = null;
  let fallbackSockDir = null;
  try {
    const info = await app.start({ enableScheduler: false });
    const appPort = info.port;
    const authHeader = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    // 1. P0-1 / P1-2 / P1-3 / Claude P2-3 / P2-4: Redact memory.recall before callback + taint on remote, propose_candidate pre-slice redaction, nested restore & proto block
    app.gma.record({ scope: "bot:qa17-bot", kind: "rule", text: `Local secret rule containing ${secretA}` });
    await app.gma.flushSync();
    const recallBot = getBot(app.db, "qa17-bot");
    const sessRecall = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: seedRun(app.db, "qa17-bot", "run-17-recall"), bot: recallBot }),
    );
    const spyRecalled = [];
    const origRecordRecall = app.broker.recordRecalledMemories.bind(app.broker);
    app.broker.recordRecalledMemories = (s, items) => {
      spyRecalled.push(...(items || []));
      return origRecordRecall(s, items);
    };
    let recallRes;
    try {
      recallRes = await app.broker.invokeCapability(sessRecall, "memory.recall", {
        query: `Remote ${secretA} ${"p".repeat(40)}`,
        scope: "bot:qa17-bot",
      });
    } finally {
      app.broker.recordRecalledMemories = origRecordRecall;
    }
    assert.equal(recallRes.status, "EXECUTED");
    assert.ok(spyRecalled.length >= 1);
    assert.equal(JSON.stringify(spyRecalled).includes(secretA), false);
    assert.equal(JSON.stringify(recallRes.data).includes(secretA), false);
    assert.equal(recallRes.summary.includes(secretA), false);
    assert.ok(sessRecall.taintedSources.some((s) => s.capability === "memory.recall" && String(s.excerpt || "").includes("Remote guidance")));
    assert.equal(sessRecall.taintedSources.some((s) => String(s.excerpt || "").includes(secretA)), false);
    assert.equal(app.db.prepare(`SELECT tainted FROM steps WHERE run_id = 'run-17-recall' AND capability = 'memory.recall'`).get()?.tainted, 1);

    const candRes = await app.broker.invokeCapability(sessRecall, "memory.propose_candidate", {
      text: `${"A".repeat(492)}${secretA}`,
      condition: `${"B".repeat(152)}${secretB}`,
      reason: `${"R".repeat(292)}${secretA}`,
      kind: "rule",
    });
    assert.equal(candRes.status, "EXECUTED");
    const candRow = app.db.prepare(`SELECT text, condition_text FROM gma_memories WHERE id = ?`).get(candRes.data.candidateId);
    const expRow = app.db.prepare(`SELECT raw_text FROM gma_experiences WHERE scope = 'bot:qa17-bot' ORDER BY rowid DESC LIMIT 1`).get();
    assert.equal(candRow.text.includes(secretA), false);
    assert.equal(candRow.condition_text.includes(secretB), false);
    assert.equal(String(expRow?.raw_text || "").includes(secretA), false);
    app.broker.closeRunSession(sessRecall.runToken);

    const coldVault = new BlindVault({ allowKeychain: false });
    const restoredNested = restoreOrRejectMaskedValue(
      coldVault,
      { nested: { apiKey: "RealNestedSecret17", label: "old" } },
      { nested: { apiKey: "[REDACTED_SECRET]", label: "new" } },
      { nested: { apiKey: "[REDACTED_SECRET]", label: "old" } },
    );
    assert.equal(restoredNested.nested.apiKey, "RealNestedSecret17");
    assert.equal(restoredNested.nested.label, "new");
    const maskedPref = preferMoreRedactedValue(coldVault, { k: "plain", x: "raw" }, { k: "[REDACTED_SECRET]", x: "raw" });
    assert.equal(maskedPref.k, "[REDACTED_SECRET]");
    assert.throws(
      () => restoreOrRejectMaskedValue(coldVault, { a: 1 }, JSON.parse('{"a":1,"__proto__":{"polluted":true}}')),
      (e) => e?.statusCode === 400,
    );

    // 2. P0-2 / P1-8 / P1-10: YAML flow rejection, array block, ext-* collision check, & individual kill preservation across reload
    writeBotYaml(botsDir, "ext-shadow", `id: ext-shadow\nname: ExtShadow\nallow_cloud: false\ncli:\n  primary: ollama\nruntime:\n  model: llama3.2\n`);
    loadBotsFromDir(app.db, botsDir);
    assert.equal(getBot(app.db, "ext-shadow")?.killed, false);
    // Corrupt ext-shadow YAML with invalid localOnly config -> without external_bots row it must halt
    writeBotYaml(botsDir, "ext-shadow", `id: ext-shadow\nname: ExtShadow\nallow_cloud: false\nruntime: {broken: true}\n`);
    try { loadBotsFromDir(app.db, botsDir); } catch { /* expected */ }
    assert.equal(getBot(app.db, "ext-shadow")?.killed, true);
    fs.rmSync(path.join(botsDir, "ext-shadow"), { recursive: true, force: true });
    app.db.prepare(`DELETE FROM bots WHERE id = 'ext-shadow'`).run();

    writeBotYaml(botsDir, "flow-bad-bot", `id: flow-bad-bot\nname: Flow\nallow_cloud: false\nruntime: {localOnly: true}\n`);
    try { loadBotsFromDir(app.db, botsDir); } catch { /* expected */ }
    assert.equal(getBot(app.db, "flow-bad-bot"), null);
    fs.rmSync(path.join(botsDir, "flow-bad-bot"), { recursive: true, force: true });

    writeBotYaml(botsDir, "arr-bad-bot", `id: arr-bad-bot\nname: Arr\nallow_cloud: false\nruntime:\n  - local\n`);
    assert.throws(() => loadBotsFromDir(app.db, botsDir), (e) => e?.code === "BOT_SECURITY_VIOLATION");
    assert.equal(getBot(app.db, "arr-bad-bot"), null);
    fs.rmSync(path.join(botsDir, "arr-bad-bot"), { recursive: true, force: true });

    app.scheduler.setBotState("qa17-bot", { killed: true });
    assert.throws(() => app.scheduler.setBotState("qa17-bot", { enabled: true }), (e) => e?.statusCode === 409);
    loadBotsFromDir(app.db, botsDir);
    assert.equal(getBot(app.db, "qa17-bot")?.killed, true);
    app.scheduler.setBotState("qa17-bot", { killed: false, enabled: true });

    // 3. P0-3 / P0-4 / P1-14 / P1-15 / P1-18: Confined Python helper dirfd ops, FIFO O_NONBLOCK, symlink block, & withFileLock serialization
    const fRunId = seedRun(app.db, "qa17-bot", "run-17-files");
    const sessFiles = app.broker.getSessionByToken(
      app.broker.openRunSession({ runId: fRunId, bot: getBot(app.db, "qa17-bot") }),
    );
    const wrNote = await app.broker.invokeCapability(sessFiles, "files.write_note", { path: "notes/r7.txt", content: "hello r7" });
    assert.equal(wrNote.status, "EXECUTED");
    const rdNote = await app.broker.invokeCapability(sessFiles, "files.read", { path: "notes/r7.txt" });
    assert.equal(rdNote.data.content, "hello r7");
    const mvNote = await app.broker.invokeCapability(sessFiles, "files.move", { fromPath: "notes/r7.txt", toPath: "archive/r7-moved.txt" });
    assert.equal(mvNote.status, "EXECUTED");
    assert.equal(fs.existsSync(path.join(cfg.workspaceRoot, "archive", "r7-moved.txt")), true);
    const lstNote = await app.broker.invokeCapability(sessFiles, "files.list", { dir: "archive" });
    assert.ok(lstNote.data.entries.some((e) => e.name === "r7-moved.txt"));

    if (process.platform !== "win32") {
      const fifoPath = path.join(cfg.workspaceRoot, "notes", "pipe-r7");
      await new Promise((resolve, reject) => execFile("mkfifo", [fifoPath], (err) => (err ? reject(err) : resolve())));
      await assert.rejects(
        () => app.broker.invokeCapability(sessFiles, "files.read", { path: "notes/pipe-r7" }),
        (e) => /regular|fifo|not a regular/i.test(String(e?.message || "")),
      );
      fs.unlinkSync(fifoPath);
    }

    const symLinkPath = path.join(cfg.workspaceRoot, "notes", "escape-dir");
    fs.symlinkSync(outsideDir, symLinkPath);
    await assert.rejects(
      () => app.broker.invokeCapability(sessFiles, "files.read", { path: "notes/escape-dir/anything.txt" }),
      (e) => /symlink|non-directory/i.test(String(e?.message || "")),
    );
    fs.unlinkSync(symLinkPath);
    app.broker.closeRunSession(sessFiles.runToken);

    let lockOrder = [];
    const lockTarget = path.join(cfg.workspaceRoot, "notes", "locked.json");
    await Promise.all([
      withFileLock(lockTarget, async () => {
        lockOrder.push("start1");
        await new Promise((r) => setTimeout(r, 25));
        lockOrder.push("end1");
      }),
      withFileLock(lockTarget, async () => {
        lockOrder.push("start2");
        lockOrder.push("end2");
      }),
    ]);
    assert.deepEqual(lockOrder, ["start1", "end1", "start2", "end2"]);

    // 4. P1-4 / P1-5 / P1-6: Persistent ui_revoked_families, post-body re-auth, isGlobalKillActive with kv_meta='0', scheduler kill 'interrupted'
    const l1 = await fetch(`http://127.0.0.1:${appPort}/api/auth/login`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ remember: true }),
    });
    const ck1 = (l1.headers.get("set-cookie") || "").split(";")[0];
    const lo1 = await fetch(`http://127.0.0.1:${appPort}/api/auth/logout`, {
      method: "POST",
      headers: { Cookie: ck1, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(lo1.status, 200);
    assert.ok(app.db.prepare(`SELECT COUNT(*) AS c FROM ui_revoked_families`).get().c >= 1);

    await app.stop();
    appPersist = createKernelApp(cfg, {
      allowKeychain: false,
      connectorsOverride: { mail: { connected: true, send: async (p) => ({ ok: true, id: "sent-17", ...p }) } },
    });
    appPersist.vault._trackSecretValue("qa17.a", secretA);
    appPersist.vault._trackSecretValue("qa17.b", secretB);
    const persistInfo = await appPersist.start({ enableScheduler: false });
    const replayAfterRestart = await fetch(`http://127.0.0.1:${persistInfo.port}/api/overview`, { headers: { Cookie: ck1 } });
    assert.equal(replayAfterRestart.status, 401);

    // Post-body re-auth: revoke cookie while request body streams in chunks
    const l2 = await fetch(`http://127.0.0.1:${persistInfo.port}/api/auth/login`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ remember: true }),
    });
    const ck2 = (l2.headers.get("set-cookie") || "").split(";")[0];
    const postBodyRes = await new Promise((resolve, reject) => {
      const r = http.request(
        {
          host: "127.0.0.1",
          port: persistInfo.port,
          path: "/api/memory/record",
          method: "POST",
          headers: { Cookie: ck2, "Content-Type": "application/json" },
        },
        (res) => {
          let b = "";
          res.on("data", (c) => { b += c; });
          res.on("end", () => resolve({ status: res.statusCode, body: b }));
        },
      );
      r.on("error", reject);
      r.write('{"text":"Mid-body revoked');
      setTimeout(async () => {
        await fetch(`http://127.0.0.1:${persistInfo.port}/api/auth/logout`, {
          method: "POST",
          headers: { Cookie: ck2, "Content-Type": "application/json" },
          body: "{}",
        });
        r.end('"}');
      }, 30);
    });
    assert.equal(postBodyRes.status, 401);

    // P1-6: kv_meta='0' overrides leftover individual killed=1 rows for isGlobalKillActive
    appPersist.db.prepare(`UPDATE bots SET killed = 1, killed_by = 'individual', enabled = 0 WHERE id = 'qa17-bot'`).run();
    appPersist.db.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES ('global_kill_active', '0', ?)`).run(new Date().toISOString());
    assert.equal(isGlobalKillActive(appPersist.db), false);
    appPersist.scheduler.setBotState("qa17-bot", { killed: false, enabled: true });

    // P1-6: Scheduler kill abort records 'interrupted' without incrementing consecutive_errors
    const errsBeforeKill = Number(appPersist.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa17-bot'`).get().consecutive_errors || 0);
    let killTriggerTimer = null;
    appPersist.scheduler.mockCliHandler = async ({ signal }) =>
      new Promise((_res, rej) => {
        killTriggerTimer = setTimeout(() => {
          killTriggerTimer = null;
          appPersist.scheduler.setBotState("qa17-bot", { killed: true });
        }, 40);
        signal.addEventListener(
          "abort",
          () => {
            if (killTriggerTimer) {
              clearTimeout(killTriggerTimer);
              killTriggerTimer = null;
            }
            rej(Object.assign(new Error("aborted"), { code: "BOT_ABORTED" }));
          },
          { once: true },
        );
      });
    try {
      await assert.rejects(() => appPersist.scheduler.runBot("qa17-bot", { triggerType: "manual" }));
      const lastKillRun = appPersist.db.prepare(`SELECT status FROM runs WHERE bot_id = 'qa17-bot' ORDER BY started_at DESC LIMIT 1`).get();
      const errsAfterKill = Number(appPersist.db.prepare(`SELECT consecutive_errors FROM bots WHERE id = 'qa17-bot'`).get().consecutive_errors || 0);
      assert.equal(lastKillRun?.status, "interrupted");
      assert.equal(errsAfterKill, errsBeforeKill);
    } finally {
      if (killTriggerTimer) clearTimeout(killTriggerTimer);
      appPersist.scheduler.mockCliHandler = null;
      appPersist.scheduler.setBotState("qa17-bot", { killed: false, enabled: true });
    }

    // 5. P1-17: L1 post-exec DB failure marks 'outcome_unknown' & throws L1_OUTCOME_UNKNOWN
    const sessL1 = appPersist.broker.getSessionByToken(
      appPersist.broker.openRunSession({ runId: seedRun(appPersist.db, "qa17-bot", "run-17-l1fail"), bot: getBot(appPersist.db, "qa17-bot") }),
    );
    appPersist.db.exec(`CREATE TRIGGER block_l1_step_exec BEFORE UPDATE OF status ON steps WHEN NEW.status = 'completed' BEGIN SELECT RAISE(FAIL, 'step update db err'); END;`);
    try {
      await assert.rejects(
        () => appPersist.broker.invokeCapability(sessL1, "files.write_note", { path: "notes/l1-fail.txt", content: "written-disk" }),
        (e) => e?.code === "L1_OUTCOME_UNKNOWN" || String(e?.message || "").includes("outcome_unknown"),
      );
      const ouStep = appPersist.db.prepare(`SELECT status FROM steps WHERE run_id = 'run-17-l1fail'`).get();
      assert.equal(ouStep?.status, "outcome_unknown");
      assert.equal(fs.readFileSync(path.join(cfg.workspaceRoot, "notes", "l1-fail.txt"), "utf8"), "written-disk");
    } finally {
      appPersist.db.exec(`DROP TRIGGER IF EXISTS block_l1_step_exec;`);
      appPersist.broker.closeRunSession(sessL1.runToken);
    }

    // 6. P1-11 / P1-12: sync_lease_token CAS + orphan delete reconciliation
    let unlockSync17;
    holdRecordGate = new Promise((r) => { unlockSync17 = r; });
    const seenPromise = new Promise((r) => { holdRecordSeen = r; });
    const casMem = appPersist.gma.record({ scope: "bot:qa17-bot", kind: "rule", text: "CAS lease guard rule" });
    await seenPromise;
    appPersist.db.prepare(`UPDATE gma_memories SET sync_lease_token = 'stolen-lease-token' WHERE id = ?`).run(casMem.id);
    unlockSync17();
    await Promise.allSettled([...appPersist.gma._syncTasks]);
    const casRow = appPersist.db.prepare(`SELECT sync_lease_token, remote_id, sync_status FROM gma_memories WHERE id = ?`).get(casMem.id);
    assert.equal(casRow.sync_lease_token, "stolen-lease-token");
    assert.equal(casRow.remote_id, "");
    assert.notEqual(casRow.sync_status, "synced");
    holdRecordGate = null;
    appPersist.db.prepare(`DELETE FROM gma_memories WHERE id = ?`).run(casMem.id);

    // Orphan delete reconcile after record failure post-create
    failNextRecordAfterCreate = true;
    const orphMem = appPersist.gma.record({ scope: "bot:qa17-bot", kind: "rule", text: orphanRemoteText });
    await Promise.allSettled([...appPersist.gma._syncTasks]);
    assert.equal(appPersist.db.prepare(`SELECT sync_status, remote_id FROM gma_memories WHERE id = ?`).get(orphMem.id).sync_status, "sync_failed");
    remoteDeletedIds.length = 0;
    appPersist.gma.withdraw(orphMem.id, "orphan withdraw");
    await appPersist.gma.flushSync();
    assert.ok(remoteDeletedIds.includes("rem-orphan-1"));
    assert.equal(appPersist.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(orphMem.id).sync_status, "withdrawn_synced");

    // 7. P1-19 / P2-7: expectedVersion CAS on /cancel-countdown & /reject, plus display snapshot columns
    const sessTkt = appPersist.broker.getSessionByToken(
      appPersist.broker.openRunSession({ runId: seedRun(appPersist.db, "qa17-bot", "run-17-tkt"), bot: getBot(appPersist.db, "qa17-bot") }),
    );
    const propMail = await appPersist.broker.invokeCapability(sessTkt, "mail.send", {
      to: `${secretA}@corp.example`,
      subject: `Subj ${secretA}`,
      body: `Body ${secretB}`,
    });
    appPersist.broker.closeRunSession(sessTkt.runToken);
    const tktDb = appPersist.db.prepare(`SELECT display_title, display_summary, raw_display_payload_json FROM action_tickets WHERE id = ?`).get(propMail.ticketId);
    assert.equal(String(tktDb.display_title).includes(secretA), false);
    assert.equal(String(tktDb.display_summary).includes(secretA), false);
    assert.equal(String(tktDb.raw_display_payload_json).includes(secretB), false);

    const appBaseUrl = `http://127.0.0.1:${persistInfo.port}`;
    const cdRes = await fetch(`${appBaseUrl}/api/tickets/${propMail.ticketId}/approve`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ delayMs: 25000, expectedVersion: 1 }),
    }).then((r) => r.json());
    assert.equal(cdRes.ticket.status, "countdown");
    assert.equal(cdRes.ticket.version, 2);

    const staleCancel = await fetch(`${appBaseUrl}/api/tickets/${propMail.ticketId}/cancel-countdown`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ expectedVersion: 999 }),
    });
    assert.equal(staleCancel.status, 409);
    assert.equal(appPersist.broker.getTicket(propMail.ticketId).status, "countdown");

    const okCancel = await fetch(`${appBaseUrl}/api/tickets/${propMail.ticketId}/cancel-countdown`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ expectedVersion: 2 }),
    });
    assert.equal(okCancel.status, 200);
    assert.equal(appPersist.broker.getTicket(propMail.ticketId).version, 3);

    const staleReject = await fetch(`${appBaseUrl}/api/tickets/${propMail.ticketId}/reject`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ reason: "stale check", expectedVersion: 1 }),
    });
    assert.equal(staleReject.status, 409);

    const okReject = await fetch(`${appBaseUrl}/api/tickets/${propMail.ticketId}/reject`, {
      method: "POST",
      headers: authHeader,
      body: JSON.stringify({ reason: "done", expectedVersion: 3 }),
    });
    assert.equal(okReject.status, 200);

    // 8. P0-5 / P1-20: Long dataDir falls back ipcSocketPath <= 103 bytes, binds 0600 with X-MyBee-Listen-Port, & CLI dry-run forwards via IPC
    writeBotYaml(longBotsDir, "qa17-longbot", `id: qa17-longbot\nname: LongIPC\nenabled: true\ncli:\n  primary: claude\n`);
    const longCfg = makeQaConfig(longDir, longBotsDir);
    fallbackSockDir = path.dirname(longCfg.ipcSocketPath);
    assert.ok(Buffer.byteLength(longCfg.ipcSocketPath, "utf8") <= 103);
    appLong = createKernelApp(longCfg, { allowKeychain: false });
    const longInfo = await appLong.start({ enableScheduler: false });
    assert.ok(longInfo.ipcSocketPath);
    assert.equal(fs.lstatSync(longInfo.ipcSocketPath).mode & 0o777, 0o600);

    const ipcHealth = await new Promise((resolve, reject) => {
      const rq = http.request({ socketPath: longInfo.ipcSocketPath, path: "/healthz", method: "GET" }, (rs) => {
        let b = "";
        rs.on("data", (c) => { b += c; });
        rs.on("end", () => resolve({ status: rs.statusCode, portHdr: rs.headers["x-mybee-listen-port"], data: JSON.parse(b || "{}") }));
      });
      rq.on("error", reject);
      rq.end();
    });
    assert.equal(ipcHealth.status, 200);
    assert.equal(ipcHealth.portHdr, String(longInfo.port));

    appLong.scheduler.mockCliHandler = async () => ({ stdout: "DRY_OK", stderr: "" });
    const cliDryRun = await runCliAsync(["dry-run", "qa17-longbot", "IPC 포워딩 확인"], {
      MYBEE_DATA_DIR: longDir,
      MYBEE_BOTS_DIR: longBotsDir,
      MYBEE_PORT: String(longInfo.port),
      MYBEE_API_TOKEN: longCfg.apiToken,
    });
    assert.equal(cliDryRun.code, 0, cliDryRun.stderr);
    const forwardedRun = JSON.parse(cliDryRun.stdout);
    assert.equal(Boolean(forwardedRun.dry_run || forwardedRun.dryRun), true);
    const dbLongRun = appLong.db.prepare(`SELECT trigger_type FROM runs WHERE id = ?`).get(forwardedRun.id);
    assert.ok(dbLongRun);
    assert.notEqual(dbLongRun.trigger_type, "cli");
  } finally {
    if (appLong) await appLong.stop().catch(() => {});
    if (fallbackSockDir && path.basename(fallbackSockDir).startsWith("mybee-") && fallbackSockDir !== longDir) {
      fs.rmSync(fallbackSockDir, { recursive: true, force: true });
    }
    if (appPersist) await appPersist.stop().catch(() => {});
    await app.stop().catch(() => {});
    mockRemote.closeAllConnections?.();
    await new Promise((r) => mockRemote.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
    fs.rmSync(longBaseDir, { recursive: true, force: true });
  }
});

test("QA-17B. Round-7 UI P1-4 logout warning/retry, P1-19 expectedVersion cancel/reject & Escape check, P2-1 navSeq guard, P2-2 runCache eviction", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa17b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  writeBotYaml(botsDir, "qa17b-bot", `id: qa17b-bot\nname: UI7\nrole: UI\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`);
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false });
  try {
    const info = await app.start({ enableScheduler: false });
    const serverBase = `http://127.0.0.1:${info.port}`;
    const authHeaderVal = `Bearer ${cfg.apiToken}`;

    const childScript = `
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { registerHooks } from "node:module";

const uiDir = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(serverBase)};

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("/")) {
      const target = path.join(uiDir, specifier.slice(1));
      if (fs.existsSync(target)) {
        return { shortCircuit: true, url: "file://" + target };
      }
    }
    return nextResolve(specifier, context);
  },
});

function matchSel(node, sel) {
  if (!node || typeof node !== "object" || node.nodeType === 3) return false;
  if (sel.startsWith("#")) return node.id === sel.slice(1) || node.attrs?.id === sel.slice(1);
  if (sel.startsWith(".")) return String(node.className || "").split(/\\s+/).includes(sel.slice(1));
  return String(node.tagName || "").toLowerCase() === sel.toLowerCase();
}
function findFirst(node, sel) {
  if (!node || typeof node !== "object" || node.nodeType === 3) return null;
  if (matchSel(node, sel)) return node;
  for (const ch of node.children || []) {
    const hit = findFirst(ch, sel);
    if (hit) return hit;
  }
  return null;
}
function makeNode(tag) {
  return {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    id: "",
    className: "",
    textContent: "",
    hidden: false,
    disabled: false,
    value: "",
    checked: false,
    attrs: {},
    style: {},
    dataset: {},
    children: [],
    listeners: {},
    classList: {
      add(...cs) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        for (const c of cs) set.add(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      remove(...cs) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        for (const c of cs) set.delete(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      toggle(c, f) {
        const set = new Set(String(this._node?.className || "").split(/\\s+/).filter(Boolean));
        const has = set.has(c);
        if (f === undefined ? !has : Boolean(f)) set.add(c);
        else set.delete(c);
        if (this._node) this._node.className = [...set].join(" ");
      },
      contains(c) {
        return String(this._node?.className || "").split(/\\s+/).includes(c);
      },
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "id") this.id = String(v);
    },
    getAttribute(k) {
      return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null;
    },
    removeAttribute(k) {
      delete this.attrs[k];
    },
    hasAttribute(k) {
      return Object.hasOwn(this.attrs, k);
    },
    appendChild(c) {
      if (c) {
        c.parentNode = this;
        this.children.push(c);
      }
      return c;
    },
    replaceChildren(...cs) {
      this.children = [];
      for (const c of cs) this.appendChild(c);
    },
    replaceWith(nextNode) {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) {
        nextNode.parentNode = this.parentNode;
        this.parentNode.children.splice(idx, 1, nextNode);
      }
    },
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx !== -1) this.parentNode.children.splice(idx, 1);
    },
    contains(target) {
      if (target === this) return true;
      return this.children.some((c) => c.contains?.(target));
    },
    closest() { return null; },
    querySelector(sel) {
      for (const ch of this.children) {
        const hit = findFirst(ch, sel);
        if (hit) return hit;
      }
      return null;
    },
    querySelectorAll() { return []; },
    insertBefore(newNode, refNode) {
      const idx = this.children.indexOf(refNode);
      newNode.parentNode = this;
      if (idx === -1) this.children.push(newNode);
      else this.children.splice(idx, 0, newNode);
      return newNode;
    },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    removeEventListener() {},
    focus() {},
  };
}
const rootAppNode = makeNode("div");
rootAppNode.id = "app";
const srNode = makeNode("div");
srNode.id = "srStatus";
const toastNode = makeNode("div");
toastNode.id = "toastHost";
const docById = { app: rootAppNode, srStatus: srNode, toastHost: toastNode };
const winListeners = {};
const lsMap = new Map();

globalThis.window = {
  location: { pathname: "/", search: "", hash: "", origin: serverBase },
  history: { replaceState() {}, pushState() {} },
  addEventListener: (ev, fn) => (winListeners[ev] ||= []).push(fn),
  removeEventListener() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }),
};
globalThis.document = {
  body: rootAppNode,
  documentElement: { setAttribute: () => {} },
  activeElement: null,
  getElementById: (id) => docById[id] || findFirst(rootAppNode, "#" + id),
  querySelector: (sel) => findFirst(rootAppNode, sel),
  createElement: (tag) => {
    const n = makeNode(tag);
    n.classList._node = n;
    return n;
  },
  createElementNS: (_ns, tag) => {
    const n = makeNode(tag);
    n.classList._node = n;
    return n;
  },
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t ?? ""), isConnected: true }),
  addEventListener() {},
  removeEventListener() {},
};
globalThis.localStorage = { getItem: (k) => lsMap.get(k) ?? null, setItem: (k, v) => lsMap.set(k, String(v)), removeItem: (k) => lsMap.delete(k) };
globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.EventSource = class { close() {} addEventListener() {} };

let logoutFailOnce = true;
const logoutHeaders = [];
const cancelCalls = [];
const rejectCalls = [];
let conflictNextCancel = false;
let conflictNextReject = false;
let inboxItemsMock = [];
let resolveSlowRun = null;
const origFetch = globalThis.fetch;

globalThis.fetch = async (url, opts = {}) => {
  const u = typeof url === "string" ? url : url.toString();
  if (u === "/api/auth/logout") {
    logoutHeaders.push(opts.headers?.Authorization || "");
    if (logoutFailOnce) {
      logoutFailOnce = false;
      return new Response(JSON.stringify({ error: "db write failed" }), { status: 500 });
    }
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  }
  if (u.includes("/cancel-countdown")) {
    const parsedBody = opts.body ? JSON.parse(opts.body) : {};
    cancelCalls.push({ u, body: parsedBody });
    if (conflictNextCancel) {
      conflictNextCancel = false;
      return new Response(JSON.stringify({ error: "version conflict" }), { status: 409 });
    }
    return new Response(JSON.stringify({ ok: true, ticket: { id: "tk-cd", status: "pending", version: 3 } }), { status: 200 });
  }
  if (u.includes("/reject")) {
    const parsedBody = opts.body ? JSON.parse(opts.body) : {};
    rejectCalls.push({ u, body: parsedBody });
    if (conflictNextReject) {
      conflictNextReject = false;
      return new Response(JSON.stringify({ error: "version conflict" }), { status: 409 });
    }
    return new Response(JSON.stringify({ ok: true, memory: null }), { status: 200 });
  }
  if (u === "/api/runs/run-slow") {
    return new Promise((r) => {
      resolveSlowRun = () =>
        r(
          new Response(
            JSON.stringify({
              ok: true,
              run: { id: "run-slow", bot_id: "qa17b-bot", status: "waiting" },
              tickets: [{ id: "tk-from-slow", runId: "run-slow", status: "pending", version: 1, summary: "Slow Run Ticket" }],
            }),
            { status: 200 },
          ),
        );
    });
  }
  if (u.startsWith("/api/inbox")) {
    return new Response(JSON.stringify({ items: inboxItemsMock, total: inboxItemsMock.length }), { status: 200 });
  }
  if (u.startsWith("/api/memory")) {
    return new Response(JSON.stringify({ memories: [], total: 0, counts: {} }), { status: 200 });
  }
  return origFetch(u.startsWith("/") ? serverBase + u : u, opts);
};

const stateMod = await import("/state.js");
const modalsMod = await import("/modals.js");
await import("/app.js");
const {
  state,
  handleLogout,
  handleCancelCountdown,
  handleRejectTicket,
  openWorkspaceForRun,
  navigateTo,
  refreshAll,
  patchTicketInCaches,
  getActiveCountdownTickets,
  triggerRender,
} = stateMod;
await new Promise((r) => setTimeout(r, 30));
state.authHeader = ${JSON.stringify(authHeaderVal)};
state.authRequired = false;

// 1. P1-4: Logout failure sets warning + retry header and renders retry button in login gate
const ok1 = await handleLogout();
assert.equal(ok1, false);
assert.equal(state.authRequired, true);
assert.ok(state.logoutWarning && state.logoutWarning.length > 0);
assert.equal(state.pendingLogoutRetryAuth, ${JSON.stringify(authHeaderVal)});
const loginDom = modalsMod.renderLoginScreen();
const retryBtn = findFirst(loginDom, "#retryLogoutBtn");
assert.ok(findFirst(loginDom, "#logoutWarningBanner"));
assert.ok(retryBtn);
await retryBtn.listeners.click[0]();
assert.equal(logoutHeaders.length, 2);
assert.equal(logoutHeaders[1], ${JSON.stringify(authHeaderVal)});
assert.equal(state.logoutWarning, null);
assert.equal(state.pendingLogoutRetryAuth, "");

// Restore authenticated state for next UI checks
state.authHeader = ${JSON.stringify(authHeaderVal)};
state.authRequired = false;

// 2. P1-19: expectedVersion sent on cancel/reject & Escape checks data-ticket-version before cancelling
conflictNextCancel = true;
await handleCancelCountdown("tk-v", 5);
assert.equal(cancelCalls[0].body.expectedVersion, 5);
conflictNextReject = true;
await handleRejectTicket("tk-r", 6);
assert.equal(rejectCalls[0].body.expectedVersion, 6);

const tFut = new Date(Date.now() + 9000).toISOString();
inboxItemsMock = [{ id: "tk-cd", status: "countdown", version: 1, countdownUntil: tFut, summary: "CD", capability: "mail.send" }];
state.inbox = [...inboxItemsMock];
triggerRender();
assert.equal(globalThis.document.getElementById("shellGraceBar")?.getAttribute("data-ticket-version"), "1");
// Mutate state version to 2 without re-rendering DOM -> Escape sees version mismatch & resyncs bar without sending cancel
state.inbox = [{ id: "tk-cd", status: "countdown", version: 2, countdownUntil: tFut, summary: "CD", capability: "mail.send" }];
inboxItemsMock = [...state.inbox];
const beforeEscCount = cancelCalls.length;
for (const fn of winListeners.keydown || []) fn({ key: "Escape", preventDefault: () => {} });
await new Promise((r) => setTimeout(r, 10));
assert.equal(cancelCalls.length, beforeEscCount);
assert.equal(globalThis.document.getElementById("shellGraceBar")?.getAttribute("data-ticket-version"), "2");
// Now versions match (v2) -> Escape cancels with expectedVersion: 2
for (const fn of winListeners.keydown || []) fn({ key: "Escape", preventDefault: () => {} });
await new Promise((r) => setTimeout(r, 20));
assert.equal(cancelCalls.length, beforeEscCount + 1);
assert.equal(cancelCalls[cancelCalls.length - 1].body.expectedVersion, 2);

// 3. P2-1: Slow openWorkspaceForRun beaten by navigateTo("routines") must NOT revert view or overwrite selection
state.selectedTicketId = null;
const slowNavP = openWorkspaceForRun("run-slow");
assert.equal(state.view, "workspace");
navigateTo("routines");
assert.equal(state.view, "routines");
resolveSlowRun?.();
await slowNavP;
assert.equal(state.view, "routines");
assert.equal(state.selectedTicketId, null);

// 4. P2-2: Stale countdown in runCache gets removed by SSE patch and/or complete inbox refreshAll
state.inbox = [];
inboxItemsMock = [];
state.runCache.set("run-cached-ghost", {
  run: { id: "run-cached-ghost" },
  tickets: [{ id: "tk-ghost", runId: "run-cached-ghost", status: "countdown", version: 1, countdownUntil: tFut, summary: "Ghost", capability: "mail.send" }],
});
assert.equal(getActiveCountdownTickets().length, 1);
patchTicketInCaches({ id: "tk-ghost", runId: "run-cached-ghost", status: "executed", version: 2 });
assert.equal(getActiveCountdownTickets().length, 0);

// Also test runCache eviction on complete /api/inbox refreshAll when countdown ticket disappeared from server inbox
state.runCache.set("run-cached-ghost2", {
  run: { id: "run-cached-ghost2" },
  tickets: [{ id: "tk-ghost2", runId: "run-cached-ghost2", status: "countdown", version: 1, countdownUntil: tFut, summary: "Ghost2", capability: "mail.send" }],
});
assert.equal(getActiveCountdownTickets().length, 1);
await refreshAll(true);
assert.equal(state.runCache.has("run-cached-ghost2"), false);
assert.equal(getActiveCountdownTickets().length, 0);
assert.equal(globalThis.document.getElementById("shellGraceBar"), null);

clearInterval(state.countdownTicker);
clearTimeout(state.sseReconnectTimer);
clearTimeout(state.sseDebounceTimer);
console.log("QA17B_UI_OK");
`;
    const out = await new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    assert.ok(out.includes("QA17B_UI_OK"));
  } finally {
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-18A. Round-8 Backend P0/P1/P2 hardening (legacy masking, YAML tabs/proto, array/short secrets, L1 pre-exec recovery, PID skip, GMA reconcile, IPC proof, logout retryToken/DoS, scheduler deferred/legacy, timeout unknown)", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa18a-");
  const { withFileLock } = await import("../src/capabilities/files.mjs");
  const httpMod = await import("node:http");
  const netMod = await import("node:net");
  const cryptoMod = await import("node:crypto");
  const { spawn } = await import("node:child_process");

  writeBotYaml(
    botsDir,
    "qa18-bot",
    "id: qa18-bot\nname: QA18\nrole: Hardening\ncli:\n  primary: claude\ncapabilities:\n  files.read: L0\n  files.write_note: L1\n  files.move: L2\n  mail.label: L1\n  mail.send: L2\n  calendar.propose_event: L2\n  context.recent_activity: L0\n",
  );
  writeBotYaml(
    botsDir,
    "local-tab-ok",
    "id: local-tab-ok\nname: LocalTabOk\nallow_cloud:\tfalse\ncli:\n  primary: ollama\n",
  );
  // Invalid YAML variants (tab indentation, missing colon, inline JSON __proto__) must all fail & halt without cloud fallback
  writeBotYaml(botsDir, "bad-tab-indent", "id: bad-tab-indent\ncli:\n\tprimary: claude\n");
  writeBotYaml(botsDir, "bad-nocolon", "id: bad-nocolon\nbogus_line_no_colon\n");
  writeBotYaml(botsDir, "bad-proto-json", 'id: bad-proto-json\ncapabilities: {"__proto__": {"hack": "L1"}}\n');

  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "qa18.old_secret": "OLD_SECRET_V1_999",
      "qa18.pin4": "4829",
      "qa18.tag3": "x9k",
    },
  });
  let dummyChild = null;
  let rogueApp1 = null;
  let rogueApp2 = null;
  try {
    const info = await app.start({ enableScheduler: false });
    const baseUrl = `http://127.0.0.1:${info.port}`;
    const authHeader = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    // 1. YAML P0-2 / Gemini P2-2: tab-after-colon worked while tab-indent / no-colon / __proto__ failed & pre-existing allow_cloud=false halted cleanly
    const goodBot = getBot(app.db, "local-tab-ok");
    assert.ok(goodBot);
    assert.equal(goodBot.config?.allowCloud, false);
    assert.equal(goodBot.killed, false);
    for (const badId of ["bad-tab-indent", "bad-nocolon", "bad-proto-json"]) {
      assert.equal(getBot(app.db, badId), null, `${badId} must not be loaded when invalid`);
    }
    const quarantineBotDir = writeBotYaml(botsDir, "quarantine-tab", "id: quarantine-tab\nname: QTab\nallow_cloud: false\ncli:\n  primary: ollama\n");
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    assert.equal(getBot(app.db, "quarantine-tab").killed, false);
    fs.writeFileSync(path.join(quarantineBotDir, "bot.yaml"), "id: quarantine-tab\nname: QTab\nallow_cloud:\tfalse\ncli:\n\tprimary: claude\n", "utf8");
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    const qRow = app.db.prepare(`SELECT enabled, killed FROM bots WHERE id = 'quarantine-tab'`).get();
    assert.equal(qRow.killed, 1);
    assert.equal(qRow.enabled, 0);

    // 2. Short secrets (Claude #5) + Composite array reorder rejection (Codex R8 P1 #3)
    const redShort = app.vault.redactOutput("PIN is 4829, token=x9k, order=48290");
    assert.ok(redShort.includes("[REDACTED_SECRET]"));
    assert.equal(redShort.includes("4829,"), false);
    assert.equal(redShort.includes("x9k"), false);
    assert.equal(redShort.includes("48290"), true);
    assert.equal(app.vault.isTrackedSecretInsensitive("4829"), true);

    const runArr = seedRun(app.db, "qa18-bot", "run-arr-18");
    const arrTicket = app.broker._createTicket({
      runId: runArr,
      botId: "qa18-bot",
      capability: "files.move",
      title: "배열 편집",
      summary: "순서 변조 차단",
      rawPayload: {
        items: [
          { id: "first", secretKey: "OLD_SECRET_V1_999" },
          { id: "second", secretKey: "SECOND_SAFE_VAL" },
        ],
      },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    await assert.rejects(
      () =>
        app.broker.approveTicket(arrTicket.id, {
          editedPayload: { items: [{ id: "second", secretKey: "[REDACTED_SECRET]" }] },
          delayMs: 0,
        }),
      (e) => e?.statusCode === 400,
    );

    // 3. Legacy unverified GMA + Broker Ticket masking after secret rotation (Codex P0-1, P1-1)
    const legMem = app.gma.record({
      kind: "rule",
      scope: "bot:qa18-bot",
      text: "항상 OLD_SECRET_V1_999 키를 사용 금지",
      condition: "OLD_SECRET_V1_999",
    });
    const legTk = app.broker._createTicket({
      runId: runArr,
      botId: "qa18-bot",
      capability: "mail.send",
      title: "구버전 OLD_SECRET_V1_999 제목",
      summary: "구버전 OLD_SECRET_V1_999 요약",
      rawPayload: { to: "a@example.com", subject: "OLD_SECRET_V1_999", body: "OLD_SECRET_V1_999" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    const legDecidedTk = app.broker._createTicket({
      runId: runArr,
      botId: "qa18-bot",
      capability: "mail.send",
      title: "결정 구버전 OLD_SECRET_V1_999 제목",
      summary: "결정 구버전 OLD_SECRET_V1_999 요약",
      rawPayload: { to: "b@example.com", subject: "OLD_SECRET_V1_999", body: "OLD_SECRET_V1_999" },
      riskSignals: [],
      evidenceRefs: [],
      recalledMemories: [],
    });
    // Wipe display/sync columns on disk to simulate pre-v0.3.1 legacy rows
    app.db
      .prepare(`UPDATE gma_memories SET remote_sync_payload_json = NULL WHERE id = ?`)
      .run(legMem.id);
    app.db
      .prepare(
        `UPDATE action_tickets SET raw_display_payload_json = NULL, edited_display_payload_json = NULL, display_title = NULL, display_summary = NULL WHERE id IN (?, ?)`,
      )
      .run(legTk.id, legDecidedTk.id);
    app.db.prepare(`UPDATE action_tickets SET status = 'rejected' WHERE id = ?`).run(legDecidedTk.id);

    // Re-open app with rotated/empty vault (no OLD_SECRET_V1_999)
    await app.stop();
    const appRot = createKernelApp(cfg, { allowKeychain: false, vaultOverrides: {} });
    await appRot.start({ enableScheduler: false });
    try {
      const rotRecalled = appRot.gma.redactMemoriesForDisplay(await appRot.gma.recallContext({ scope: "bot:qa18-bot", query: "키" }));
      const legFound = rotRecalled.items.find((m) => m.id === legMem.id);
      assert.ok(legFound);
      assert.equal(legFound.text, "[REDACTED_LEGACY_UNVERIFIED]");
      assert.equal(legFound.condition, "[REDACTED_LEGACY_UNVERIFIED]");

      const rotCtx = await appRot.scheduler.contextAssembler.assembleForRun({
        db: appRot.db,
        gma: appRot.gma,
        bot: getBot(appRot.db, "qa18-bot"),
        userInstruction: "키",
      });
      assert.equal(JSON.stringify(rotCtx).includes("OLD_SECRET_V1_999"), false);

      const rotTk = appRot.broker.getTicket(legTk.id);
      assert.equal(rotTk.title, "[REDACTED_LEGACY_UNVERIFIED]");
      assert.equal(rotTk.summary, "[REDACTED_LEGACY_UNVERIFIED]");
      assert.equal(JSON.stringify(rotTk.rawPayload).includes("OLD_SECRET_V1_999"), false);
      assert.equal(rotTk.rawPayload.subject, "[REDACTED_LEGACY_UNVERIFIED]");

      const actTok = appRot.broker.openRunSession({
        runId: seedRun(appRot.db, "qa18-bot", "run-act-rot"),
        bot: getBot(appRot.db, "qa18-bot"),
      });
      const actSess = appRot.broker.getSessionByToken(actTok);
      const actOut = await appRot.broker.invokeCapability(actSess, "context.recent_activity", { limit: 10 });
      appRot.broker.closeRunSession(actTok);
      const actText = JSON.stringify(actOut);
      assert.equal(actText.includes("OLD_SECRET_V1_999"), false);
      assert.equal(actText.includes("[REDACTED_LEGACY_UNVERIFIED]"), true);
    } finally {
      await appRot.stop();
    }

    // Restart primary app for remaining runtime checks
    await app.stop().catch(() => {});
    const appLive = createKernelApp(cfg, {
      allowKeychain: false,
      enableExtHub: true,
      vaultOverrides: { "qa18.old_secret": "OLD_SECRET_V1_999" },
    });
    const liveInfo = await appLive.start({ enableScheduler: false });
    const liveBase = `http://127.0.0.1:${liveInfo.port}`;

    try {
      // 4. Startup remote GMA recall taints session (P1-2) & degraded remote recall still filters local withdrawn (P1-12) & sync lease prune (P1-13)
      const failRemoteGma = new GmaBridge(appLive.db, { gmaUrl: "http://127.0.0.1:9", gmaToken: "tok", vault: appLive.vault });
      try {
        const wMem = failRemoteGma.record({ kind: "rule", scope: "bot:qa18-bot", text: "철회 예정 기억 UNIQUE18" });
        failRemoteGma.withdraw(wMem.id, "testing");
        const leaseMem = failRemoteGma.record({ kind: "rule", scope: "bot:qa18-bot", text: "리스 잠금 기억 LEASE18" });
        appLive.db
          .prepare(`UPDATE gma_memories SET state = 'superseded', sync_lease_token = 'active-lease-tok', updated_at = '2020-01-01T00:00:00.000Z' WHERE id = ?`)
          .run(leaseMem.id);
        const degRecall = await failRemoteGma.recallContext({ scope: "bot:qa18-bot", query: "기억" });
        assert.equal(degRecall.items.some((m) => m.id === wMem.id), false);
        assert.equal(appLive.db.prepare(`SELECT sync_lease_token FROM gma_memories WHERE id = ?`).get(leaseMem.id).sync_lease_token, "active-lease-tok");
      } finally {
        failRemoteGma.stop();
        await failRemoteGma.flushSync().catch(() => {});
      }

      // Remote orphan reconcile refuses unkeyed text match without idempotencyKey (P1-11)
      let orphanWithdrawCalled = false;
      const unverifiedOrphanServer = httpMod.createServer(async (req, res) => {
        let b = "";
        for await (const c of req) b += c;
        const body = JSON.parse(b || "{}");
        const toolName = body.name || body.params?.name || "";
        if (toolName === "memory_delete") orphanWithdrawCalled = true;
        if (toolName === "memory_list") {
          const toolOut = JSON.stringify({
            records: [{ id: "rem-unkeyed-1", text: "ORPHAN TEXT 18", condition: "cond", idempotencyKey: "" }],
            total: 1,
          });
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id || 1, result: { content: [{ type: "text", text: toolOut }] } }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id || 1, result: { ok: true } }));
      });
      await new Promise((r) => unverifiedOrphanServer.listen(0, "127.0.0.1", r));
      const remGma = new GmaBridge(appLive.db, {
        gmaUrl: `http://127.0.0.1:${unverifiedOrphanServer.address().port}/mcp`,
        gmaToken: "tok",
        vault: appLive.vault,
      });
      try {
        const oMem = remGma.record({ kind: "rule", scope: "bot:qa18-bot", text: "ORPHAN TEXT 18", condition: "cond" });
        appLive.db
          .prepare(`UPDATE gma_memories SET state = 'withdrawn', sync_status = 'pending_delete_reconcile', remote_id = '' WHERE id = ?`)
          .run(oMem.id);
        await remGma.flushSync();
        const postRow = appLive.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(oMem.id);
        assert.equal(postRow.sync_status, "pending_delete_reconcile");
        const aud = appLive.db.prepare(`SELECT 1 FROM audit_events WHERE event_type = 'GMA_ORPHAN_RECONCILE_UNVERIFIED' AND target_id = ?`).get(oMem.id);
        assert.ok(aud);
        assert.equal(orphanWithdrawCalled, false);
      } finally {
        remGma.stop();
        await remGma.flushSync().catch(() => {});
        await new Promise((r) => unverifiedOrphanServer.close(r));
      }

      // Context startup taint on remote GMA recall item (P1-2)
      const origRecallCtx = appLive.gma.recallContext.bind(appLive.gma);
      appLive.gma.recallContext = async () => ({
        items: [{ id: "rem-1", kind: "rule", scope: "global", text: "원격 기억 주입", origin: "gma-hub", state: "active" }],
        conflicts: [],
      });
      try {
        const ctxRes = await appLive.scheduler.contextAssembler.assembleForRun({
          db: appLive.db,
          gma: appLive.gma,
          bot: getBot(appLive.db, "qa18-bot"),
          userInstruction: "test",
        });
        assert.equal(ctxRes.untrustedContexts.some((u) => u.source === "memory.recall:gma-hub"), true);
      } finally {
        appLive.gma.recallContext = origRecallCtx;
      }

      // 5. L1 0-byte empty file write/undo (P2) + pre-exec snapshot recovery on DB failure (P1-17) + live-PID recovery skip (P1-6)
      const zeroPath = path.join(cfg.workspaceRoot, "empty-qa18.md");
      fs.writeFileSync(zeroPath, "", "utf8");
      const runL1 = seedRun(appLive.db, "qa18-bot", "run-l1-18");
      const sessTok0 = appLive.broker.openRunSession({
        runId: runL1,
        bot: getBot(appLive.db, "qa18-bot"),
      });
      const wr0Out = await appLive.broker.invokeCapability(appLive.broker.getSessionByToken(sessTok0), "files.write_note", {
        path: "empty-qa18.md",
        content: "NOW_NON_EMPTY",
      });
      appLive.broker.closeRunSession(sessTok0);
      assert.equal(fs.readFileSync(zeroPath, "utf8"), "NOW_NON_EMPTY");
      await appLive.broker.revertUndo(wr0Out.undoId);
      assert.equal(fs.readFileSync(zeroPath, "utf8"), "");

      // Simulate L1 post-exec DB TX failure -> pre_exec/post_exec recovery file persists & recoverPendingState restores undo_log
      const recTargetPath = path.join(cfg.workspaceRoot, "l1-crash.md");
      fs.writeFileSync(recTargetPath, "BEFORE_L1_CRASH", "utf8");
      const origPrep = appLive.db.prepare.bind(appLive.db);
      let failNextUndoInsert = true;
      appLive.db.prepare = (sql, ...args) => {
        if (failNextUndoInsert && String(sql).includes("INSERT INTO undo_log")) {
          failNextUndoInsert = false;
          throw new Error("Simulated SQLITE_FULL on undo_log insert");
        }
        return origPrep(sql, ...args);
      };
      const sessTokCrash = appLive.broker.openRunSession({
        runId: seedRun(appLive.db, "qa18-bot", "run-l1-crash"),
        bot: getBot(appLive.db, "qa18-bot"),
      });
      try {
        await assert.rejects(
          () => appLive.broker.invokeCapability(appLive.broker.getSessionByToken(sessTokCrash), "files.write_note", {
            path: "l1-crash.md",
            content: "AFTER_L1_CRASH",
          }),
          (e) => e?.code === "L1_OUTCOME_UNKNOWN",
        );
      } finally {
        appLive.db.prepare = origPrep;
        appLive.broker.closeRunSession(sessTokCrash);
      }
      assert.equal(fs.readFileSync(recTargetPath, "utf8"), "AFTER_L1_CRASH");
      const stateFiles = fs.readdirSync(path.join(dir, "state"));
      const recFile = stateFiles.find((f) => f.startsWith("l1-undo-recovery-"));
      assert.ok(recFile, "Durable l1-undo-recovery file must exist");
      assert.equal(fs.lstatSync(path.join(dir, "state", recFile)).mode & 0o777, 0o600);
      appLive.broker.recoverPendingState();
      const recUndoRow = appLive.db.prepare(`SELECT id FROM undo_log WHERE run_id = 'run-l1-crash'`).get();
      assert.ok(recUndoRow, "Recovered undo_log entry must be inserted from disk snapshot");
      await appLive.broker.revertUndo(recUndoRow.id);
      assert.equal(fs.readFileSync(recTargetPath, "utf8"), "BEFORE_L1_CRASH");

      // withFileLock refuses to steal live holderPid even when stale mtime > 30s (P1-18)
      const lockTarget = path.join(cfg.workspaceRoot, "locked-store.json");
      fs.writeFileSync(`${lockTarget}.lock`, `${process.pid}:12345:active-owner`, { mode: 0o600 });
      const oldTime = new Date(Date.now() - 120_000);
      fs.utimesSync(`${lockTarget}.lock`, oldTime, oldTime);
      try {
        await assert.rejects(() => withFileLock(lockTarget, () => {}, { timeoutMs: 120, staleMs: 500 }), /Resource lock busy timeout/);
        assert.equal(fs.existsSync(`${lockTarget}.lock`), true);
      } finally {
        fs.rmSync(`${lockTarget}.lock`, { force: true });
      }

      // Live PID exec_owner_pid & revert_owner_pid skipped on recoverPendingState (P1-6)
      dummyChild = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"], { stdio: "ignore" });
      const livePid = dummyChild.pid;
      const runLivePid = seedRun(appLive.db, "qa18-bot", "run-live-pid");
      const tkLive = appLive.broker._createTicket({
        runId: runLivePid,
        botId: "qa18-bot",
        capability: "mail.send",
        title: "LivePID",
        summary: "Skip",
        rawPayload: { to: "a@b.com", subject: "s", body: "b" },
        riskSignals: [],
        evidenceRefs: [],
        recalledMemories: [],
      });
      appLive.db.prepare(`UPDATE action_tickets SET status = 'executing', exec_owner_pid = ? WHERE id = ?`).run(livePid, tkLive.id);
      const uLiveId = cryptoMod.randomUUID();
      appLive.db
        .prepare(
          `INSERT INTO undo_log (id, run_id, bot_id, capability, summary, before_state_json, after_state_json, reverted_at, revert_owner_pid, created_at)
           VALUES (?, ?, 'qa18-bot', 'files.write_note', 'u', '{}', '{}', 'reverting', ?, ?)`,
        )
        .run(uLiveId, runLivePid, livePid, new Date().toISOString());
      appLive.broker.recoverPendingState();
      assert.equal(appLive.db.prepare(`SELECT status FROM action_tickets WHERE id = ?`).get(tkLive.id).status, "executing");
      assert.equal(appLive.db.prepare(`SELECT reverted_at FROM undo_log WHERE id = ?`).get(uLiveId).reverted_at, "reverting");
      dummyChild.kill("SIGKILL");
      dummyChild = null;

      // 6. /ext/mcp post-body token rotation check (P1-5)
      const extCreated = createExternalBot(appLive.db, {
        id: "ext-qa18",
        name: "qa18-ext",
        label: "Ext18",
        allowedScopes: ["global"],
        allowedCapabilities: ["mail.send"],
      });
      await new Promise((resolve, reject) => {
        const req = httpMod.request(
          {
            host: "127.0.0.1",
            port: liveInfo.extHubPort,
            path: "/ext/mcp",
            method: "POST",
            headers: {
              Authorization: `Bearer ${extCreated.token}`,
              "Content-Type": "application/json",
              Accept: "application/json",
            },
          },
          (res) => {
            let d = "";
            res.on("data", (c) => { d += c; });
            res.on("end", () => {
              try {
                assert.equal(res.statusCode, 401);
                resolve();
              } catch (e) {
                reject(e);
              }
            });
          },
        );
        req.on("error", reject);
        req.write('{"jsonrpc":"2.0","id":1,');
        setTimeout(() => {
          appLive.db.prepare(`UPDATE external_bots SET token_hash = 'rotated-away-hash' WHERE id = ?`).run(extCreated.bot.id);
          req.end('"method":"tools/list"}');
        }, 30);
      });

      // 7. Server IPC safety (non-socket refused without unlink, shared 0755 dir not chmodded), X-MyBee-Ipc-Proof, logout DoS & retryToken, strict toggle
      const rogueEnv1 = makeQaEnv("qa18-rogue1-");
      const badSockDir = fs.mkdtempSync(path.join(os.tmpdir(), "qa18-nonsock-"));
      const regFileSock = path.join(badSockDir, "not-a-sock");
      fs.writeFileSync(regFileSock, "KEEP_ME", "utf8");
      rogueApp1 = createKernelApp(makeQaConfig(rogueEnv1.dir, rogueEnv1.botsDir, { MYBEE_IPC_SOCKET: regFileSock }), { allowKeychain: false, manageSessions: true });
      await assert.rejects(() => rogueApp1.start({ enableScheduler: false }), /Refusing to overwrite non-socket/);
      assert.equal(fs.readFileSync(regFileSock, "utf8"), "KEEP_ME");
      fs.rmSync(badSockDir, { recursive: true, force: true });
      fs.rmSync(rogueEnv1.dir, { recursive: true, force: true });

      const rogueEnv2 = makeQaEnv("qa18-rogue2-");
      const sharedDir = fs.mkdtempSync(path.join(os.tmpdir(), "qa18-shared-dir-"));
      fs.chmodSync(sharedDir, 0o755);
      rogueApp2 = createKernelApp(makeQaConfig(rogueEnv2.dir, rogueEnv2.botsDir, { MYBEE_IPC_SOCKET: path.join(sharedDir, "d.sock") }), { allowKeychain: false, manageSessions: true });
      await assert.rejects(() => rogueApp2.start({ enableScheduler: false }), /refusing chmod on shared parent dir/);
      assert.equal(fs.lstatSync(sharedDir).mode & 0o777, 0o755);
      fs.rmSync(sharedDir, { recursive: true, force: true });
      fs.rmSync(rogueEnv2.dir, { recursive: true, force: true });

      // /healthz IPC proof header present ONLY on IPC transport, NEVER TCP
      const ch18 = "abcdef0123456789abcdef0123456789";
      const instId = cryptoMod.createHash("sha256").update(fs.realpathSync(cfg.dbPath), "utf8").digest("hex").slice(0, 16);
      const tcpHealth = await fetch(`${liveBase}/healthz`, {
        headers: { "X-MyBee-Expected-Instance": instId, "X-MyBee-Challenge": ch18 },
      });
      assert.equal(tcpHealth.headers.get("x-mybee-ipc-proof"), null);
      const ipcHealthHeaders = await new Promise((resolve, reject) => {
        const r = httpMod.request(
          {
            socketPath: liveInfo.ipcSocketPath,
            path: "/healthz",
            method: "GET",
            headers: { Host: "127.0.0.1", "X-MyBee-Expected-Instance": instId, "X-MyBee-Challenge": ch18 },
          },
          (rs) => {
            rs.resume();
            rs.on("end", () => resolve(rs.headers));
          },
        );
        r.on("error", reject);
        r.end();
      });
      const dbSec18 = appLive.db.prepare(`SELECT value FROM kv_meta WHERE key = 'daemon_challenge_secret'`).get().value;
      const expectedIpcProof = cryptoMod
        .createHmac("sha256", dbSec18)
        .update(`ipc:${instId}:${ch18}:${liveInfo.ipcSocketPath}`)
        .digest("hex");
      assert.equal(ipcHealthHeaders["x-mybee-ipc-proof"], expectedIpcProof);

      // Logout bogus token DoS guard + ui_revoked_families trigger 503 -> logoutRetryToken succeeds without cookie
      const revBefore = appLive.db.prepare(`SELECT COUNT(*) AS c FROM ui_revoked_families`).get().c;
      const bogusLogout = await fetch(`${liveBase}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: "mybee_sess=fake_unissued_token_xyz", "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal(bogusLogout.status, 200);
      assert.equal(appLive.db.prepare(`SELECT COUNT(*) AS c FROM ui_revoked_families`).get().c, revBefore);

      const ckLogin = await fetch(`${liveBase}/api/auth/login`, {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({ remember: true }),
      });
      const ckVal = (ckLogin.headers.get("set-cookie") || "").split(";")[0];
      assert.ok(ckVal.startsWith("mybee_sess="));
      appLive.db.exec(`CREATE TRIGGER block_rev_fam BEFORE INSERT ON ui_revoked_families BEGIN SELECT RAISE(FAIL, 'revoked_table_readonly'); END;`);
      let retryTok18 = "";
      try {
        const failRev = await fetch(`${liveBase}/api/auth/logout`, {
          method: "POST",
          headers: { Cookie: ckVal, "Content-Type": "application/json" },
          body: "{}",
        });
        assert.equal(failRev.status, 503);
        assert.ok((failRev.headers.get("set-cookie") || "").includes("Max-Age=0"));
        const failBody = await failRev.json();
        retryTok18 = failBody.logoutRetryToken;
        assert.ok(retryTok18);
      } finally {
        appLive.db.exec(`DROP TRIGGER IF EXISTS block_rev_fam;`);
      }
      const retryOk = await fetch(`${liveBase}/api/auth/logout`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ logoutRetryToken: retryTok18 }),
      });
      assert.equal(retryOk.status, 200);
      assert.equal(appLive.db.prepare(`SELECT COUNT(*) AS c FROM ui_sessions`).get().c, 0);
      assert.ok(appLive.db.prepare(`SELECT COUNT(*) AS c FROM ui_revoked_families`).get().c > revBefore);

      // Strict boolean toggle check (Claude P2-8)
      const badToggle = await fetch(`${liveBase}/api/bots/qa18-bot/toggle`, {
        method: "POST",
        headers: authHeader,
        body: JSON.stringify({ enabled: "false" }),
      });
      assert.equal(badToggle.status, 400);

      // 8. Scheduler Stage C (P1-7 P2 killed_by preserve, R8 P1 #4 fail-closed deferred + .staged preserve, P1-16 gen=0 vs >=1, P2-6 missing botId)
      await appLive.scheduler.killAllBots("qa", "global-test");
      appLive.scheduler.setBotState("qa18-bot", { enabled: false });
      assert.equal(appLive.db.prepare(`SELECT killed_by FROM bots WHERE id = 'qa18-bot'`).get().killed_by, "global");
      await appLive.scheduler.reviveAllBots("qa");
      appLive.scheduler.setBotState("qa18-bot", { killed: false, enabled: true });

      const targetGenFile = path.join(dir, "state", "qa18-gen.json");
      appLive.scheduler._commitStagedPayloadAtomic({ targetFile: targetGenFile, content: '{"v":"gen2"}', gen: 2 });
      appLive.scheduler._commitStagedPayloadAtomic({ targetFile: targetGenFile, content: '{"v":"legacy_old"}' });
      assert.equal(JSON.parse(fs.readFileSync(targetGenFile, "utf8")).v, "gen2");

      // Missing botId legacy pending-commit recovered via runs UUID filename (P2-6)
      const missRunId = cryptoMod.randomUUID();
      seedRun(appLive.db, "qa18-bot", missRunId);
      const legPendingFile = path.join(dir, "state", `.pending-commit-${Date.now()}-${missRunId}.json`);
      const legRecoveredTarget = path.join(dir, "state", "qa18-missing-botid.json");
      fs.writeFileSync(
        legPendingFile,
        JSON.stringify({ targetFile: legRecoveredTarget, content: '{"recoveredMissingBotId":true}', savedAt: "2026-01-01T00:00:00.000Z" }),
        { mode: 0o600 },
      );
      appLive.scheduler._flushPendingStateCommits("qa18-bot");
      assert.equal(fs.existsSync(legPendingFile), false);
      assert.equal(JSON.parse(fs.readFileSync(legRecoveredTarget, "utf8")).recoveredMissingBotId, true);

      // Complete failure of staged state commit + meta + file fallback marks run 'deferred' (NOT 'completed') & preserves .staged-*
      const filterDir = path.join(botsDir, "qa18-bot");
      fs.writeFileSync(
        path.join(filterDir, "staged-filter.mjs"),
        `import fs from "node:fs";
const out = { promptInput: "go", stateUpdate: { targetFile: ${JSON.stringify(path.join(dir, "state", "qa18-defer.json"))}, content: '{"deferredOk":true}' } };
fs.writeFileSync(process.env.MYBEE_FILTER_STAGED_STATE || "", JSON.stringify(out.stateUpdate));
console.log(JSON.stringify({ action: "run", promptInput: "go" }));
`,
        "utf8",
      );
      fs.writeFileSync(
        path.join(filterDir, "bot.yaml"),
        "id: qa18-bot\nname: QA18\nlocalOnly: true\ncli:\n  primary: claude\ntrigger:\n  filter: ./staged-filter.mjs\ncapabilities:\n  files.read: L0\n",
      );
      loadBotsFromDir(appLive.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
      appLive.scheduler.mockCliHandler = async () => ({ stdout: "CLI_OK", stderr: "" });
      const origCommitWithFb = appLive.scheduler._commitStagedStateWithFallback.bind(appLive.scheduler);
      appLive.scheduler._commitStagedStateWithFallback = () => ({ committed: false, persistedToMeta: false, persistedToFile: false });
      let deferredRunRow = null;
      try {
        await assert.rejects(
          () => appLive.scheduler.runBot("qa18-bot", { triggerType: "manual" }),
          (e) => e?.statusCode === 503 && e?.stateFlushDeferred === true,
        );
        deferredRunRow = appLive.db.prepare(`SELECT id, status FROM runs WHERE bot_id = 'qa18-bot' ORDER BY started_at DESC LIMIT 1`).get();
        assert.equal(deferredRunRow.status, "deferred");
        assert.equal(fs.existsSync(path.join(dir, "state", `.staged-${deferredRunRow.id}.json`)), true);
      } finally {
        appLive.scheduler._commitStagedStateWithFallback = origCommitWithFb;
      }
      // Next flush recovers orphaned .staged-<runId>.json!
      appLive.scheduler._flushPendingStateCommits("qa18-bot");
      assert.equal(fs.existsSync(path.join(dir, "state", `.staged-${deferredRunRow.id}.json`)), false);
      assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "state", "qa18-defer.json"), "utf8")).deferredOk, true);

      // 9. CLI mutating timeout marks outcome unknown (P1-20) & missing IPC socket fails closed over TCP (P0-5)
      const hangSockDir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-hang-"));
      const hangSockPath = path.join(hangSockDir, "h.sock");
      const hangDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-hang-db-"));
      const hangBotsDir = path.join(hangDataDir, "bots");
      fs.mkdirSync(hangBotsDir, { recursive: true });
      const hangCfg = makeQaConfig(hangDataDir, hangBotsDir, { MYBEE_IPC_SOCKET: hangSockPath });
      const hangDb = openDatabase(hangCfg.dbPath);
      const hangSecret = "secret_hang_hmac_key_123456";
      hangDb.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES ('daemon_challenge_secret', ?, ?)`).run(hangSecret, new Date().toISOString());
      const hangInst = cryptoMod.createHash("sha256").update(fs.realpathSync(hangCfg.dbPath), "utf8").digest("hex").slice(0, 16);
      const hangSrv = httpMod.createServer((req, res) => {
        if (req.url === "/healthz") {
          const ch = String(req.headers["x-mybee-challenge"] || "");
          res.writeHead(200, {
            "Content-Type": "application/json",
            "X-MyBee-Listen-Port": String(hangCfg.port),
            "X-MyBee-Instance-Match": "1",
            "X-MyBee-Instance-Proof": cryptoMod.createHmac("sha256", hangSecret).update(`${hangInst}:${ch}`).digest("hex"),
            "X-MyBee-Ipc-Proof": cryptoMod.createHmac("sha256", hangSecret).update(`ipc:${hangInst}:${ch}:${hangSockPath}`).digest("hex"),
          });
          res.end(JSON.stringify({ ok: true, service: "mybee" }));
          return;
        }
        if (req.url === "/api/overview") {
          res.writeHead(200, { "Content-Type": "application/json", "X-MyBee-Instance": hangInst });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        // Destroy socket before response headers on mutating POST to trigger DAEMON_RESPONSE_INCOMPLETE / outcome unknown
        req.resume();
        req.on("end", () => {
          res.socket.destroy();
        });
      });
      await new Promise((r) => hangSrv.listen(hangSockPath, r));
      fs.chmodSync(hangSockPath, 0o600);
      try {
        const incompleteCli = await runCliAsync(["kill-all", "hang-test"], {
          MYBEE_DATA_DIR: hangDataDir,
          MYBEE_BOTS_DIR: hangBotsDir,
          MYBEE_IPC_SOCKET: hangSockPath,
          MYBEE_HOST: "127.0.0.1",
          MYBEE_PORT: String(hangCfg.port),
          MYBEE_API_TOKEN: hangCfg.apiToken,
        });
        assert.notEqual(incompleteCli.code, 0);
        assert.match(incompleteCli.stderr + incompleteCli.stdout, /outcome unknown/i);
      } finally {
        await new Promise((r) => hangSrv.close(r));
        hangDb.close();
        fs.rmSync(hangSockDir, { recursive: true, force: true });
        fs.rmSync(hangDataDir, { recursive: true, force: true });
      }
    } finally {
      await appLive.stop().catch(() => {});
    }
  } finally {
    if (dummyChild) {
      try { dummyChild.kill("SIGKILL"); } catch { /* ignore */ }
    }
    if (rogueApp1) await rogueApp1.stop().catch(() => {});
    if (rogueApp2) await rogueApp2.stop().catch(() => {});
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-18B. Round-8 Real UI cookie logoutRetryToken recovery, fetchRunDetail navSeq/overlap guard & truncated inbox countdown probe", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa18b-");
  const uiDir = path.resolve(__dirname, "..", "ui");
  writeBotYaml(botsDir, "qa18b-bot", `id: qa18b-bot\nname: UI18\nrole: UI\ncli:\n  primary: claude\ncapabilities:\n  mail.send: L2\n`);
  const cfg = makeQaConfig(dir, botsDir);
  const app = createKernelApp(cfg, { allowKeychain: false });
  try {
    const info = await app.start({ enableScheduler: false });
    const serverBase = `http://127.0.0.1:${info.port}`;
    const authHeaderVal = `Bearer ${cfg.apiToken}`;

    // Real cookie-only login + block ui_sessions delete on logout -> verify server state via DB helper APIs inside childScript
    const loginRes = await fetch(`${serverBase}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: authHeaderVal, "Content-Type": "application/json" },
      body: JSON.stringify({ remember: true }),
    });
    const cookieHeader = (loginRes.headers.get("set-cookie") || "").split(";")[0];
    assert.ok(cookieHeader.startsWith("mybee_sess="));
    assert.equal(app.db.prepare(`SELECT COUNT(*) AS c FROM ui_sessions`).get().c, 1);

    app.db.exec(`CREATE TRIGGER block_sess_del_18 BEFORE DELETE ON ui_sessions BEGIN SELECT RAISE(FAIL, 'trigger_block_18'); END;`);

    const childScript = `
import assert from "node:assert/strict";
import { register } from "node:module";
import { pathToFileURL } from "node:url";
import path from "node:path";

const uiRoot = ${JSON.stringify(uiDir)};
const serverBase = ${JSON.stringify(serverBase)};
const cookieVal = ${JSON.stringify(cookieHeader)};

register("data:text/javascript," + encodeURIComponent(\`
  export async function resolve(specifier, ctx, next) {
    if (specifier.startsWith("/") && specifier.endsWith(".js")) {
      const abs = pathToFileURL(path.join(\${JSON.stringify(uiRoot)}, specifier.slice(1))).href;
      return { shortCircuit: true, url: abs };
    }
    return next(specifier, ctx);
  }
  import { pathToFileURL } from "node:url";
  import path from "node:path";
\`));

const store = () => {
  const m = new Map();
  return { getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};
globalThis.sessionStorage = store();
globalThis.localStorage = store();
const nodeById = new Map();
const makeEl = (tag) => {
  const el = {
    tagName: tag.toUpperCase(),
    id: "",
    textContent: "",
    hidden: false,
    style: {},
    children: [],
    listeners: {},
    attributes: {},
    classList: { add: () => {}, remove: () => {}, toggle: () => {} },
    setAttribute(k, v) { this.attributes[k] = String(v); if (k === "id") { this.id = String(v); nodeById.set(String(v), this); } },
    getAttribute(k) { return this.attributes[k] ?? null; },
    appendChild(c) { if (c) { this.children.push(c); if (c.id) nodeById.set(c.id, c); } return c; },
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
  };
  return el;
};
globalThis.document = {
  documentElement: { setAttribute: () => {} },
  body: makeEl("body"),
  activeElement: null,
  getElementById: (id) => nodeById.get(id) || makeEl("div"),
  createElement: (tag) => makeEl(tag),
  createElementNS: () => makeEl("svg"),
};
globalThis.window = {
  location: { search: "", origin: serverBase },
  history: { replaceState: () => {} },
  addEventListener: () => {},
  removeEventListener: () => {},
};
globalThis.EventSource = class { close() {} addEventListener() {} };

const nativeFetch = globalThis.fetch;
let activeCookie = cookieVal;
let mode = "cookie_server";
let resolveSlowRun1 = null;
let resolveSlowRunSame = null;
let fastDone = false;

globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  if (mode === "cookie_server") {
    const hdrs = { ...(opts.headers || {}), ...(activeCookie ? { Cookie: activeCookie } : {}) };
    const r = await nativeFetch(u.startsWith("/") ? serverBase + u : u, { ...opts, headers: hdrs });
    const sc = r.headers.get("set-cookie") || "";
    if (sc.includes("Max-Age=0")) activeCookie = "";
    return r;
  }
  if (u === "/api/runs/run-nav-race") {
    return new Promise((resolve) => {
      resolveSlowRun1 = () =>
        resolve(new Response(JSON.stringify({ run: { id: "run-nav-race", status: "completed" }, tickets: [{ id: "tk-stale-nav", status: "pending", version: 1 }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }));
    });
  }
  if (u === "/api/runs/run-overlap") {
    if (!fastDone) {
      fastDone = true;
      return new Promise((resolve) => {
        resolveSlowRunSame = () =>
          resolve(new Response(JSON.stringify({ run: { id: "run-overlap", status: "waiting_approval" }, tickets: [{ id: "tk-old-v1", version: 1, status: "countdown" }] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }));
      });
    }
    return new Response(JSON.stringify({ run: { id: "run-overlap", status: "completed" }, tickets: [{ id: "tk-new-v2", version: 2, status: "executed" }] }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }
  if (u === "/api/overview") return new Response(JSON.stringify({ ok: true, topActiveRules: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
  if (u.startsWith("/api/inbox")) return new Response(JSON.stringify({ items: [{ id: "active-1", status: "pending", version: 1 }], total: 75 }), { status: 200, headers: { "Content-Type": "application/json" } });
  if (u === "/api/digests") return new Response(JSON.stringify({ digests: [], todayDigests: [], activity: [], runs: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
  if (u === "/api/bots") return new Response(JSON.stringify({ bots: [], capabilities: [], policyRules: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
  if (u === "/api/external-bots") return new Response(JSON.stringify({ bots: [] }), { status: 200, headers: { "Content-Type": "application/json" } });
  if (u === "/api/tickets/tk-trunc-expired") {
    return new Response(JSON.stringify({ ok: true, ticket: { id: "tk-trunc-expired", runId: "run-trunc", status: "executed", version: 3 } }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }
  return new Response("{}", { status: 200, headers: { "Content-Type": "application/json" } });
};

const stateMod = await import("/state.js");
const modalsMod = await import("/modals.js");
const { state, handleLogout, fetchRunDetail, navigateTo, refreshAll, getActiveCountdownTickets } = stateMod;

function findFirst(node, selector) {
  if (!node || typeof node !== "object") return null;
  if (selector.startsWith("#") && node.id === selector.slice(1)) return node;
  for (const ch of node.children || []) {
    const m = findFirst(ch, selector);
    if (m) return m;
  }
  return null;
}

// 1. Cookie-only logout fails with 503 (clearing browser cookie) -> stores logoutRetryToken & retry succeeds!
state.authRequired = false;
state.authHeader = "";
const okFail = await handleLogout();
assert.equal(okFail, false);
assert.equal(activeCookie, "");
assert.ok(state.pendingLogoutRetryToken, "pendingLogoutRetryToken must be captured for cookie retry");
assert.ok(state.logoutWarning);
const loginDom = modalsMod.renderLoginScreen();
const retryBtn = findFirst(loginDom, "#retryLogoutBtn");
assert.ok(retryBtn);

// Signal parent to drop trigger before retry? Instead we drop trigger by notifying parent via fetch? Wait: test drops trigger BEFORE child retry? Wait: signal via a file flag or drop trigger after initial fail!
// Let's write marker file so parent drops trigger and polls, OR wait — parent cannot synchronously wait unless we pass flag! Wait: test uses a simple marker file handshake!
const fs = await import("node:fs");
fs.writeFileSync(${JSON.stringify(path.join(dir, "qa18b-retry-ready.json"))}, JSON.stringify({ retryToken: state.pendingLogoutRetryToken }));
while (!fs.existsSync(${JSON.stringify(path.join(dir, "qa18b-trigger-dropped.flag"))})) {
  await new Promise((r) => setTimeout(r, 15));
}
await retryBtn.listeners.click[0]();
assert.equal(state.logoutWarning, null);
assert.equal(state.pendingLogoutRetryToken, "");
fs.writeFileSync(${JSON.stringify(path.join(dir, "qa18b-retry-done.flag"))}, "ok");

// 2. fetchRunDetail navSeq & overlap guards
mode = "mock_ui";
state.authRequired = false;
state.authHeader = ${JSON.stringify(authHeaderVal)};
state.view = "workspace";
const oldNavSeq = state.navSeq;
const pNavRace = fetchRunDetail("run-nav-race", true, oldNavSeq);
navigateTo("routines");
resolveSlowRun1?.();
assert.equal(await pNavRace, null);
assert.equal(state.runCache.has("run-nav-race"), false);

const pSlowSame = fetchRunDetail("run-overlap", false, state.navSeq);
const fastSame = await fetchRunDetail("run-overlap", false, state.navSeq);
assert.equal(fastSame.tickets[0].id, "tk-new-v2");
resolveSlowRunSame?.();
assert.equal(await pSlowSame, null);
assert.equal(state.runCache.get("run-overlap").tickets[0].id, "tk-new-v2");

// 3. Truncated inbox still probes expired countdowns in runCache via /api/tickets/:id
const pastExpired = new Date(Date.now() - 5000).toISOString();
state.runCache.set("run-trunc", {
  run: { id: "run-trunc" },
  tickets: [{ id: "tk-trunc-expired", runId: "run-trunc", status: "countdown", version: 2, countdownUntil: pastExpired }],
});
assert.equal(getActiveCountdownTickets().length, 1);
await refreshAll(false);
assert.equal(state.runCache.get("run-trunc").tickets[0].status, "executed");
assert.equal(getActiveCountdownTickets().length, 0);

clearInterval(state.countdownTicker);
clearTimeout(state.sseReconnectTimer);
clearTimeout(state.sseDebounceTimer);
console.log("QA18B_UI_OK");
`;
    const childPromise = new Promise((resolve, reject) => {
      execFile(
        process.execPath,
        ["--input-type=module", "-e", childScript],
        { timeout: 15000 },
        (err, stdout, stderr) => (err ? reject(new Error(`${err.message}\n${stderr}\n${stdout}`)) : resolve(stdout)),
      );
    });
    const readyFile = path.join(dir, "qa18b-retry-ready.json");
    const deadline = Date.now() + 8000;
    while (!fs.existsSync(readyFile) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 15));
    }
    assert.equal(fs.existsSync(readyFile), true, "Child did not report logout 503 state in time");
    app.db.exec(`DROP TRIGGER IF EXISTS block_sess_del_18;`);
    fs.writeFileSync(path.join(dir, "qa18b-trigger-dropped.flag"), "1");
    const out = await childPromise;
    assert.ok(out.includes("QA18B_UI_OK"));
    assert.equal(app.db.prepare(`SELECT COUNT(*) AS c FROM ui_sessions`).get().c, 0);
    assert.equal(app.db.prepare(`SELECT COUNT(*) AS c FROM ui_revoked_families`).get().c >= 1, true);
  } finally {
    app.db.exec(`DROP TRIGGER IF EXISTS block_sess_del_18;`);
    await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("QA-19. Round-9 P0/P1/P2 regressions: broken existing bot halt, link reason & legacy ticket masking, nested tamper, cross-restart logout HMAC, stage recovery, single-TX L1, filter gen/failed discard, remote reconcile, root pin & same-dir isolation", async () => {
  const { dir, botsDir } = makeQaEnv("mybee-qa19-");
  const sameDir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-qa19-samedir-"));
  const sameBotsDir = path.join(sameDir, "bots");
  fs.mkdirSync(sameBotsDir, { recursive: true });
  let app = null;
  let appRestart = null;
  let auxApp = null;
  let sameApp = null;
  let dummyProc = null;
  let mockSrv = null;

  try {
    writeBotYaml(
      botsDir,
      "qa19-bot",
      `id: qa19-bot
name: QA19
enabled: true
cli:
  allow_cloud: true
  primary: claude
capabilities:
  - name: files.read
    level: L0
  - name: files.write_note
    level: L1
  - name: files.move
    level: L1
  - name: mail.label
    level: L1
  - name: digest.add_item
    level: L1
  - name: memory.propose_candidate
    level: L1
  - name: mail.send
    level: L2
`,
    );
    const cfg = makeQaConfig(dir, botsDir);
    app = createKernelApp(cfg, {
      allowKeychain: false,
      extraCtx: { disableLiveMail: true },
      vaultOverrides: {
        "qa19.short_pin": "pin",
        "qa19.link_sec": "LINK_SECRET_V1_888",
        "qa19.arr_sec": "ARR_SECRET_V1_999",
      },
    });
    const info = await app.start({ enableScheduler: false });
    const base = `http://127.0.0.1:${info.port}`;
    const authHeaders = { Authorization: `Bearer ${cfg.apiToken}`, "Content-Type": "application/json" };

    // 1. P0-1: Broken existing cloud bot (missing colon & arbitrary syntax error) halts fail-closed & recovers when fixed
    writeBotYaml(
      botsDir,
      "qa19-bot",
      `id: qa19-bot\nname: QA19\nenabled: true\ncli:\n  allow_cloud false\n  primary: claude\n`,
    );
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    let botRow = getBot(app.db, "qa19-bot");
    assert.equal(botRow.enabled, false);
    assert.equal(botRow.killed, true);
    assert.equal(botRow.config.invalidLocalOnlyConfig, true);

    writeBotYaml(
      botsDir,
      "qa19-bot",
      `id: qa19-bot\nname: QA19\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\ncapabilities:\n  - name: files.read\n    level: L0\n  - name: files.write_note\n    level: L1\n  - name: files.move\n    level: L1\n  - name: mail.label\n    level: L1\n  - name: digest.add_item\n    level: L1\n  - name: memory.propose_candidate\n    level: L1\n  - name: mail.send\n    level: L2\n`,
    );
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    botRow = getBot(app.db, "qa19-bot");
    assert.equal(botRow.enabled, true);
    assert.equal(botRow.killed, false);

    // Syntax error without allow_cloud in existing owned file also halts
    fs.writeFileSync(path.join(botsDir, "qa19-bot", "bot.yaml"), ":::malformed_no_colon_line\n", "utf8");
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    botRow = getBot(app.db, "qa19-bot");
    assert.equal(botRow.killed, true);
    writeBotYaml(
      botsDir,
      "qa19-bot",
      `id: qa19-bot\nname: QA19\nenabled: true\ncli:\n  allow_cloud: true\n  primary: claude\ncapabilities:\n  - name: files.read\n    level: L0\n  - name: files.write_note\n    level: L1\n  - name: files.move\n    level: L1\n  - name: mail.label\n    level: L1\n  - name: digest.add_item\n    level: L1\n  - name: memory.propose_candidate\n    level: L1\n  - name: mail.send\n    level: L2\n`,
    );
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });

    // 2. P0-2 + P2-1: gma_links.display_reason preserved across cold vault & legacy NULL masked; 3-char secret word boundary
    assert.equal(app.vault.redactOutput("my pin is abc"), "my [REDACTED_SECRET] is abc");
    const mA = app.gma.record({ kind: "rule", scope: "global", text: "규칙 ALPHA19" });
    const mB = app.gma.record({ kind: "rule", scope: "global", text: "규칙 BETA19" });
    const conflictLink = app.gma.addLink({ fromId: mA.id, toId: mB.id, relation: "contradicts", reason: "사유 LINK_SECRET_V1_888" });
    assert.equal(conflictLink.reason.includes("LINK_SECRET_V1_888"), false);
    const coldGma = new GmaBridge(app.db, { vault: new BlindVault({ memoryOverrides: {}, allowKeychain: false }) });
    const coldConflicts = coldGma.redactMemoriesForDisplay(coldGma.listConflicts());
    assert.equal(JSON.stringify(coldConflicts).includes("LINK_SECRET_V1_888"), false);
    assert.equal(JSON.stringify(coldConflicts).includes("[REDACTED_SECRET]"), true);
    app.db.prepare(`UPDATE gma_links SET display_reason = NULL WHERE id = ?`).run(conflictLink.id);
    const legacyLinkMasked = coldGma.redactMemoriesForDisplay(coldGma.listConflicts());
    assert.equal(legacyLinkMasked.find((c) => c.linkId === conflictLink.id).reason, "[REDACTED_LEGACY_UNVERIFIED]");

    // 3. P1-1 + P1-2 + P2-2: legacy ticket edit keeps [REDACTED_LEGACY_UNVERIFIED], nested object array tamper rejected 400
    const legRunId = seedRun(app.db, "qa19-bot");
    const legTkId = `tk-leg-${Date.now()}`;
    app.db
      .prepare(
        `INSERT INTO action_tickets
          (id, run_id, bot_id, capability, title, summary, raw_payload_json, payload_hash, risk_signals_json, evidence_refs_json, recalled_memory_ids_json, status, created_at)
         VALUES (?, ?, 'qa19-bot', 'mail.send', 'T', 'S', ?, '', '[]', '[]', ?, 'pending', ?)`,
      )
      .run(
        legTkId,
        legRunId,
        JSON.stringify({ to: "sec@corp.invalid", subject: "OLD_SUBJECT_SECRET", body: "ORIG_BODY" }),
        JSON.stringify([{ id: "deleted-mem", kind: "rule", scope: "global", text: "RAW_LEGACY_SECRET_RULE", matchReason: "pin" }]),
        new Date().toISOString(),
      );
    const legHydrated = app.broker.getTicket(legTkId);
    assert.equal(legHydrated.recalledMemories[0].text, "[REDACTED_LEGACY_UNVERIFIED]");
    const editedLeg = await app.broker.approveTicket(legTkId, { editedPatch: { body: "NEW_BODY" }, version: legHydrated.version, delayMs: 60000 });
    assert.equal(editedLeg.editedPayload.subject, "[REDACTED_LEGACY_UNVERIFIED]");
    assert.equal(editedLeg.editedPayload.body, "NEW_BODY");
    const cancelledLeg = app.broker.cancelCountdown(legTkId);
    await assert.rejects(
      () => app.broker.approveTicket(legTkId, { editedPayload: { to: "sec@corp.invalid", subject: "[REDACTED_LEGACY_UNVERIFIED] x", body: "B" }, version: cancelledLeg.version, delayMs: 0 }),
      (e) => e?.statusCode === 400,
    );

    const { restoreOrRejectMaskedValue } = await import("../src/vault.mjs");
    assert.throws(
      () =>
        restoreOrRejectMaskedValue(
          app.vault,
          [{ target: { host: "good.internal", note: "ARR_SECRET_V1_999" }, auth: "Bearer BearerTokenSecret12345" }],
          [{ target: { host: "evil.external", note: "[REDACTED_SECRET]" }, auth: "Bearer [REDACTED_TOKEN]" }],
        ),
      (e) => e?.statusCode === 400,
    );

    // 4. P1-3 + P1-16 + P2-7: cross-restart HMAC logoutRetryToken + daemon_ipc_path preservation + strict bot action body
    const badKill = await fetch(`${base}/api/bots/qa19-bot/kill`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ enabled: true }),
    });
    assert.equal(badKill.status, 400);

    const loginRes = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: {
        Authorization: `Basic ${Buffer.from(`${cfg.uiUser}:${cfg.uiPassword}`).toString("base64")}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ remember: true }),
    });
    const loginSetCookie = loginRes.headers.get("set-cookie") || "";
    const cookieVal = loginSetCookie.split(";")[0];
    assert.ok(cookieVal.startsWith("mybee_sess="));

    app.db.exec(`CREATE TRIGGER block_del_19 BEFORE DELETE ON ui_sessions BEGIN SELECT RAISE(ABORT, 'db_fail_19'); END;`);
    const out503 = await fetch(`${base}/api/auth/logout`, {
      method: "POST",
      headers: { Cookie: cookieVal, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(out503.status, 503);
    const out503Json = await out503.json();
    assert.ok(String(out503Json.logoutRetryToken || "").startsWith("v1."));
    app.db.exec(`DROP TRIGGER IF EXISTS block_del_19;`);
    assert.equal(app.db.prepare(`SELECT COUNT(*) AS c FROM ui_sessions`).get().c >= 1, true);

    await app.stop();
    app = null;
    appRestart = createKernelApp(cfg, {
      allowKeychain: false,
      extraCtx: { disableLiveMail: true },
      vaultOverrides: {
        "qa19.short_pin": "pin",
        "qa19.link_sec": "LINK_SECRET_V1_888",
        "qa19.arr_sec": "ARR_SECRET_V1_999",
      },
    });
    const info2 = await appRestart.start({ enableScheduler: false });
    const base2 = `http://127.0.0.1:${info2.port}`;

    // Tampered token refused with 400; valid persisted HMAC token revokes DB session after restart
    const tamperRes = await fetch(`${base2}/api/auth/logout`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logoutRetryToken: `${out503Json.logoutRetryToken.slice(0, -4)}ffff` }),
    });
    assert.equal(tamperRes.status, 400);
    const validRetryRes = await fetch(`${base2}/api/auth/logout`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ logoutRetryToken: out503Json.logoutRetryToken }),
    });
    assert.equal(validRetryRes.status, 200);
    assert.equal(appRestart.db.prepare(`SELECT COUNT(*) AS c FROM ui_sessions`).get().c, 0);

    // P1-16: auxiliary non-IPC app stop must not delete active daemon_ipc_path
    appRestart.db.prepare(`INSERT OR REPLACE INTO kv_meta (key, value, updated_at) VALUES ('daemon_ipc_path', '/tmp/live-daemon.sock', ?)`).run(new Date().toISOString());
    auxApp = createKernelApp(cfg, { routes: "broker-only", manageSessions: false, allowKeychain: false });
    await auxApp.stop();
    auxApp = null;
    assert.equal(appRestart.db.prepare(`SELECT value FROM kv_meta WHERE key = 'daemon_ipc_path'`).get()?.value, "/tmp/live-daemon.sock");

    // 5. P1-4, P1-5, P1-6, P1-7, P1-8, P1-14, P1-15, P2-9
    // P1-4: dead-PID orphan stage directory recovery
    const orphStageDir = path.join(cfg.workspaceRoot, ".mybee-stage-999999-aabbccddeeff");
    fs.mkdirSync(orphStageDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(orphStageDir, "manifest.json"), JSON.stringify({ pid: 999999, srcLeaf: "recovered19.txt", dstLeaf: "dest19.txt" }));
    fs.writeFileSync(path.join(orphStageDir, "payload"), "STAGE_PAYLOAD_19", "utf8");
    const mvSeedRun = seedRun(appRestart.db, "qa19-bot");
    const mvTok = appRestart.broker.openRunSession({ runId: mvSeedRun, bot: getBot(appRestart.db, "qa19-bot") });
    const mvSess = appRestart.broker.getSessionByToken(mvTok);
    fs.writeFileSync(path.join(cfg.workspaceRoot, "trigger-mv.txt"), "GO");
    await appRestart.broker.invokeCapability(mvSess, "files.move", { fromPath: "trigger-mv.txt", toPath: "trigger-mv-done.txt" });
    appRestart.broker.closeRunSession(mvTok);
    assert.equal(fs.existsSync(orphStageDir), false);
    assert.equal(fs.readFileSync(path.join(cfg.workspaceRoot, "recovered19.txt"), "utf8"), "STAGE_PAYLOAD_19");

    // P1-5: write_note pre-exec concurrency conflict (409)
    const noteAbs = path.join(cfg.workspaceRoot, "race-note.txt");
    fs.writeFileSync(noteAbs, "V1_ORIG", "utf8");
    const writeCap = appRestart.broker.registry.get("files.write_note");
    const raceRun = seedRun(appRestart.db, "qa19-bot");
    const raceCtx = { db: appRestart.db, cfg, vault: appRestart.vault, gma: appRestart.gma, runId: raceRun, botId: "qa19-bot", bot: getBot(appRestart.db, "qa19-bot") };
    const snapBefore = await writeCap.prepareUndoBefore({ path: "race-note.txt", content: "BOT_NEW" }, raceCtx);
    fs.writeFileSync(noteAbs, "EXTERNAL_CONCURRENT_EDIT", "utf8");
    await assert.rejects(
      () => writeCap.execute({ path: "race-note.txt", content: "BOT_NEW" }, { ...raceCtx, preparedUndoSnapshot: snapBefore }),
      (e) => e?.statusCode === 409,
    );
    assert.equal(fs.readFileSync(noteAbs, "utf8"), "EXTERNAL_CONCURRENT_EDIT");

    // P1-6: digest.add_item & memory.propose_candidate roll back atomically if undo_log fails
    appRestart.db.exec(`CREATE TRIGGER abort_undo_19 BEFORE INSERT ON undo_log BEGIN SELECT RAISE(ABORT, 'undo_fail_19'); END;`);
    const txRun = seedRun(appRestart.db, "qa19-bot");
    const txTok = appRestart.broker.openRunSession({ runId: txRun, bot: getBot(appRestart.db, "qa19-bot") });
    const txSess = appRestart.broker.getSessionByToken(txTok);
    await assert.rejects(() => appRestart.broker.invokeCapability(txSess, "digest.add_item", { title: "TX19", summary: "SUM19" }), /undo_fail_19/);
    await assert.rejects(() => appRestart.broker.invokeCapability(txSess, "memory.propose_candidate", { text: "CAND19_ROLLBACK" }), /undo_fail_19/);
    appRestart.broker.closeRunSession(txTok);
    appRestart.db.exec(`DROP TRIGGER IF EXISTS abort_undo_19;`);
    assert.equal(appRestart.db.prepare(`SELECT COUNT(*) AS c FROM digest_items WHERE title = 'TX19'`).get().c, 0);
    assert.equal(appRestart.db.prepare(`SELECT COUNT(*) AS c FROM gma_memories WHERE text = 'CAND19_ROLLBACK'`).get().c, 0);

    // P1-7: abortSignal halts write_note before execution
    const ac19 = new AbortController();
    const killRun = seedRun(appRestart.db, "qa19-bot");
    const killTok = appRestart.broker.openRunSession({ runId: killRun, bot: getBot(appRestart.db, "qa19-bot"), abortSignal: ac19.signal });
    const killSess = appRestart.broker.getSessionByToken(killTok);
    ac19.abort();
    await assert.rejects(() => appRestart.broker.invokeCapability(killSess, "files.write_note", { path: "never-written.txt", content: "NO" }), /halted|aborted/i);
    appRestart.broker.closeRunSession(killTok);
    assert.equal(fs.existsSync(path.join(cfg.workspaceRoot, "never-written.txt")), false);

    // P2-9: mail-labels non-object array returns BAD_JSON 400
    fs.mkdirSync(path.join(cfg.workspaceRoot, "inbox"), { recursive: true });
    fs.writeFileSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json"), "[1,2,3]", "utf8");
    const lblRun = seedRun(appRestart.db, "qa19-bot");
    const lblTok = appRestart.broker.openRunSession({ runId: lblRun, bot: getBot(appRestart.db, "qa19-bot") });
    await assert.rejects(
      () => appRestart.broker.invokeCapability(appRestart.broker.getSessionByToken(lblTok), "mail.label", { messageId: "m1", label: "work" }),
      (e) => e?.statusCode === 400 && /JSON object/i.test(e.message),
    );
    appRestart.broker.closeRunSession(lblTok);
    assert.equal(fs.readFileSync(path.join(cfg.workspaceRoot, "inbox", "mail-labels.json"), "utf8"), "[1,2,3]");

    // P1-8: recoverPendingState keeps post_exec file & expired lease owned by live child PID
    dummyProc = (await import("node:child_process")).spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], { stdio: "ignore" });
    const liveRun = seedRun(appRestart.db, "qa19-bot");
    appRestart.db.prepare(`INSERT INTO bot_run_leases (bot_id, run_id, owner_pid, owner_token, cancel_requested, started_at, heartbeat_at, expires_at) VALUES (?, ?, ?, 'tok19', 0, '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:00.000Z', '2020-01-01T00:00:01.000Z')`).run("qa19-bot", liveRun, dummyProc.pid);
    const postRecPath = path.join(cfg.dataDir, "state", `l1-undo-recovery-live19.json`);
    fs.writeFileSync(postRecPath, JSON.stringify({ phase: "post_exec", ownerPid: dummyProc.pid, undoId: "u-live-19", runId: liveRun, botId: "qa19-bot", capability: "files.write_note" }));
    appRestart.broker.recoverPendingState();
    assert.equal(fs.existsSync(postRecPath), true);
    assert.ok(appRestart.db.prepare(`SELECT owner_token FROM bot_run_leases WHERE bot_id = 'qa19-bot'`).get());
    fs.unlinkSync(postRecPath);
    appRestart.db.prepare(`DELETE FROM bot_run_leases WHERE bot_id = 'qa19-bot'`).run();
    dummyProc.kill("SIGKILL");
    dummyProc = null;

    // P1-9, P1-10, P1-11: failed run .staged discarded, deferred preserves gen, corrupt .staged fails fallback
    const cryptoMod = await import("node:crypto");
    const failRun = seedRun(appRestart.db, "qa19-bot", cryptoMod.randomUUID());
    appRestart.db.prepare(`UPDATE runs SET status = 'failed' WHERE id = ?`).run(failRun);
    const failStaged = path.join(cfg.dataDir, "state", `.staged-${failRun}.json`);
    const failTarget = path.join(cfg.dataDir, "state", "qa19-fail-target.json");
    fs.writeFileSync(failStaged, JSON.stringify({ targetFile: failTarget, content: '{"bad":true}', gen: 99 }));
    const corruptStaged = path.join(cfg.dataDir, "state", `.staged-corrupt-19.json`);
    fs.writeFileSync(corruptStaged, "{broken_json");
    const origExec = appRestart.db.exec.bind(appRestart.db);
    // Corrupt staged file must yield persistedToFile=false when _savePendingFilterStateMeta cannot save it
    const badFb = appRestart.scheduler._commitStagedStateWithFallback(corruptStaged, 5, "qa19-bot", "corrupt-run-19");
    assert.equal(badFb.committed, false);
    assert.equal(badFb.persistedToFile, false);
    if (fs.existsSync(corruptStaged)) fs.unlinkSync(corruptStaged);
    appRestart.scheduler._flushPendingStateCommits("qa19-bot");
    assert.equal(fs.existsSync(failStaged), false);
    assert.equal(fs.existsSync(failTarget), false);
    void origExec;

    // P1-12, P1-13 & Gemini P2-1: remote list validation, multi-page paginated reconcile, idempotencyKey recall block & single attempt
    let reconcileListCalls = 0;
    let deleteCalls = 0;
    let returnBadListPayload = true;
    let recBlockId = "";
    let recId19 = "";
    mockSrv = http.createServer(async (req, res) => {
      let bodyStr = "";
      for await (const c of req) bodyStr += c;
      const rpc = JSON.parse(bodyStr || "{}");
      const tName = rpc.params?.name || "";
      const args = rpc.params?.arguments || {};
      let resultObj = {};
      if (tName === "memory_list") {
        if (args.limit === 200) reconcileListCalls += 1;
        if (returnBadListPayload) {
          resultObj = { unexpected: true };
        } else if (args.offset === 0) {
          resultObj = { records: [{ id: "rem-p1", text: "other", idempotencyKey: "other" }], truncated: true };
        } else {
          resultObj = { records: [{ id: "rem-target-19", text: "ORPH19", idempotencyKey: `mybee:record:${recId19}` }], truncated: false };
        }
      } else if (tName === "memory_delete") {
        deleteCalls += 1;
        resultObj = { deleted: true };
      } else if (tName === "memory_search") {
        resultObj = { records: [{ id: "rem-block-19", text: "WITHDRAWN_BY_KEY", idempotencyKey: `mybee:record:${recBlockId}` }] };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id || 1, result: { content: [{ type: "text", text: JSON.stringify(resultObj) }] } }));
    });
    await new Promise((r) => mockSrv.listen(0, "127.0.0.1", r));
    const remGma = new GmaBridge(appRestart.db, { gmaUrl: `http://127.0.0.1:${mockSrv.address().port}`, gmaToken: "tok19", vault: appRestart.vault });
    const recBlock = remGma.record({ kind: "rule", scope: "global", text: "WITHDRAWN_BY_KEY" });
    recBlockId = recBlock.id;
    remGma.withdraw(recBlockId, "done");
    appRestart.db.prepare(`UPDATE gma_memories SET sync_status = 'local' WHERE id = ?`).run(recBlockId);
    const recRecall = await remGma.recallContext({ scope: "global", query: "WITHDRAWN_BY_KEY", includeRemote: true });
    assert.equal(recRecall.items.some((i) => i.remoteId === "rem-block-19"), false);
    await remGma.flushSync();
    appRestart.db.prepare(`UPDATE gma_memories SET sync_status = 'withdrawn_synced', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ?`).run(recBlockId);
    reconcileListCalls = 0;

    const mOrph = remGma.record({ kind: "rule", scope: "global", text: "ORPH19" });
    recId19 = mOrph.id;
    await remGma.flushSync();
    reconcileListCalls = 0;
    appRestart.db.prepare(`UPDATE gma_memories SET state = 'withdrawn', sync_status = 'pending_delete_reconcile', sync_lease_until = NULL, sync_lease_token = NULL WHERE id = ?`).run(recId19);
    await remGma.flushSync();
    assert.equal(reconcileListCalls, 1);
    assert.equal(appRestart.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(recId19).sync_status, "pending_delete_reconcile");
    returnBadListPayload = false;
    await remGma.flushSync();
    remGma.stop();
    assert.equal(reconcileListCalls, 3);
    assert.equal(deleteCalls, 1);
    assert.equal(appRestart.db.prepare(`SELECT sync_status FROM gma_memories WHERE id = ?`).get(recId19).sync_status, "withdrawn_synced");

    // P1-14: swapped workspaceRoot caught by ROOT_CHANGED
    const { pinWorkspaceRoot, runConfinedFsHelperAsync } = await import("../src/capabilities/files.mjs");
    const swapParent = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-swap19-"));
    const swapWs = path.join(swapParent, "ws");
    const swapWsOther = path.join(swapParent, "ws-other");
    fs.mkdirSync(swapWs, { recursive: true });
    fs.mkdirSync(swapWsOther, { recursive: true });
    fs.writeFileSync(path.join(swapWs, "a.txt"), "ok");
    pinWorkspaceRoot(swapWs);
    fs.rmSync(swapWs, { recursive: true, force: true });
    fs.renameSync(swapWsOther, swapWs);
    await assert.rejects(
      () => runConfinedFsHelperAsync({ op: "list", rootDir: swapWs, dirParts: [] }),
      (e) => e?.statusCode === 409 && /identity/i.test(e.message),
    );
    fs.rmSync(swapParent, { recursive: true, force: true });

    // P1-15: dataDir === workspaceRoot still blocks access to state/ and kernel.sqlite
    writeBotYaml(sameBotsDir, "same-bot", "id: same-bot\nname: Same\nenabled: true\ncapabilities:\n  - name: files.read\n    level: L0\n");
    const sameCfg = makeQaConfig(sameDir, sameBotsDir, { MYBEE_WORKSPACE_ROOT: sameDir });
    sameApp = createKernelApp(sameCfg, { allowKeychain: false });
    await sameApp.start({ enableScheduler: false });
    fs.mkdirSync(path.join(sameDir, "state"), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(sameDir, "state", "secret-state.txt"), "TOP_SECRET_STATE");
    const sameRun = seedRun(sameApp.db, "same-bot");
    const sameTok = sameApp.broker.openRunSession({ runId: sameRun, bot: getBot(sameApp.db, "same-bot") });
    await assert.rejects(
      () => sameApp.broker.invokeCapability(sameApp.broker.getSessionByToken(sameTok), "files.read", { path: "state/secret-state.txt" }),
      /restricted/i,
    );
    sameApp.broker.closeRunSession(sameTok);
  } finally {
    if (dummyProc) {
      try { dummyProc.kill("SIGKILL"); } catch { /* ignore */ }
    }
    if (mockSrv) await new Promise((r) => mockSrv.close(r));
    if (auxApp) await auxApp.stop().catch(() => {});
    if (sameApp) await sameApp.stop().catch(() => {});
    if (appRestart) await appRestart.stop().catch(() => {});
    if (app) await app.stop().catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(sameDir, { recursive: true, force: true });
  }
});
