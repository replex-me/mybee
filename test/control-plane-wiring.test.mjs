import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { createKernelApp } from "../src/server.mjs";

function makeControlPlaneTestApp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ak-cpw-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(path.join(botsDir, "active-bot"), { recursive: true });
  fs.mkdirSync(path.join(botsDir, "idle-bot"), { recursive: true });

  fs.writeFileSync(
    path.join(botsDir, "active-bot", "filter.mjs"),
    `console.log("NO_REPLY");\n`,
    { mode: 0o555 },
  );

  fs.writeFileSync(
    path.join(botsDir, "active-bot", "bot.yaml"),
    `id: active-bot
name: 활성 테스트 봇
enabled: true
trigger:
  cron: "*/10 * * * *"
  filter: ./filter.mjs
capabilities:
  - name: files.write_note
    level: L1
  - name: mail.send
    level: L2
  - name: browser.paseo_handoff
    level: L2
dryRunSample:
  calls:
    - capability: mail.send
      arguments:
        to: lead@partner.example
        subject: Sample
        body: Body
`,
  );

  fs.writeFileSync(
    path.join(botsDir, "idle-bot", "bot.yaml"),
    `id: idle-bot
name: 대기 테스트 봇
enabled: false
capabilities:
  - name: calendar.list_events
    level: L0
`,
  );

  const cfg = loadConfig({
    AGENT_KERNEL_HOST: "127.0.0.1",
    AGENT_KERNEL_PORT: "0",
    AGENT_KERNEL_DATA_DIR: dir,
    AGENT_KERNEL_BOTS_DIR: botsDir,
    AGENT_KERNEL_USER: "replex",
    AGENT_KERNEL_PASSWORD: "pw-cpw-secret",
    AGENT_KERNEL_API_TOKEN: "ak_api_cpw_999",
    AGENT_KERNEL_MCP_TOKEN: "ak_mcp_cpw_999",
    AGENT_KERNEL_GATEWAY_WEBHOOK_TOKEN: "ak_gw_cpw_secret_123",
  });
  ensureDataDirs(cfg);

  const app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: {
      "mail.resend_api_key": "re_secret_cpw_token_do_not_leak",
    },
    extraCtx: { disableLiveMail: true, disableLiveCalendar: true },
    mockCliHandler: async () => ({ stdout: JSON.stringify({ result: "gateway response" }) }),
  });
  return { dir, cfg, app };
}

test("All UI static assets enforce strict CSP and Zero-XSS invariants", async () => {
  const { dir, app } = makeControlPlaneTestApp();
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  try {
    const paths = [
      "/",
      "/index.html",
      "/tokens.css",
      "/styles.css",
      "/icons.js",
      "/state.js",
      "/views-workspace.js",
      "/views-manage.js",
      "/modals.js",
      "/app.js",
      "/manifest.webmanifest",
    ];
    for (const p of paths) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, `${p} must return 200`);
      const csp = res.headers.get("content-security-policy") || "";
      assert.equal(csp.includes("unsafe-inline"), false, `${p} CSP must forbid unsafe-inline`);
      assert.equal(csp.includes("script-src 'self'"), true, `${p} CSP must enforce script-src 'self'`);
      assert.equal(csp.includes("style-src 'self'"), true, `${p} CSP must enforce style-src 'self'`);
      const body = await res.text();
      if (p.endsWith(".js")) {
        assert.equal(/\.innerHTML\s*=/.test(body), false, `${p} must never assign innerHTML`);
        assert.equal(/\.outerHTML\s*=/.test(body), false, `${p} must never assign outerHTML`);
        assert.equal(/\beval\s*\(/.test(body), false, `${p} must never call eval`);
        assert.equal(/\bnew\s+Function\b/.test(body), false, `${p} must never construct Function`);
      }
      if (p.endsWith(".html")) {
        assert.equal(/\son[a-z]+\s*=/i.test(body), false, `${p} must have zero inline event handlers`);
        assert.equal(/\sstyle\s*=/i.test(body), false, `${p} must have zero inline style attributes`);
      }
    }
    for (const blockedPath of ["/views/app.js", "/../package.json"]) {
      const blockedRes = await fetch(`${base}${blockedPath}`);
      assert.equal(blockedRes.status, 404, `${blockedPath} must be blocked by UI static allowlist`);
    }
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Global kill & selective revive-all preserve inactive bots AND individually killed bots", async () => {
  const { dir, app } = makeControlPlaneTestApp();
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const auth = { Authorization: "Basic " + Buffer.from("replex:pw-cpw-secret").toString("base64") };

  try {
    let ov = await (await fetch(`${base}/api/overview`, { headers: auth })).json();
    assert.equal(ov.globalKilled, false);
    assert.equal(ov.counts.botsEnabled, 1);

    // Trigger kill-all twice to verify repeated calls do not overwrite was_enabled_before_kill
    const k1 = await (await fetch(`${base}/api/kill-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" })).json();
    assert.equal(k1.killedBots, 2);
    await fetch(`${base}/api/kill-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });

    ov = await (await fetch(`${base}/api/overview`, { headers: auth })).json();
    assert.equal(ov.globalKilled, true);
    assert.equal(ov.counts.botsKilled, 2);
    assert.equal(ov.counts.botsEnabled, 0);

    // Revive-all restores active-bot=enabled while leaving idle-bot=disabled
    const rev = await (await fetch(`${base}/api/revive-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" })).json();
    assert.equal(rev.revivedBots, 2);
    assert.equal(rev.reenabledBots, 1);

    // Individually kill idle-bot BEFORE kill-all -> revive-all must NOT un-kill individually killed bot
    await fetch(`${base}/api/bots/idle-bot/kill`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
    await fetch(`${base}/api/kill-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
    const rev2 = await (await fetch(`${base}/api/revive-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" })).json();
    assert.equal(rev2.revivedBots, 1);
    assert.equal(rev2.reenabledBots, 1);

    const botsRes = await (await fetch(`${base}/api/bots`, { headers: auth })).json();
    const activeBot = botsRes.bots.find((b) => b.id === "active-bot");
    const idleBot = botsRes.bots.find((b) => b.id === "idle-bot");
    assert.equal(activeBot.killed, false);
    assert.equal(activeBot.enabled, true);
    assert.equal(idleBot.killed, true);
    assert.equal(idleBot.enabled, false);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Policy lease hours + revoke-all, filteredSummary, bots 7-dot recentRuns, runs/:id redaction, gateway/status, and GMA conflicts/lastAutoLearned", async () => {
  const { dir, app } = makeControlPlaneTestApp();
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const auth = { Authorization: "Basic " + Buffer.from("replex:pw-cpw-secret").toString("base64") };

  try {
    // 1. Trigger a stage-1 NO_REPLY run + real session L2 mail + browser handoff tickets
    await app.scheduler.runBot("active-bot", { triggerType: "cron" });

    const sessTok = app.broker.openRunSession({
      runId: "run-cpw-1",
      bot: app.db.prepare("SELECT * FROM bots WHERE id = 'active-bot'").get(),
    });
    // Actually fetch hydrated bot via scheduler getBot style so config works:
    app.broker.closeRunSession(sessTok);

    const activeBotsRes = await (await fetch(`${base}/api/bots`, { headers: auth })).json();
    const hydratedBot = activeBotsRes.bots.find((b) => b.id === "active-bot");
    assert.equal(Array.isArray(hydratedBot.recentRuns), true);
    assert.equal(hydratedBot.recentRuns.length, 1);
    assert.equal(hydratedBot.recentRuns[0].status, "filtered_noop");
    assert.equal(hydratedBot.stepsSummary.some((s) => s.capability === "stage1_filter"), true);

    app.scheduler._insertRun(
      "run-cpw-1",
      "active-bot",
      "manual",
      0,
      "waiting_approval",
      "claude",
      new Date().toISOString(),
      null,
      "결재 대기 secret=re_secret_cpw_token_do_not_leak",
      "RAW filter leak re_secret_cpw_token_do_not_leak",
      null,
    );
    const tok2 = app.broker.openRunSession({ runId: "run-cpw-1", bot: hydratedBot });
    const sess2 = app.broker.getSessionByToken(tok2);
    app.broker.recordUntrustedContext(sess2, "mail.list_unread", "leaked re_secret_cpw_token_do_not_leak header");
    const mailOut = await app.broker.invokeCapability(sess2, "mail.send", {
      to: "boss@acme.example",
      subject: "초안 확인",
      body: "Secret re_secret_cpw_token_do_not_leak draft body",
    });
    app.broker.closeRunSession(tok2);

    app.scheduler._insertRun(
      "run-cpw-gw-1",
      "active-bot",
      "gateway:telegram",
      0,
      "failed",
      "hermes:local",
      new Date().toISOString(),
      new Date().toISOString(),
      "gateway secret=re_secret_cpw_token_do_not_leak",
      "",
      "err secret=re_secret_cpw_token_do_not_leak",
    );

    // 2. Verify zero secret leakage across ALL run-exposing endpoints + SQLite row itself
    const storedRow = app.db.prepare(`SELECT summary, filter_output, error, tainted_sources_json FROM runs WHERE id = 'run-cpw-1'`).get();
    assert.equal(JSON.stringify(storedRow).includes("re_secret_cpw_token_do_not_leak"), false, "runs SQLite row must redact at write time");

    const endpoints = [
      "/api/runs/run-cpw-1",
      "/api/bots",
      "/api/gateway/status",
      "/api/digest",
      "/api/overview",
    ];
    for (const ep of endpoints) {
      const payloadText = await (await fetch(`${base}${ep}`, { headers: auth })).text();
      assert.equal(payloadText.includes("re_secret_cpw_token_do_not_leak"), false, `${ep} must never leak secret`);
    }

    const runDetail = await (await fetch(`${base}/api/runs/run-cpw-1`, { headers: auth })).json();
    assert.equal(runDetail.ok, true);
    assert.equal(runDetail.tickets.length, 1);

    // 3. Policy promotion validation consistency (/api/policy/promote rejects >8760 with 400 and files.delete with 403)
    const promOverMax = await fetch(`${base}/api/policy/promote`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        botId: "active-bot",
        capability: "mail.send",
        condition: { toDomain: "acme.example" },
        expiresInHours: 999999,
      }),
    });
    assert.equal(promOverMax.status, 400);

    const promDelete = await fetch(`${base}/api/policy/promote`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        botId: "active-bot",
        capability: "files.delete",
        condition: { pathPrefix: "notes" },
      }),
    });
    assert.equal(promDelete.status, 403);

    // /api/gateway/inbound blocks disabled bot (idle-bot) with 409
    const gwDisabled = await fetch(`${base}/api/gateway/inbound`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_gw_cpw_secret_123", "Content-Type": "application/json" },
      body: JSON.stringify({ channel: "telegram", senderId: "u1", botId: "idle-bot", text: "run idle" }),
    });
    assert.equal(gwDisabled.status, 409);

    // Approve ticket with inline edit + 3-hour lease promotion, then verify policy/revoke-all
    const invalidHours = await fetch(`${base}/api/tickets/${mailOut.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ promoteHours: 0 }),
    });
    assert.equal(invalidHours.status, 400);

    const appRes = await (
      await fetch(`${base}/api/tickets/${mailOut.ticketId}/approve`, {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({
          editedPayload: { to: "boss@acme.example", subject: "수정된 제목", body: "깔끔한 본문" },
          delayMs: 0,
          promoteCondition: { toDomain: "acme.example" },
          promoteHours: 3,
        }),
      })
    ).json();
    assert.equal(appRes.ticket.status, "executed");

    const rulesRes = await (await fetch(`${base}/api/policy/rules`, { headers: auth })).json();
    assert.equal(rulesRes.rules.length, 1);
    const diffHours = (new Date(rulesRes.rules[0].expiresAt).getTime() - new Date(rulesRes.rules[0].createdAt).getTime()) / 3600000;
    assert.equal(diffHours > 2.9 && diffHours < 3.1, true, `Expected ~3h lease, got ${diffHours}`);

    const revokeAllRes = await (await fetch(`${base}/api/policy/revoke-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" })).json();
    assert.equal(revokeAllRes.revokedCount, 1);
    assert.equal((await (await fetch(`${base}/api/policy/rules`, { headers: auth })).json()).rules.length, 0);

    // 4. Verify GMA conflicts & lastAutoLearned & conflict tab filter
    const memB = app.gma.record({ scope: "bot:active-bot", kind: "rule", text: "외부 보고는 요약 먼저", actor: "human" });
    const memC = app.gma.record({ scope: "bot:active-bot", kind: "rule", text: "외부 보고는 원문 전체 먼저", actor: "human" });
    app.gma.addLink({ fromId: memB.id, toId: memC.id, relation: "contradicts", reason: "보고 방식 상충" });

    const memListRes = await (await fetch(`${base}/api/memory?state=conflict`, { headers: auth })).json();
    assert.equal(memListRes.conflicts.length, 1);
    assert.equal(memListRes.memories.length, 2);
    assert.ok(memListRes.lastAutoLearned, "lastAutoLearned must populate after inline edit");

    // 5. Verify digest filteredSummary & overview counts
    const digRes = await (await fetch(`${base}/api/digest`, { headers: auth })).json();
    assert.equal(digRes.filteredSummary.today.filteredNoop, 1);
    const ov = await (await fetch(`${base}/api/overview`, { headers: auth })).json();
    assert.equal(ov.counts.todayFilteredNoop, 1);
    assert.equal(ov.counts.memoriesConflict, 1);

    // Memory '전체' tab count must match `/api/memory?state=all` returned rows even when withdrawn/superseded rows exist
    await fetch(`${base}/api/memory/withdraw`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ id: memC.id, reason: "상충 테스트 철회" }),
    });
    const memAllRes = await (await fetch(`${base}/api/memory?state=all`, { headers: auth })).json();
    assert.equal(memAllRes.counts.total, memAllRes.memories.length, "counts.total must match state=all list length");

    // 6. Verify /api/gateway/status never exposes gateway/mcp/api tokens
    const gwRes = await (await fetch(`${base}/api/gateway/status`, { headers: auth })).json();
    assert.equal(gwRes.configured, true);
    const gwSerialized = JSON.stringify(gwRes);
    assert.equal(gwSerialized.includes("ak_gw_cpw_secret_123"), false);
    assert.equal(gwSerialized.includes("ak_mcp_cpw_999"), false);
    assert.equal(gwSerialized.includes("ak_api_cpw_999"), false);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Runtime reliability fixes: partial individual revive keeps globalKilled, pre-exec promotion check prevents sent-as-failed, and full run/digest/command/MCP redaction", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ak-cpw-r2-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(path.join(botsDir, "mail-bot"), { recursive: true });
  fs.mkdirSync(path.join(botsDir, "file-bot"), { recursive: true });

  fs.writeFileSync(
    path.join(botsDir, "mail-bot", "bot.yaml"),
    `id: mail-bot
name: 메일 봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
  - name: digest.add_item
    level: L1
  - name: mail.send
    level: L2
  - name: files.delete
    level: L2
dryRunSample:
  calls:
    - capability: mail.send
      arguments:
        to: demo@acme.example
        subject: Secret re_secret_r2_leak
        body: Body re_secret_r2_leak
`,
  );

  fs.writeFileSync(
    path.join(botsDir, "file-bot", "bot.yaml"),
    `id: file-bot
name: 파일 봇
enabled: false
capabilities:
  - name: files.delete
    level: L2
`,
  );

  const cfg = loadConfig({
    AGENT_KERNEL_HOST: "127.0.0.1",
    AGENT_KERNEL_PORT: "0",
    AGENT_KERNEL_DATA_DIR: dir,
    AGENT_KERNEL_BOTS_DIR: botsDir,
    AGENT_KERNEL_USER: "replex",
    AGENT_KERNEL_PASSWORD: "pw-r2-secret",
    AGENT_KERNEL_API_TOKEN: "ak_api_r2_999",
    AGENT_KERNEL_MCP_TOKEN: "ak_mcp_r2_999",
    AGENT_KERNEL_GATEWAY_WEBHOOK_TOKEN: "ak_gw_r2_secret_123",
  });
  ensureDataDirs(cfg);
  fs.mkdirSync(path.join(cfg.workspaceRoot, "notes"), { recursive: true });
  fs.writeFileSync(path.join(cfg.workspaceRoot, "notes", "keep.md"), "must stay");

  let app;
  let failCliWithSecret = false;
  const mockCliHandler = async ({ brokerUrl, runToken }) => {
    if (failCliWithSecret) {
      throw new Error("CLI auth failed: token=re_secret_r2_leak");
    }
    const callBroker = (name, args) =>
      fetch(brokerUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${runToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
      });
    await callBroker("files.write_note", { path: "notes/n1.md", content: "secret re_secret_r2_leak inside note" });
    await callBroker("digest.add_item", { title: "Title re_secret_r2_leak", summary: "Summary re_secret_r2_leak", slot: "morning" });
    return { stdout: JSON.stringify({ result: "Done re_secret_r2_leak" }) };
  };

  app = createKernelApp(cfg, {
    allowKeychain: false,
    vaultOverrides: { "mail.resend_api_key": "re_secret_r2_leak" },
    extraCtx: { disableLiveMail: true, disableLiveCalendar: true },
    mockCliHandler,
  });

  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const auth = { Authorization: "Basic " + Buffer.from("replex:pw-r2-secret").toString("base64") };

  try {
    // A. Partial individual revive after global kill keeps globalKilled=true until revive-all completes remaining bot
    await fetch(`${base}/api/kill-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
    await fetch(`${base}/api/bots/file-bot/revive`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" });
    const ovPartial = await (await fetch(`${base}/api/overview`, { headers: auth })).json();
    assert.equal(ovPartial.globalKilled, true, "globalKilled must remain true while mail-bot is still halted globally");

    const revRemaining = await (await fetch(`${base}/api/revive-all`, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: "{}" })).json();
    assert.equal(revRemaining.revivedBots, 1);
    assert.equal(revRemaining.reenabledBots, 1);
    const ovAfter = await (await fetch(`${base}/api/overview`, { headers: auth })).json();
    assert.equal(ovAfter.globalKilled, false);

    // B. P1-1 Secret redaction across POST /api/command, POST /api/bots/:id/run, POST /api/gateway/inbound, GET /api/digest, MCP kernel_run_bot, and Dry-Run preview
    const cmdText = await (
      await fetch(`${base}/api/command`, {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ botId: "mail-bot", instruction: "summarize re_secret_r2_leak" }),
      })
    ).text();
    assert.equal(cmdText.includes("re_secret_r2_leak"), false, "/api/command response must redact secrets in run steps");

    const runText = await (
      await fetch(`${base}/api/bots/mail-bot/run`, {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: "{}",
      })
    ).text();
    assert.equal(runText.includes("re_secret_r2_leak"), false, "/api/bots/:id/run response must redact secrets");

    const gwText = await (
      await fetch(`${base}/api/gateway/inbound`, {
        method: "POST",
        headers: { Authorization: "Bearer ak_gw_r2_secret_123", "Content-Type": "application/json" },
        body: JSON.stringify({ channel: "telegram", senderId: "u1", botId: "mail-bot", text: "msg re_secret_r2_leak" }),
      })
    ).text();
    assert.equal(gwText.includes("re_secret_r2_leak"), false, "/api/gateway/inbound response must redact secrets");

    const mcpRunText = await (
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { Authorization: "Bearer ak_mcp_r2_999", "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "kernel_run_bot", arguments: { botId: "mail-bot", instruction: "mcp re_secret_r2_leak" } } }),
      })
    ).text();
    assert.equal(mcpRunText.includes("re_secret_r2_leak"), false, "MCP kernel_run_bot response must redact secrets");

    const digestText = await (await fetch(`${base}/api/digest`, { headers: auth })).text();
    assert.equal(digestText.includes("re_secret_r2_leak"), false, "/api/digest (digests/activity/runs) must never leak secrets");

    const stepsRows = app.db.prepare(`SELECT input_json, output_json FROM steps`).all();
    assert.equal(JSON.stringify(stepsRows).includes("re_secret_r2_leak"), false, "SQLite steps table must redact inputs/outputs");

    // C. P1-2 Pre-execution promotion validation prevents mail sent + marked failed OR file deleted + 403
    const { getBot } = await import("../src/bot-loader.mjs");
    const hMail = getBot(app.db, "mail-bot");
    app.scheduler._insertRun("run-r2-p12", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "결재 대기", "", null);
    const tokP12 = app.broker.openRunSession({ runId: "run-r2-p12", bot: hMail });
    const sessP12 = app.broker.getSessionByToken(tokP12);
    const mailReq = await app.broker.invokeCapability(sessP12, "mail.send", {
      to: "boss@acme.example",
      subject: "견적 회신",
      body: "Original body",
    });
    app.broker.closeRunSession(tokP12);

    const mismatchResp = await fetch(`${base}/api/tickets/${mailReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        editedPayload: { to: "ceo@other.example", subject: "견적 회신", body: "Edited body" },
        delayMs: 0,
        promoteCondition: { toDomain: "acme.example" },
      }),
    });
    assert.equal(mismatchResp.status, 400, "Mismatched promoteCondition on edited recipient must fail BEFORE execution with 400");
    assert.equal(app.broker.getTicket(mailReq.ticketId).status, "pending", "Rejected pre-exec promotion must leave ticket pending without sending mail");
    const sentDir = path.join(cfg.workspaceRoot, "outbox", "sent");
    const sentFilesBefore = fs.existsSync(sentDir) ? fs.readdirSync(sentDir) : [];
    assert.equal(sentFilesBefore.length, 0, "Mail must NOT be written/sent when promoteCondition is invalid");

    // Now approve with matching promoteCondition -> executes cleanly
    const matchResp = await fetch(`${base}/api/tickets/${mailReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({
        editedPayload: { to: "ceo@other.example", subject: "견적 회신", body: "Edited body" },
        delayMs: 0,
        promoteCondition: { toDomain: "other.example" },
        promoteHours: 3,
      }),
    });
    assert.equal(matchResp.status, 200);
    assert.equal((await matchResp.json()).ticket.status, "executed");

    // files.delete L2 ticket approved with promoteCondition must fail with 403 BEFORE deleting file
    app.scheduler._insertRun("run-r2-del", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "삭제 대기", "", null);
    const tokDel = app.broker.openRunSession({ runId: "run-r2-del", bot: hMail });
    const delReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokDel), "files.delete", { path: "notes/keep.md" });
    app.broker.closeRunSession(tokDel);

    const delPromResp = await fetch(`${base}/api/tickets/${delReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ delayMs: 0, promoteCondition: { pathPrefix: "notes" } }),
    });
    assert.equal(delPromResp.status, 403);
    assert.equal(fs.existsSync(path.join(cfg.workspaceRoot, "notes", "keep.md")), true, "files.delete must NOT execute when invalid promotion is requested");

    // Regression checks: source/HTTP/MCP error redaction on CLI failures, missing-path deletes, and at-rest DB redaction on successful execution
    app.scheduler._insertRun("run-atrest-mail", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "발송 대기", "", null);
    const tokAtRest = app.broker.openRunSession({ runId: "run-atrest-mail", bot: hMail });
    const atRestReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokAtRest), "mail.send", {
      to: "audit@atrest.example",
      subject: "Approved summary re_secret_r2_leak",
      body: "Body re_secret_r2_leak",
    });
    app.broker.closeRunSession(tokAtRest);
    const atRestResp = await fetch(`${base}/api/tickets/${atRestReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ delayMs: 0 }),
    });
    assert.equal(atRestResp.status, 200);
    const rawTicketRow = app.db.prepare(`SELECT execution_result_json FROM action_tickets WHERE id = ?`).get(atRestReq.ticketId);
    assert.equal(rawTicketRow.execution_result_json.includes("re_secret_r2_leak"), false, "DB action_tickets.execution_result_json must redact secrets at rest");
    assert.equal(rawTicketRow.execution_result_json.includes("[REDACTED_SECRET]"), true);
    failCliWithSecret = true;
    const mcpRunErrResp = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_r2_999", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 91, method: "tools/call", params: { name: "kernel_run_bot", arguments: { botId: "mail-bot" } } }),
    });
    failCliWithSecret = false;
    assert.equal(mcpRunErrResp.status, 200);
    const mcpRunErrJson = await mcpRunErrResp.json();
    const mcpRunErrText = mcpRunErrJson.result?.content?.[0]?.text || "";
    assert.equal(mcpRunErrJson.result?.isError, true);
    assert.equal(mcpRunErrText.includes("re_secret_r2_leak"), false, "MCP kernel_run_bot error must redact secrets");
    assert.equal(mcpRunErrText.includes("[REDACTED_SECRET]"), true);

    failCliWithSecret = true;
    const httpRunErrResp = await fetch(`${base}/api/bots/mail-bot/run`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: "{}",
    });
    failCliWithSecret = false;
    const httpRunErrText = await httpRunErrResp.text();
    assert.equal(httpRunErrResp.status, 500);
    assert.equal(httpRunErrText.includes("re_secret_r2_leak"), false, "HTTP /api/bots/:id/run error must redact secrets");

    app.scheduler._insertRun("run-r3-del-mcp", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "MCP 삭제 대기", "", null);
    const tokDelMcp = app.broker.openRunSession({ runId: "run-r3-del-mcp", bot: hMail });
    const delMcpReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokDelMcp), "files.delete", { path: "notes/re_secret_r2_leak.md" });
    app.broker.closeRunSession(tokDelMcp);

    const mcpDelErrResp = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_r2_999", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 92, method: "tools/call", params: { name: "kernel_approve", arguments: { ticketId: delMcpReq.ticketId, delayMs: 0 } } }),
    });
    assert.equal(mcpDelErrResp.status, 200);
    const mcpDelErrJson = await mcpDelErrResp.json();
    const mcpDelErrText = mcpDelErrJson.result?.content?.[0]?.text || "";
    assert.equal(mcpDelErrJson.result?.isError, true);
    assert.equal(mcpDelErrText.includes("re_secret_r2_leak"), false, "MCP kernel_approve error must redact secrets");
    assert.equal(mcpDelErrText.includes("[REDACTED_SECRET]"), true);

    app.scheduler._insertRun("run-r3-del-http", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "HTTP 삭제 대기", "", null);
    const tokDelHttp = app.broker.openRunSession({ runId: "run-r3-del-http", bot: hMail });
    const delHttpReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokDelHttp), "files.delete", { path: "notes/re_secret_r2_leak.md" });
    app.broker.closeRunSession(tokDelHttp);

    const httpDelErrResp = await fetch(`${base}/api/tickets/${delHttpReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ delayMs: 0 }),
    });
    const httpDelErrText = await httpDelErrResp.text();
    assert.equal(httpDelErrResp.status, 500);
    assert.equal(httpDelErrText.includes("re_secret_r2_leak"), false, "HTTP /api/tickets/:id/approve error must redact secrets");
    const delHttpTicketJson = JSON.stringify(app.broker.getTicket(delHttpReq.ticketId));
    assert.equal(delHttpTicketJson.includes("re_secret_r2_leak"), false, "Failed ticket record must redact secrets");
    assert.equal(delHttpTicketJson.includes("[REDACTED_SECRET]"), true);

    // Claude R1 hardening regressions: reject/audit/pending_note & runtime token redaction, persistent capability tightenings across reload, and pre-approve/pre-exec bot L3 re-check
    app.scheduler._insertRun("run-r4-rej", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "거절 마스킹 대기", "", null);
    const tokRej = app.broker.openRunSession({ runId: "run-r4-rej", bot: hMail });
    const rejReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokRej), "mail.send", {
      to: "rej@redact.example",
      subject: "Reject redaction check",
      body: "Body text",
    });
    app.broker.closeRunSession(tokRej);
    const cdNoteResp = await fetch(`${base}/api/tickets/${rejReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ delayMs: 5000, note: "note with pw-r2-secret and ak_mcp_r2_999" }),
    });
    assert.equal(cdNoteResp.status, 200);
    const pendingNoteRow = app.db.prepare(`SELECT pending_note FROM action_tickets WHERE id = ?`).get(rejReq.ticketId);
    assert.equal(pendingNoteRow.pending_note.includes("pw-r2-secret"), false, "pending_note must redact runtime uiPassword");
    assert.equal(pendingNoteRow.pending_note.includes("ak_mcp_r2_999"), false, "pending_note must redact runtime mcpToken");

    const rejResp = await fetch(`${base}/api/tickets/${rejReq.ticketId}/reject`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "blocked token re_secret_r2_leak and pw-r2-secret" }),
    });
    assert.equal(rejResp.status, 200);
    const rejRawRow = app.db.prepare(`SELECT decision_reason FROM action_tickets WHERE id = ?`).get(rejReq.ticketId);
    assert.equal(rejRawRow.decision_reason.includes("re_secret_r2_leak"), false, "decision_reason must redact secrets at rest");
    assert.equal(rejRawRow.decision_reason.includes("pw-r2-secret"), false, "decision_reason must redact runtime secrets at rest");
    const rejAuditRows = app.db.prepare(`SELECT detail_json FROM audit_events WHERE target_id = ?`).all(rejReq.ticketId);
    assert.equal(JSON.stringify(rejAuditRows).includes("re_secret_r2_leak"), false, "audit_events must redact secrets centrally");
    assert.equal(JSON.stringify(rejAuditRows).includes("pw-r2-secret"), false, "audit_events must redact runtime tokens centrally");

    // Persistent capability lock across reload + blocking pending ticket when bot locks capability to L3
    app.scheduler._insertRun("run-r4-lock", "mail-bot", "manual", 0, "waiting_approval", "claude", new Date().toISOString(), null, "잠금 전 대기", "", null);
    const tokLock = app.broker.openRunSession({ runId: "run-r4-lock", bot: hMail });
    const lockReq = await app.broker.invokeCapability(app.broker.getSessionByToken(tokLock), "mail.send", {
      to: "lock@after.example",
      subject: "Queued before L3 lock",
      body: "Must not send after bot capability locked to L3",
    });
    app.broker.closeRunSession(tokLock);

    const lockWriteResp = await fetch(`${base}/api/bots/mail-bot/capability-level`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "files.write_note", level: "L3" }),
    });
    assert.equal(lockWriteResp.status, 200);

    const lockMailResp = await fetch(`${base}/api/bots/mail-bot/capability-level`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "mail.send", level: "L3" }),
    });
    assert.equal(lockMailResp.status, 200);

    const { loadBotsFromDir } = await import("../src/bot-loader.mjs");
    loadBotsFromDir(app.db, botsDir, { workspaceRoot: cfg.workspaceRoot });
    const reloadedBot = getBot(app.db, "mail-bot");
    assert.equal(reloadedBot.config.capabilityLevels["files.write_note"], "L3", "UI L3 lock must persist across bot reload/restart");
    assert.equal(reloadedBot.config.capabilityLevels["mail.send"], "L3", "mail.send L3 lock must persist across bot reload/restart");

    const blockedApproveResp = await fetch(`${base}/api/tickets/${lockReq.ticketId}/approve`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ delayMs: 0 }),
    });
    assert.equal(blockedApproveResp.status, 403, "Pending ticket must be refused if bot capability was subsequently locked to L3");
    assert.equal(app.broker.getTicket(lockReq.ticketId).status, "pending");

    // Claude R2 [P2-A] & [P2-C] regressions: mid-run live L3 lock takes effect immediately on open sessions, and doctor reports age_vault check
    app.scheduler._insertRun("run-r4-mid", "mail-bot", "manual", 0, "running", "claude", new Date().toISOString(), null, "실행 중 잠금 점검", "", null);
    const tokMid = app.broker.openRunSession({ runId: "run-r4-mid", bot: getBot(app.db, "mail-bot") });
    const sessMid = app.broker.getSessionByToken(tokMid);
    const lockDigestResp = await fetch(`${base}/api/bots/mail-bot/capability-level`, {
      method: "POST",
      headers: { ...auth, "Content-Type": "application/json" },
      body: JSON.stringify({ capability: "digest.add_item", level: "L3" }),
    });
    assert.equal(lockDigestResp.status, 200);
    await assert.rejects(
      () => app.broker.invokeCapability(sessMid, "digest.add_item", { title: "Blocked mid-run", summary: "Should not add", slot: "morning" }),
      /L3 policy/,
    );
    app.broker.closeRunSession(tokMid);

    const docResp = await fetch(`${base}/api/doctor`, { headers: auth });
    assert.equal(docResp.status, 200);
    const docJson = await docResp.json();
    assert.equal(docJson.checks.some((c) => c.id === "age_vault"), true, "doctor must inspect encrypted age vault availability");
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
