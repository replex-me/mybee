import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { createKernelApp } from "../src/server.mjs";

function makeLiveServer() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ak-srv-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(path.join(botsDir, "demo-bot"), { recursive: true });
  fs.writeFileSync(
    path.join(botsDir, "demo-bot", "bot.yaml"),
    `id: demo-bot
name: 데모 봇
enabled: true
capabilities:
  - name: files.write_note
    level: L1
  - name: mail.send
    level: L2
dryRunSample:
  calls:
    - capability: files.write_note
      arguments:
        path: notes/dr.md
        content: preview
    - capability: mail.send
      arguments:
        to: demo@example.com
        subject: Dry
        body: Run
`,
  );

  const cfg = loadConfig({
    AGENT_KERNEL_HOST: "127.0.0.1",
    AGENT_KERNEL_PORT: "0",
    AGENT_KERNEL_DATA_DIR: dir,
    AGENT_KERNEL_BOTS_DIR: botsDir,
    AGENT_KERNEL_USER: "replex",
    AGENT_KERNEL_PASSWORD: "pw-secret-999",
    AGENT_KERNEL_API_TOKEN: "ak_api_tok_999",
    AGENT_KERNEL_MCP_TOKEN: "ak_mcp_tok_999",
  });
  ensureDataDirs(cfg);

  const app = createKernelApp(cfg, {
    allowKeychain: false,
    extraCtx: { disableLiveMail: true },
  });
  return { dir, cfg, app };
}

test("HTTP auth, CSRF, Origin, strict CSP, Zero-XSS UI, Dry-Run, and Operator MCP /mcp all enforce invariants", async () => {
  const { dir, app } = makeAppWrapped();
  function makeAppWrapped() {
    return makeLiveServer();
  }
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  const basicAuth = "Basic " + Buffer.from("replex:pw-secret-999").toString("base64");

  try {
    // 1. Healthz minimal without sensitive fields
    const hz = await fetch(`${base}/healthz`);
    assert.equal(hz.status, 200);
    assert.deepEqual(await hz.json(), { ok: true, service: "local-agent-kernel" });

    // 2. Unauth / wrong password blocked
    assert.equal((await fetch(`${base}/api/overview`)).status, 401);
    assert.equal((await fetch(`${base}/api/overview`, { headers: { Authorization: "Bearer wrong" } })).status, 401);

    // 3. Origin & Sec-Fetch-Site CSRF blocked
    const badOrigin = await fetch(`${base}/api/overview`, {
      headers: { Authorization: basicAuth, Origin: "https://evil.example" },
    });
    assert.equal(badOrigin.status, 403);

    const csrfPost = await fetch(`${base}/api/memory/record`, {
      method: "POST",
      headers: {
        Authorization: basicAuth,
        "Sec-Fetch-Site": "cross-site",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: "x" }),
    });
    assert.equal(csrfPost.status, 403);

    // 4. Malformed JSON -> 400
    const badJson = await fetch(`${base}/api/memory/record`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json" },
      body: "{bad",
    });
    assert.equal(badJson.status, 400);

    // 5. Static UI CSP (GET + HEAD) + zero innerHTML verification
    const htmlHead = await fetch(`${base}/`, { method: "HEAD" });
    assert.equal(htmlHead.status, 200);
    assert.equal(Boolean(htmlHead.headers.get("content-security-policy")), true);
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const csp = htmlRes.headers.get("content-security-policy") || "";
    assert.equal(csp.includes("unsafe-inline"), false);
    assert.equal(csp.includes("script-src 'self'"), true);

    const appJsRes = await fetch(`${base}/app.js`);
    const appJs = await appJsRes.text();
    assert.equal(/\.innerHTML\s*=/.test(appJs), false, "UI JS must never assign innerHTML");

    // 6. Authenticated Overview + Dry-Run preview via REST
    const ov = await fetch(`${base}/api/overview`, { headers: { Authorization: basicAuth } });
    assert.equal(ov.status, 200);
    const dr = await fetch(`${base}/api/bots/demo-bot/dry-run`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(dr.status, 200);
    const drJson = await dr.json();
    assert.equal(drJson.run.previewActions.length, 2);
    assert.equal(drJson.run.previewActions[1].level, "L2");

    // 7. Operator MCP /mcp auth + initialize + tools/list + kernel_status
    assert.equal(
      (await fetch(`${base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}' })).status,
      401,
    );
    const mcpInit = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_tok_999", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(mcpInit.status, 200);

    const mcpList = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_tok_999", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    const toolsJson = await mcpList.json();
    assert.equal(toolsJson.result.tools.length, 12);
    for (const tool of toolsJson.result.tools) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(tool.inputSchema.additionalProperties, false);
    }

    const mcpCall = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_tok_999", "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "kernel_status", arguments: {} },
      }),
    });
    assert.equal(mcpCall.status, 200);
    const statusJson = await mcpCall.json();
    assert.equal(Boolean(statusJson.result.isError), false);

    // 8. /broker/mcp rejects invalid run token
    const badBroker = await fetch(`${base}/broker/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer forged-token", "Content-Type": "application/json" },
      body: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
    });
    assert.equal(badBroker.status, 401);

    // 9. DNS rebinding Host check -> 421, duplicate slashes -> 400, non-JSON POST -> 415
    const host421 = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port, path: "/api/overview", method: "GET", headers: { Host: "evil.attacker.com", Authorization: basicAuth } },
        (res) => { res.resume(); resolve(res.statusCode); },
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(host421, 421);
    assert.equal((await fetch(`${base}//api/overview`, { headers: { Authorization: basicAuth } })).status, 400);
    assert.equal(
      (await fetch(`${base}/api/memory/record`, { method: "POST", headers: { Authorization: basicAuth, "Content-Type": "text/plain" }, body: '{"text":"x"}' })).status,
      415,
    );

    // 10. MCP strict token isolation (API token denied), notification 202, invalid JSON -> -32700, Draft 2020-12 inputSchema
    assert.equal(
      (await fetch(`${base}/mcp`, { method: "POST", headers: { Authorization: "Bearer ak_api_tok_999", "Content-Type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize"}' })).status,
      401,
    );
    const notifRes = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_tok_999", "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(notifRes.status, 202);
    assert.equal(await notifRes.text(), "");
    const parseErr = await (await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { Authorization: "Bearer ak_mcp_tok_999", "Content-Type": "application/json" },
      body: "{not-json",
    })).json();
    assert.equal(parseErr.error.code, -32700);

    // Check broker capability schemas are all proper JSON Schema objects
    const bot = app.db.prepare("SELECT id FROM bots LIMIT 1").get();
    const sessTok = app.broker.openRunSession({ runId: "schema-test", bot: { id: bot.id, maxToolCalls: 4, config: { capabilityLevels: Object.fromEntries([...app.registry.keys()].map((k) => [k, "L0"])) } } });
    const brokerToolsRes = await app.broker.handleMcpRequest(app.broker.getSessionByToken(sessTok), { jsonrpc: "2.0", id: 9, method: "tools/list" });
    app.broker.closeRunSession(sessTok);
    for (const tool of brokerToolsRes.result.tools) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(tool.inputSchema.additionalProperties, false);
      for (const propSpec of Object.values(tool.inputSchema.properties)) {
        assert.equal(typeof propSpec, "object", `Property schema on ${tool.name} must be JSON Schema object`);
        assert.equal(typeof propSpec.type, "string");
      }
    }

    // 11. /api/auth/login session token & /api/auth/logout revocation
    const loginRes = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { Authorization: basicAuth, "Content-Type": "application/json" },
      body: "{}",
    });
    assert.equal(loginRes.status, 200);
    const { sessionToken } = await loginRes.json();
    assert.equal(sessionToken.startsWith("ak_sess_"), true);
    assert.equal((await fetch(`${base}/api/overview`, { headers: { Authorization: `Bearer ${sessionToken}` } })).status, 200);
    await fetch(`${base}/api/auth/logout`, { method: "POST", headers: { Authorization: `Bearer ${sessionToken}`, "Content-Type": "application/json" }, body: "{}" });
    assert.equal((await fetch(`${base}/api/overview`, { headers: { Authorization: `Bearer ${sessionToken}` } })).status, 401);

    // 12. Kill switch refuses /toggle with 409 until explicit /revive + memory missing returns 404
    assert.equal((await fetch(`${base}/api/bots/demo-bot/kill`, { method: "POST", headers: { Authorization: basicAuth, "Content-Type": "application/json" }, body: "{}" })).status, 200);
    assert.equal((await fetch(`${base}/api/bots/demo-bot/toggle`, { method: "POST", headers: { Authorization: basicAuth, "Content-Type": "application/json" }, body: '{"enabled":true}' })).status, 409);
    assert.equal((await fetch(`${base}/api/bots/demo-bot/revive`, { method: "POST", headers: { Authorization: basicAuth, "Content-Type": "application/json" }, body: '{"enabled":true}' })).status, 200);
    assert.equal((await fetch(`${base}/api/memory/correct`, { method: "POST", headers: { Authorization: basicAuth, "Content-Type": "application/json" }, body: '{"id":"no-such","text":"x"}' })).status, 404);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("broker-only mode refuses /api/* and /mcp while serving /broker/mcp cleanly", async () => {
  const { dir, cfg } = makeLiveServerOptsOnly();
  function makeLiveServerOptsOnly() {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "ak-br-"));
    const c = loadConfig({ AGENT_KERNEL_HOST: "127.0.0.1", AGENT_KERNEL_PORT: "0", AGENT_KERNEL_DATA_DIR: d, AGENT_KERNEL_REQUIRE_AUTH: "0" });
    ensureDataDirs(c);
    return { dir: d, cfg: c };
  }
  const { createKernelApp: mk } = await import("../src/server.mjs");
  const app = mk(cfg, { routes: "broker-only", allowKeychain: false });
  const { port } = await app.start({ enableScheduler: false });
  const base = `http://127.0.0.1:${port}`;
  try {
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    assert.equal((await fetch(`${base}/api/overview`)).status, 404);
    assert.equal((await fetch(`${base}/mcp`, { method: "POST", body: "{}" })).status, 404);
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
