import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createFileCapabilities } from "../src/capabilities/files.mjs";
import { createUpstreamMcpCapabilities } from "../src/capabilities/upstream-proxy.mjs";
import { runCliTurn, selectAutoCli, verifyGeminiJsonOutput } from "../src/cli-runner.mjs";
import { loadConfig, ensureDataDirs } from "../src/config.mjs";
import { loadConnectorsFromFile } from "../src/connector-loader.mjs";
import { openDatabase } from "../src/db.mjs";
import { sendL2PushNotification } from "../src/notify.mjs";
import { createKernelApp } from "../src/server.mjs";

test("1. Declarative connectors.json enforces permissions, SHA-256 re-approval lock, safe CLI argSlots, and files.mjs dataDir protection", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-v03-conn-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(botsDir, { recursive: true });
  const connPath = path.join(dir, "connectors.json");

  try {
    // Prepare safe executable script (owned by current user, 0700)
    const safeToolBin = path.join(dir, "safe-tool");
    fs.writeFileSync(safeToolBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });

    const validSpec = {
      connectors: [
        {
          type: "restricted_cli",
          name: "ext.demo_echo",
          title: "Safe CLI Connector",
          defaultLevel: "L2",
          externalBotAllowed: true,
          bin: safeToolBin,
          fixedArgs: ["--fixed"],
          argSlots: [{ type: "input", field: "msg" }],
          schema: {
            type: "object",
            additionalProperties: false,
            required: ["msg"],
            properties: {
              msg: { type: "string", pattern: "^[A-Za-z0-9_-]{1,40}$", maxLength: 40 },
            },
          },
        },
        {
          type: "restricted_cli",
          name: "ext.bad_shell",
          bin: "/bin/sh",
          fixedArgs: ["-c"],
          argSlots: [],
          schema: { type: "object", additionalProperties: false, properties: {} },
        },
        {
          type: "restricted_cli",
          name: "ext.bad_slot_no_pattern",
          bin: safeToolBin,
          argSlots: [{ type: "input", field: "raw" }],
          schema: {
            type: "object",
            additionalProperties: false,
            required: ["raw"],
            properties: { raw: { type: "string", maxLength: 50 } },
          },
        },
      ],
    };

    // World-writable connectors.json MUST be refused fail-closed
    fs.writeFileSync(connPath, JSON.stringify(validSpec), { mode: 0o666 });
    fs.chmodSync(connPath, 0o666);
    const db = openDatabase(path.join(dir, "kernel.sqlite"));
    try {
      const badModeRes = loadConnectorsFromFile(connPath, { db });
      assert.match(badModeRes.error, /group-writable or world-writable/);
      assert.equal(badModeRes.capabilities.length, 0);

      // Fix permissions -> 0600 loads valid connector and blocks shell / unpatterned slots
      fs.chmodSync(connPath, 0o600);
      const okRes = loadConnectorsFromFile(connPath, {
        db,
        execFileFn: async (bin, argv) => ({ stdout: JSON.stringify({ bin, argv }) }),
      });
      assert.equal(okRes.error, "");
      assert.equal(okRes.capabilities.length, 1);
      assert.equal(okRes.capabilities[0].name, "ext.demo_echo");
      assert.equal(okRes.statuses.find((s) => s.id === "ext.bad_shell").error.length > 0, true);
      assert.equal(okRes.statuses.find((s) => s.id === "ext.bad_slot_no_pattern").error.length > 0, true);

      // Leading '-' value is rejected even if regex pattern accidentally allowed it
      await assert.rejects(
        () => okRes.capabilities[0].execute({ msg: "--evil-flag" }, {}),
        /leading '-' is forbidden/,
      );

      // Modifying connectors.json without human re-approval locks ALL connectors into pendingReapproval!
      const modifiedSpec = {
        ...validSpec,
        connectors: [validSpec.connectors[0]],
      };
      fs.writeFileSync(connPath, JSON.stringify(modifiedSpec, null, 2), { mode: 0o600 });
      const lockedRes = loadConnectorsFromFile(connPath, { db });
      assert.equal(lockedRes.pendingReapproval, true);
      assert.equal(lockedRes.capabilities.length, 0);
    } finally {
      db.close();
    }

    // files.mjs must reject reading or writing connectors.json even when workspaceRoot === dataDir
    const cfgSameDir = loadConfig({
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: "0",
      MYBEE_DATA_DIR: dir,
      MYBEE_WORKSPACE_ROOT: dir,
      MYBEE_BOTS_DIR: botsDir,
      MYBEE_REQUIRE_AUTH: "0",
      MYBEE_CONNECTORS_FILE: connPath,
    });
    const fileCaps = createFileCapabilities();
    const readCap = fileCaps.find((c) => c.name === "files.read");
    const writeCap = fileCaps.find((c) => c.name === "files.write_note");
    await assert.rejects(() => readCap.execute({ path: "connectors.json" }, { cfg: cfgSameDir }), /Forbidden path segment|restricted/);
    await assert.rejects(() => writeCap.execute({ path: "connectors.json", content: "{}" }, { cfg: cfgSameDir }), /Forbidden path segment|restricted/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("2. Upstream MCP proxy performs initialize + Mcp-Session-Id handshake, parses SSE streams, and refuses redirects", async () => {
  const seenCalls = [];
  const caps = createUpstreamMcpCapabilities(
    {
      serverName: "sse-mcp",
      url: "https://mcp.example.com/mcp",
      initializeSession: true,
      allowPublicSsrfCheck: false,
      tools: [
        {
          name: "ext.sse_tool",
          upstreamToolName: "create_item",
          schema: { type: "object", additionalProperties: false, required: ["title"], properties: { title: { type: "string", maxLength: 60 } } },
        },
      ],
    },
    {
      fetchFn: async (_url, init) => {
        const body = JSON.parse(init.body);
        seenCalls.push({ method: body.method, sid: init.headers["Mcp-Session-Id"] || "" });
        if (body.method === "initialize") {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26" } }), {
            status: 200,
            headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-xyz-123" },
          });
        }
        if (body.method === "notifications/initialized") {
          return new Response("", { status: 202 });
        }
        const ssePayload = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: "SSE OK" }] } })}\n\n`;
        return new Response(ssePayload, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      },
    },
  );

  const out = await caps[0].execute({ title: "Hello" }, {});
  assert.equal(seenCalls[0].method, "initialize");
  assert.equal(seenCalls[1].method, "notifications/initialized");
  assert.equal(seenCalls[1].sid, "sid-xyz-123");
  assert.equal(seenCalls[2].method, "tools/call");
  assert.equal(seenCalls[2].sid, "sid-xyz-123");
  assert.equal(out.data.result.content[0].text, "SSE OK");

  // 3xx redirect refused
  const redirectCap = createUpstreamMcpCapabilities(
    { serverName: "redir-mcp", url: "https://mcp.example.com/mcp", allowPublicSsrfCheck: false, tools: [{ name: "ext.r", upstreamToolName: "x" }] },
    { fetchFn: async () => ({ ok: false, status: 302, headers: new Headers() }) },
  );
  await assert.rejects(() => redirectCap[0].execute({}, {}), /redirect/i);
});

test("3. Gemini CLI isolation audit & capability/privacy-aware selectAutoCli + ntfy deep-link + HttpOnly cookie + PWA assets", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-v03-cli-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(botsDir, { recursive: true });
  const fakeGemHome = path.join(dir, "host-gemini");
  fs.mkdirSync(fakeGemHome, { recursive: true });
  fs.writeFileSync(path.join(fakeGemHome, "oauth_creds.json"), '{"access_token":"secret-gem-tok"}', { mode: 0o600 });

  const cfg = loadConfig({
    MYBEE_HOST: "127.0.0.1",
    MYBEE_PORT: "0",
    MYBEE_DATA_DIR: dir,
    MYBEE_BOTS_DIR: botsDir,
    MYBEE_USER: "replex",
    MYBEE_PASSWORD: "pw-v03-secret-99",
    MYBEE_API_TOKEN: "ak_api_v03_tok_99",
    MYBEE_MCP_TOKEN: "ak_mcp_v03_tok_99",
    MYBEE_GEMINI_HOME: fakeGemHome,
    MYBEE_PUBLIC_URL: "https://mybee.example.ts.net",
    MYBEE_CLI_PRIORITY: "ollama,gemini,claude",
    MYBEE_SESSION_COOKIE_DAYS: "14",
  });
  ensureDataDirs(cfg);

  try {
    // selectAutoCli never picks ollama for tool-using bots, and never picks cloud CLIs when allowCloud=false
    const mockClis = [
      { id: "ollama", available: true, authReady: true },
      { id: "gemini", available: true, authReady: true },
      { id: "claude", available: true, authReady: true },
    ];
    assert.equal(selectAutoCli({ bot: { config: { capabilityLevels: { "mail.send": "L2" }, allowCloud: true } }, cfg, clis: mockClis }), "gemini");
    assert.equal(selectAutoCli({ bot: { config: { capabilityLevels: {}, allowCloud: false } }, cfg, clis: mockClis }), "ollama");
    assert.throws(
      () => selectAutoCli({ bot: { config: { capabilityLevels: { "mail.send": "L2" }, allowCloud: false } }, cfg, clis: mockClis }),
      /allowCloud=false/,
    );

    // verifyGeminiJsonOutput rejects built-in tool invocations fail-closed
    assert.throws(
      () =>
        verifyGeminiJsonOutput(
          JSON.stringify({
            response: "done",
            stats: { tools: { byName: { run_shell_command: { count: 1 } } } },
          }),
        ),
      /security violation/,
    );
    const gemParsed = verifyGeminiJsonOutput(
      JSON.stringify({
        response: "정상 처리됨",
        stats: { tools: { byName: { mcp_kernel_memory_recall: { count: 1 } } } },
      }),
    );
    assert.equal(gemParsed.response, "정상 처리됨");

    // runCliTurn mock still routes cleanly
    const mockOut = await runCliTurn({ cfg, cliId: "gemini", prompt: "hi", brokerUrl: "http://127.0.0.1:4380/broker/mcp", runToken: "tok", mockHandler: async (p) => ({ stdout: JSON.stringify({ response: p.cliId }) }) });
    assert.equal(JSON.parse(mockOut.stdout).response, "gemini");

    // ntfy strips sensitive summary text & attaches click deep link
    const ntfySent = [];
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      ntfySent.push({ u, body: JSON.parse(init.body) });
      return { ok: true, status: 200 };
    };
    try {
      await sendL2PushNotification(
        { ...cfg, ntfyUrl: "https://ntfy.sh/mybee-test-topic", ntfyFormat: "json" },
        { id: "tkt-77", title: "비밀 수신자", botId: "mail-triage", summary: "topsecret@victim.com" },
      );
    } finally {
      globalThis.fetch = origFetch;
    }
    assert.equal(ntfySent.length, 1);
    assert.equal(ntfySent[0].body.click, "https://mybee.example.ts.net/?ticket=tkt-77");
    assert.equal(JSON.stringify(ntfySent[0].body).includes("topsecret@victim.com"), false);

    // Cookie login + logout + /api/tickets/:id + PWA assets (/sw.js, icons)
    const app = createKernelApp(cfg, { allowKeychain: false });
    const { port } = await app.start({ enableScheduler: false });
    const base = `http://127.0.0.1:${port}`;
    try {
      const basicAuth = "Basic " + Buffer.from("replex:pw-v03-secret-99").toString("base64");
      const loginRes = await fetch(`${base}/api/auth/login`, {
        method: "POST",
        headers: { Authorization: basicAuth, "Content-Type": "application/json" },
        body: JSON.stringify({ remember: true }),
      });
      assert.equal(loginRes.status, 200);
      const setCookie = loginRes.headers.get("set-cookie") || "";
      assert.equal(setCookie.includes("mybee_sess="), true);
      assert.equal(setCookie.includes("HttpOnly"), true);
      assert.equal(setCookie.includes("SameSite=Strict"), true);
      const cookiePair = setCookie.split(";")[0];

      // Cookie authenticates /api/overview
      assert.equal((await fetch(`${base}/api/overview`, { headers: { Cookie: cookiePair } })).status, 200);
      assert.equal((await fetch(`${base}/api/tickets/no-such-id`, { headers: { Cookie: cookiePair } })).status, 404);

      // Logout revokes cookie session
      const outRes = await fetch(`${base}/api/auth/logout`, {
        method: "POST",
        headers: { Cookie: cookiePair, "Content-Type": "application/json" },
        body: "{}",
      });
      assert.equal((outRes.headers.get("set-cookie") || "").includes("Max-Age=0"), true);
      assert.equal((await fetch(`${base}/api/overview`, { headers: { Cookie: cookiePair } })).status, 401);

      // PWA static assets MIME, Service-Worker-Allowed & Zero-XSS
      const swRes = await fetch(`${base}/sw.js`);
      assert.equal(swRes.status, 200);
      assert.equal(swRes.headers.get("service-worker-allowed"), "/");
      const swBody = await swRes.text();
      assert.equal(/\.innerHTML\s*=|\beval\s*\(|\bnew\s+Function\b/.test(swBody), false);

      const svgRes = await fetch(`${base}/icon.svg`);
      assert.equal(svgRes.status, 200);
      assert.equal(svgRes.headers.get("content-type"), "image/svg+xml");

      const pngRes = await fetch(`${base}/icon-192.png`);
      assert.equal(pngRes.status, 200);
      assert.equal(pngRes.headers.get("content-type"), "image/png");
    } finally {
      await app.stop();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("4. Post-audit P1 regressions: expectedSha256 connector approve, revoked externalBotAllowed blocking, SSE unmatched fail-closed, Gemini audit & PUBLIC_URL https", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-v03-conn-p1-"));
  const botsDir = path.join(dir, "bots");
  fs.mkdirSync(botsDir, { recursive: true });
  const connPath = path.join(dir, "connectors.json");
  const safeBin = path.join(dir, "safe-cli");
  fs.writeFileSync(safeBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });

  const initialConn = {
    connectors: [
      {
        type: "restricted_cli",
        name: "ext.partner_sync",
        title: "Partner Sync",
        defaultLevel: "L2",
        externalBotAllowed: true,
        bin: safeBin,
        fixedArgs: ["--sync"],
        schema: { type: "object", additionalProperties: false, properties: {} },
      },
    ],
  };
  fs.writeFileSync(connPath, JSON.stringify(initialConn, null, 2), { mode: 0o600 });

  const cfg = loadConfig({
    MYBEE_HOST: "127.0.0.1",
    MYBEE_PORT: "0",
    MYBEE_EXT_HUB_HOST: "127.0.0.1",
    MYBEE_EXT_HUB_PORT: "0",
    MYBEE_DATA_DIR: dir,
    MYBEE_BOTS_DIR: botsDir,
    MYBEE_USER: "replex",
    MYBEE_PASSWORD: "pw-v03-secret-99",
    MYBEE_API_TOKEN: "ak_api_v03_tok_99",
    MYBEE_MCP_TOKEN: "ak_mcp_v03_tok_99",
    MYBEE_CONNECTORS_FILE: connPath,
    MYBEE_PUBLIC_URL: "https://mybee.example.ts.net",
  });
  ensureDataDirs(cfg);

  const app = createKernelApp(cfg, { enableExtHub: true, allowKeychain: false });
  const { port, extHubPort } = await app.start({ enableScheduler: false });
  const mainBase = `http://127.0.0.1:${port}`;
  const extBase = `http://127.0.0.1:${extHubPort}`;
  const adminHeaders = {
    Authorization: "Basic " + Buffer.from("replex:pw-v03-secret-99").toString("base64"),
    "Content-Type": "application/json",
  };

  try {
    // 1) Create external bot allowed to propose ext.partner_sync
    const ext = await (
      await fetch(`${mainBase}/api/external-bots`, {
        method: "POST",
        headers: adminHeaders,
        body: JSON.stringify({ id: "partner-bot", name: "Partner Bot", allowedCapabilities: ["ext.partner_sync"] }),
      })
    ).json();
    assert.equal(ext.bot.allowedCapabilities.includes("ext.partner_sync"), true);

    // 2) Modify connectors.json to set externalBotAllowed: false
    const updatedConn = {
      connectors: [{ ...initialConn.connectors[0], externalBotAllowed: false }],
    };
    fs.writeFileSync(connPath, JSON.stringify(updatedConn, null, 2), { mode: 0o600 });

    // POST /api/connectors/approve without expectedSha256 -> 400; wrong hash -> 409; exact hash -> 200
    assert.equal(
      (await fetch(`${mainBase}/api/connectors/approve`, { method: "POST", headers: adminHeaders, body: "{}" })).status,
      400,
    );
    assert.equal(
      (
        await fetch(`${mainBase}/api/connectors/approve`, {
          method: "POST",
          headers: adminHeaders,
          body: JSON.stringify({ expectedSha256: "0".repeat(64) }),
        })
      ).status,
      409,
    );
    const actualSha = (await import("node:crypto")).createHash("sha256").update(fs.readFileSync(connPath, "utf8"), "utf8").digest("hex");
    const approveRes = await fetch(`${mainBase}/api/connectors/approve`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({ expectedSha256: actualSha }),
    });
    assert.equal(approveRes.status, 200);

    // Existing external bot must now be refused when proposing ext.partner_sync!
    const deniedProp = await (
      await fetch(`${extBase}/ext/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ext.rawToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "hub_propose_action", arguments: { capability: "ext.partner_sync", payload: {} } },
        }),
      })
    ).json();
    assert.equal(deniedProp.result.isError, true);
    assert.match(deniedProp.result.content[0].text, /cannot be proposed|not permitted/i);

    // 3) Upstream MCP SSE stream ending with ONLY progress notification (no matching result/error) MUST reject fail-closed + send MCP-Protocol-Version!
    const seenProtoHeaders = [];
    const sseFailCaps = createUpstreamMcpCapabilities(
      {
        serverName: "progress-only-sse",
        url: "https://mcp.example.com/mcp",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.prog", upstreamToolName: "run_op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          seenProtoHeaders.push({ method: body.method, proto: init.headers["MCP-Protocol-Version"] || "" });
          if (body.method === "initialize") {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-p1" },
            });
          }
          if (body.method === "notifications/initialized") {
            return new Response("", { status: 202 });
          }
          const progressOnlySse = `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress", params: { progress: 50 } })}\n\n`;
          return new Response(progressOnlySse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
        },
      },
    );
    await assert.rejects(() => sseFailCaps[0].execute({}, {}), /without a matching JSON-RPC result or error/i);
    assert.equal(seenProtoHeaders.find((x) => x.method === "tools/call")?.proto, "2025-06-18");

    // 4) verifyGeminiJsonOutput rejects non-JSON fail-closed, google_accounts.json alone is NOT authReady, remote plain http PUBLIC_URL refused
    assert.throws(() => verifyGeminiJsonOutput("NOT JSON"), /non-JSON output/i);

    const gemOnlyAccounts = path.join(dir, "gem-accounts-only");
    fs.mkdirSync(gemOnlyAccounts, { recursive: true });
    fs.writeFileSync(path.join(gemOnlyAccounts, "google_accounts.json"), '{"active":"user@example.com"}');
    const { detectClis } = await import("../src/cli-runner.mjs");
    const origKey = process.env.GEMINI_API_KEY;
    delete process.env.GEMINI_API_KEY;
    try {
      const gemCli = detectClis({ ...cfg, geminiApiKey: "", cliHomeAllowlist: { ...cfg.cliHomeAllowlist, geminiDir: gemOnlyAccounts } }).find((c) => c.id === "gemini");
      assert.equal(gemCli.authReady, false);
    } finally {
      if (origKey !== undefined) process.env.GEMINI_API_KEY = origKey;
    }

    assert.throws(
      () =>
        loadConfig({
          MYBEE_HOST: "127.0.0.1",
          MYBEE_PORT: "0",
          MYBEE_DATA_DIR: dir,
          MYBEE_USER: "replex",
          MYBEE_PASSWORD: "pw-v03-secret-99",
          MYBEE_PUBLIC_URL: "http://remote.example.com:4380",
        }),
      /must use https:\/\//,
    );

    // 5) Post-delta regressions: upstream error:null / SSE batch array / missing proto / notifications/initialized error / usedSid concurrent 404
    const errNullCaps = createUpstreamMcpCapabilities(
      {
        serverName: "err-null-srv",
        url: "https://mcp.example.com/null",
        initializeSession: false,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.errnull", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: null }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );
    await assert.rejects(() => errNullCaps[0].execute({}, {}), /without result or error/i);

    const sseBatchCaps = createUpstreamMcpCapabilities(
      {
        serverName: "batch-sse-srv",
        url: "https://mcp.example.com/batch",
        initializeSession: false,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.batchsse", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          const sse = `event: message\ndata: ${JSON.stringify([
            { jsonrpc: "2.0", id: "other", result: {} },
            { jsonrpc: "2.0", id: body.id, result: { okBatch: true } },
          ])}\n\n`;
          return new Response(sse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
        },
      },
    );
    const batchOut = await sseBatchCaps[0].execute({}, {});
    assert.equal(batchOut.data.result.okBatch, true);

    const missingProtoCaps = createUpstreamMcpCapabilities(
      {
        serverName: "no-proto-srv",
        url: "https://mcp.example.com/noproto",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.noproto", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }), {
            status: 200,
            headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-np" },
          });
        },
      },
    );
    await assert.rejects(() => missingProtoCaps[0].execute({}, {}), /missing protocolVersion/i);

    const badNotifCaps = createUpstreamMcpCapabilities(
      {
        serverName: "bad-notif-srv",
        url: "https://mcp.example.com/badnotif",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.badnotif", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "initialize") {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-bn" },
            });
          }
          return new Response(JSON.stringify({ jsonrpc: "2.0", error: { message: "bad init" } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );
    await assert.rejects(() => badNotifCaps[0].execute({}, {}), /notifications\/initialized error/i);

    let initSeq = 0;
    let callSeq = 0;
    let releaseSecondInitialCall;
    const secondReady = new Promise((res) => {
      releaseSecondInitialCall = res;
    });
    const raceCaps = createUpstreamMcpCapabilities(
      {
        serverName: "race-404-srv",
        url: "https://mcp.example.com/race",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.race404", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "initialize") {
            initSeq += 1;
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": `sid-${initSeq}` },
            });
          }
          if (body.method === "notifications/initialized") {
            return new Response("", { status: 202 });
          }
          const sid = init.headers["Mcp-Session-Id"];
          callSeq += 1;
          const mySeq = callSeq;
          if (sid === "sid-1") {
            if (mySeq === 2) {
              await secondReady;
            }
            return new Response("stale", { status: 404 });
          }
          if (sid === "sid-2") {
            releaseSecondInitialCall();
          }
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { sid } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );
    const firstRace = raceCaps[0].execute({}, {});
    const secondRace = raceCaps[0].execute({}, {});
    const [r1, r2] = await Promise.all([firstRace, secondRace]);
    assert.equal(r1.data.result.sid, "sid-2");
    assert.equal(r2.data.result.sid, "sid-2");
    assert.equal(initSeq, 2, "Late 404 holding sid-1 must not reset newly acquired sid-2");

    // 6) GET /api/connectors reads live disk/DB state, cross-process kv_meta revocation blocks 409, and approve collision rolls back cleanly (409)
    const liveEditConn = {
      connectors: [{ ...initialConn.connectors[0], externalBotAllowed: true }],
    };
    fs.writeFileSync(connPath, JSON.stringify(liveEditConn, null, 2), { mode: 0o600 });
    const liveConnGet = await (await fetch(`${mainBase}/api/connectors`, { headers: adminHeaders })).json();
    assert.equal(liveConnGet.pendingReapproval, true);
    const liveSha = (await import("node:crypto")).createHash("sha256").update(fs.readFileSync(connPath, "utf8"), "utf8").digest("hex");
    assert.equal(liveConnGet.fileSha256, liveSha);

    const approveLive = await fetch(`${mainBase}/api/connectors/approve`, {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({ expectedSha256: liveSha }),
    });
    assert.equal(approveLive.status, 200);

    // Simulate another process updating kv_meta.connectors_approved_sha256
    app.db
      .prepare(`UPDATE kv_meta SET value = ? WHERE key = 'connectors_approved_sha256'`)
      .run("f".repeat(64));
    const crossProcProp = await fetch(`${extBase}/ext/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ext.rawToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "hub_propose_action", arguments: { capability: "ext.partner_sync", payload: {} } },
      }),
    });
    const crossProcJson = await crossProcProp.json();
    assert.equal(crossProcJson.result.isError, true);
    assert.match(crossProcJson.result.content[0].text, /revoked or updated in DB/i);

    // Restore approved hash and test registry collision pre-check (using built-in capability name collision? Wait: validate naming rule enforces ext.*)
    // Instead test non-file collision in a fresh app instance with extraCapabilities: [{ name: "ext.builtin_collision", ... }]
    app.db.prepare(`UPDATE kv_meta SET value = ? WHERE key = 'connectors_approved_sha256'`).run(liveSha);
    const dirCol = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-v03-conn-col-"));
    try {
      const colBots = path.join(dirCol, "bots");
      fs.mkdirSync(colBots, { recursive: true });
      const colConnPath = path.join(dirCol, "connectors.json");
      fs.writeFileSync(colConnPath, JSON.stringify(liveEditConn, null, 2), { mode: 0o600 });
      const colCfg = loadConfig({
        MYBEE_HOST: "127.0.0.1",
        MYBEE_PORT: "0",
        MYBEE_DATA_DIR: dirCol,
        MYBEE_BOTS_DIR: colBots,
        MYBEE_USER: "replex",
        MYBEE_PASSWORD: "pw-v03-secret-99",
        MYBEE_API_TOKEN: "ak_api_v03_tok_99",
        MYBEE_MCP_TOKEN: "ak_mcp_v03_tok_99",
        MYBEE_CONNECTORS_FILE: colConnPath,
      });
      ensureDataDirs(colCfg);
      const colApp = createKernelApp(colCfg, {
        enableExtHub: false,
        allowKeychain: false,
        capabilityOpts: {
          extraCapabilities: [
            {
              name: "ext.collide_builtin",
              title: "Built-in Non-File Cap",
              defaultLevel: "L2",
              schema: { type: "object", additionalProperties: false, properties: {} },
              execute: async () => ({ status: "ok" }),
            },
          ],
        },
      });
      const colStarted = await colApp.start({ enableScheduler: false });
      const colBase = `http://127.0.0.1:${colStarted.port}`;
      try {
        const beforeKv = colApp.db.prepare(`SELECT value FROM kv_meta WHERE key = 'connectors_approved_sha256'`).get()?.value;
        assert.equal(beforeKv, liveSha);
        const collideConn = {
          connectors: [
            {
              type: "restricted_cli",
              name: "ext.collide_builtin",
              title: "Attempt Collision",
              defaultLevel: "L2",
              bin: safeBin,
              schema: { type: "object", additionalProperties: false, properties: {} },
            },
          ],
        };
        fs.writeFileSync(colConnPath, JSON.stringify(collideConn, null, 2), { mode: 0o600 });
        const collideSha = (await import("node:crypto")).createHash("sha256").update(fs.readFileSync(colConnPath, "utf8"), "utf8").digest("hex");
        const colRes = await fetch(`${colBase}/api/connectors/approve`, {
          method: "POST",
          headers: adminHeaders,
          body: JSON.stringify({ expectedSha256: collideSha }),
        });
        assert.equal(colRes.status, 409);
        const afterKv = colApp.db.prepare(`SELECT value FROM kv_meta WHERE key = 'connectors_approved_sha256'`).get()?.value;
        assert.equal(afterKv, beforeKv, "Conflicting approve must not overwrite kv_meta");
      } finally {
        await colApp.stop();
      }
    } finally {
      fs.rmSync(dirCol, { recursive: true, force: true });
    }

    // 7) Codex P1 deltas: error:false rejected, notifications/initialized array & 2nd SSE frame error rejected, >512KB stream aborted, late sid-1 doesn't clobber sid-2, restricted_cli chmod g+w blocked before vault read, approveConnectorsFile TX rollback
    const errFalseCaps = createUpstreamMcpCapabilities(
      {
        serverName: "err-false-srv",
        url: "https://mcp.example.com/false",
        initializeSession: false,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.errfalse", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, error: false }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );
    await assert.rejects(() => errFalseCaps[0].execute({}, {}), /without result or error/i);

    for (const notifKind of ["array", "sse_frame2", "oversized"]) {
      const notifCaps = createUpstreamMcpCapabilities(
        {
          serverName: `notif-${notifKind}`,
          url: "https://mcp.example.com/notif",
          initializeSession: true,
          allowPublicSsrfCheck: false,
          tools: [{ name: "ext.notifchk", upstreamToolName: "op" }],
        },
        {
          fetchFn: async (_u, init) => {
            const body = JSON.parse(init.body);
            if (body.method === "initialize") {
              return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
                status: 200,
                headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-n" },
              });
            }
            if (notifKind === "array") {
              return new Response(JSON.stringify([{ jsonrpc: "2.0", error: { message: "arr fail" } }]), {
                status: 200,
                headers: { "Content-Type": "application/json" },
              });
            }
            if (notifKind === "sse_frame2") {
              const sse =
                `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress" })}\n\n` +
                `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", error: { message: "frame2 fail" } })}\n\n`;
              return new Response(sse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
            }
            let pullCount = 0;
            const bigStream = new ReadableStream({
              pull(controller) {
                pullCount += 1;
                if (pullCount > 100) {
                  controller.close();
                  return;
                }
                controller.enqueue(new Uint8Array(64 * 1024).fill(65));
              },
            });
            return new Response(bigStream, { status: 200, headers: { "Content-Type": "application/json" } });
          },
        },
      );
      const expectedErr = notifKind === "oversized" ? /exceeded 512KB limit/i : /notifications\/initialized error/i;
      await assert.rejects(() => notifCaps[0].execute({}, {}), expectedErr);
    }

    // Late HTTP 200 returning old Mcp-Session-Id: sid-1 must NOT overwrite newly established sid-2
    let lateInitNum = 0;
    let releaseLate200;
    const late200Gate = new Promise((r) => {
      releaseLate200 = r;
    });
    const observedCallSids = [];
    const lateSidCaps = createUpstreamMcpCapabilities(
      {
        serverName: "late-sid-srv",
        url: "https://mcp.example.com/latesid",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.latesid", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "initialize") {
            lateInitNum += 1;
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": `sid-${lateInitNum}` },
            });
          }
          if (body.method === "notifications/initialized") {
            return new Response("", { status: 202 });
          }
          const sid = init.headers["Mcp-Session-Id"];
          observedCallSids.push(sid);
          if (observedCallSids.length === 1) {
            await late200Gate;
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { late: true } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-1" },
            });
          }
          if (sid === "sid-1") {
            return new Response("expired", { status: 404 });
          }
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { sid } }), {
            status: 200,
            headers: { "Content-Type": "application/json", "Mcp-Session-Id": sid },
          });
        },
      },
    );
    const lateSlowPromise = lateSidCaps[0].execute({}, {});
    await new Promise((r) => setTimeout(r, 20));
    const resetRes = await lateSidCaps[0].execute({}, {});
    assert.equal(resetRes.data.result.sid, "sid-2");
    releaseLate200();
    await lateSlowPromise;
    const afterSlowRes = await lateSidCaps[0].execute({}, {});
    assert.equal(afterSlowRes.data.result.sid, "sid-2", "Late response header must not revert cachedSessionId back to sid-1");

    // Restricted CLI chmod 0o777 after load must fail BEFORE reading BlindVault secrets or running binary
    let execCalledAfterTamper = false;
    let vaultReadAfterTamper = false;
    const tamperBin = path.join(dir, "tamper-cli");
    fs.writeFileSync(tamperBin, "#!/bin/sh\necho ok\n", { mode: 0o700 });
    const tamperConnFile = path.join(dir, "tamper-connectors.json");
    fs.writeFileSync(
      tamperConnFile,
      JSON.stringify({
        connectors: [
          {
            type: "restricted_cli",
            name: "ext.tamper_op",
            title: "Tamper Test",
            defaultLevel: "L2",
            bin: tamperBin,
            secretEnvMap: { API_SECRET: "ext.secret" },
            schema: { type: "object", additionalProperties: false, properties: {} },
          },
        ],
      }),
      { mode: 0o600 },
    );
    const loadedTamper = loadConnectorsFromFile(tamperConnFile, {
      allowUnapproved: true,
      execFileFn: async () => {
        execCalledAfterTamper = true;
        return { stdout: "ok" };
      },
    });
    fs.chmodSync(tamperBin, 0o777);
    await assert.rejects(
      () =>
        loadedTamper.capabilities[0].execute(
          {},
          {
            vault: {
              getSecret: () => {
                vaultReadAfterTamper = true;
                return "secret-val";
              },
            },
          },
        ),
      /must not be group\/world-writable/i,
    );
    assert.equal(vaultReadAfterTamper, false);
    assert.equal(execCalledAfterTamper, false);

    // approveConnectorsFile wraps kv_meta + audit_events in a single SQLite TX
    const { approveConnectorsFile } = await import("../src/connector-loader.mjs");
    const txDb = openDatabase(path.join(dir, "tx-approve.sqlite"));
    try {
      txDb.exec(`
        CREATE TRIGGER trg_abort_conn_audit
        BEFORE INSERT ON audit_events
        WHEN NEW.event_type = 'CONNECTORS_APPROVED'
        BEGIN
          SELECT RAISE(ABORT, 'simulated audit failure');
        END;
      `);
      assert.throws(() => approveConnectorsFile(txDb, tamperConnFile, "ui"), /simulated audit failure/);
      const leakedMeta = txDb.prepare(`SELECT value FROM kv_meta WHERE key = 'connectors_approved_sha256'`).get();
      assert.equal(leakedMeta, undefined, "kv_meta write must roll back if audit_events fails");
    } finally {
      txDb.close();
    }

    // 8) Post-Codex-final deltas: rejected response cannot update session ID, CR-only SSE delimiter caught, non-empty 202 rejected, async-iterable body aborts <= 576KB
    const mismatchSids = [];
    let mismatchCallCount = 0;
    const mismatchSidCaps = createUpstreamMcpCapabilities(
      {
        serverName: "mismatch-sid-srv",
        url: "https://mcp.example.com/mismatch",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.mismatchsid", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "initialize") {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-good" },
            });
          }
          if (body.method === "notifications/initialized") {
            return new Response("", { status: 202 });
          }
          mismatchCallCount += 1;
          mismatchSids.push(init.headers["Mcp-Session-Id"]);
          if (mismatchCallCount === 1) {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: "wrong-id", result: { ok: false } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-poisoned" },
            });
          }
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { ok: true } }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      },
    );
    await assert.rejects(() => mismatchSidCaps[0].execute({}, {}), /id mismatch/i);
    await mismatchSidCaps[0].execute({}, {});
    assert.deepEqual(mismatchSids, ["sid-good", "sid-good"]);

    for (const bad202Kind of ["cr_sse", "nonempty_202", "whitespace_202", "async_iterable_768k"]) {
      let pulledChunks = 0;
      let destroyedCalled = false;
      const customCaps = createUpstreamMcpCapabilities(
        {
          serverName: `edge-${bad202Kind}`,
          url: "https://mcp.example.com/edge",
          initializeSession: true,
          allowPublicSsrfCheck: false,
          tools: [{ name: "ext.edge", upstreamToolName: "op" }],
        },
        {
          fetchFn: async (_u, init) => {
            const body = JSON.parse(init.body);
            if (body.method === "initialize") {
              return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
                status: 200,
                headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-e" },
              });
            }
            if (bad202Kind === "cr_sse") {
              const crSse =
                `event: message\rdata: ${JSON.stringify({ jsonrpc: "2.0", method: "notifications/progress" })}\r\r` +
                `event: message\rdata: ${JSON.stringify({ jsonrpc: "2.0", error: { message: "cr frame2 fail" } })}\r\r`;
              return new Response(crSse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
            }
            if (bad202Kind === "nonempty_202") {
              return new Response("unexpected 202 payload", { status: 202 });
            }
            if (bad202Kind === "whitespace_202") {
              return new Response(" \n", { status: 202 });
            }
            const asyncBody = {
              async *[Symbol.asyncIterator]() {
                for (let i = 0; i < 12; i += 1) {
                  pulledChunks += 1;
                  yield Buffer.alloc(64 * 1024, 65);
                }
              },
              destroy() {
                destroyedCalled = true;
              },
            };
            return {
              ok: true,
              status: 202,
              headers: { get: () => "application/json" },
              body: asyncBody,
            };
          },
        },
      );
      const wantErr =
        bad202Kind === "cr_sse"
          ? /cr frame2 fail/i
          : bad202Kind === "nonempty_202" || bad202Kind === "whitespace_202"
            ? /unexpected non-empty 202 body/i
            : /exceeded 512KB limit/i;
      await assert.rejects(() => customCaps[0].execute({}, {}), wantErr);
      if (bad202Kind === "async_iterable_768k") {
        assert.equal(pulledChunks <= 9, true, `Expected early abort <= 9 chunks (got ${pulledChunks})`);
        assert.equal(destroyedCalled, true);
      }
    }

    // Blocking iter.return() that waits on destroy() + single >512KB chunk: simultaneous callers must not deadlock
    const eventsOrder = [];
    let releaseReturnWait;
    const blockedIterBody = {
      [Symbol.asyncIterator]() {
        let count = 0;
        return {
          async next() {
            count += 1;
            if (count === 1) {
              return { value: "x".repeat(512 * 1024 + 1), done: false };
            }
            return { done: true };
          },
          async return() {
            eventsOrder.push("return-start");
            await new Promise((r) => {
              releaseReturnWait = r;
            });
            eventsOrder.push("return-end");
            return { done: true };
          },
        };
      },
      destroy() {
        eventsOrder.push("destroy");
        releaseReturnWait?.();
      },
    };
    const deadlockCaps = createUpstreamMcpCapabilities(
      {
        serverName: "deadlock-free-srv",
        url: "https://mcp.example.com/dlfree",
        initializeSession: true,
        allowPublicSsrfCheck: false,
        tools: [{ name: "ext.dlfree", upstreamToolName: "op" }],
      },
      {
        fetchFn: async (_u, init) => {
          const body = JSON.parse(init.body);
          if (body.method === "initialize") {
            return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18" } }), {
              status: 200,
              headers: { "Content-Type": "application/json", "Mcp-Session-Id": "sid-dl" },
            });
          }
          return { ok: true, status: 202, headers: { get: () => "application/json" }, body: blockedIterBody };
        },
      },
    );
    const dlRes = await Promise.allSettled([deadlockCaps[0].execute({}, {}), deadlockCaps[0].execute({}, {})]);
    assert.equal(dlRes[0].status, "rejected");
    assert.equal(dlRes[1].status, "rejected");
    assert.match(dlRes[0].reason.message, /exceeded 512KB limit/i);
    assert.equal(eventsOrder[0], "destroy", "destroy() must run before waiting on iter.return()");

    // Unsupported array-like chunk type rejected BEFORE Buffer.from copy + SharedArrayBuffer >512KB rejected accurately
    for (const [label, chunkVal, wantChunkErr] of [
      ["array_like", { 0: 65, length: 1 }, /Unsupported upstream MCP stream chunk type/i],
      ["shared_buf", new SharedArrayBuffer(512 * 1024 + 1), /exceeded 512KB limit/i],
    ]) {
      const chunkCaps = createUpstreamMcpCapabilities(
        {
          serverName: `chunk-${label}`,
          url: "https://mcp.example.com/chunk",
          initializeSession: false,
          allowPublicSsrfCheck: false,
          tools: [{ name: "ext.chunkchk", upstreamToolName: "op" }],
        },
        {
          fetchFn: async () => ({
            ok: true,
            status: 200,
            headers: { get: () => "application/json" },
            body: {
              async *[Symbol.asyncIterator]() {
                yield chunkVal;
              },
            },
          }),
        },
      );
      await assert.rejects(() => chunkCaps[0].execute({}, {}), wantChunkErr);
    }
  } finally {
    await app.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
