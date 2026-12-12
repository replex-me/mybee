#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { ensureDataDirs, loadConfig } from "../src/config.mjs";
import { openDatabase } from "../src/db.mjs";
import { createRuntimeAdapterRegistry } from "../src/adapters/registry.mjs";
import { buildHermesGatewayConfig } from "../src/adapters/hermes-adapter.mjs";
import { listBots, loadBotsFromDir } from "../src/bot-loader.mjs";
import { approveConnectorsFile, loadConnectorsFromFile } from "../src/connector-loader.mjs";
import { detectClis } from "../src/cli-runner.mjs";
import { runDoctor } from "../src/doctor.mjs";
import { listExternalBots, revokeExternalBot } from "../src/external-hub.mjs";
import { timingSafeEqualStr } from "../src/config.mjs";
import { BlindVault, resolveAgeBinary } from "../src/vault.mjs";
import { listPolicyRules, revokePolicyRule } from "../src/policy.mjs";
import { createKernelApp } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAMPLES_DIR = path.resolve(__dirname, "..", "bots");

async function main() {
  const [, , cmd = "help", ...rest] = process.argv;

  if (cmd === "detect") {
    const cfg = safeLoadConfigForCli();
    console.log(JSON.stringify(detectClis(cfg), null, 2));
    return;
  }

  if (cmd === "adapters") {
    const cfg = safeLoadConfigForCli();
    const report = await createRuntimeAdapterRegistry({ cfg }).detectAllAsync(cfg);
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === "mcp-config") {
    const cfg = safeLoadConfigForCli();
    const port = cfg.port || 4380;
    const baseUrl = `http://${cfg.host === "::1" ? "[::1]" : cfg.host}:${port}/mcp`;
    console.log(
      JSON.stringify(
        {
          mcpUrl: baseUrl,
          note: "Export MYBEE_MCP_TOKEN in your shell before connecting; keep it distinct from API/UI/Gateway tokens.",
          claudeCode: {
            command: `claude mcp add --transport http mybee ${baseUrl} --header "Authorization: Bearer \${MYBEE_MCP_TOKEN}"`,
          },
          codexCli: {
            configTomlSnippet: [
              "[mcp_servers.mybee]",
              `url = "${baseUrl}"`,
              'bearer_token_env_var = "MYBEE_MCP_TOKEN"',
            ].join("\n"),
          },
          hermesGatewayYaml: buildHermesGatewayConfig(cfg),
          paseoIntegration: {
            mode: "plan",
            supportedProviders: ["claude"],
            note: "Paseo 대화형 실행은 읽기·분석·계획 전용(claude --mode plan)으로 동작하며, run/admin 토큰을 명령줄 인자에 노출하지 않습니다.",
            statusCommand: "paseo status --json",
          },
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === "init") {
    const cfg = safeLoadConfigForCli();
    ensureDataDirs(cfg);
    const existing = fs.readdirSync(cfg.botsDir);
    if (existing.length === 0 && fs.existsSync(SAMPLES_DIR)) {
      fs.cpSync(SAMPLES_DIR, cfg.botsDir, { recursive: true });
    }
    const db = openDatabase(cfg.dbPath);
    const bots = loadBotsFromDir(db, cfg.botsDir, { workspaceRoot: cfg.workspaceRoot });
    db.close();
    console.log(JSON.stringify({ ok: true, dataDir: cfg.dataDir, botsLoaded: bots.map((b) => b.id), clis: detectClis(cfg) }, null, 2));
    return;
  }

  if (cmd === "doctor") {
    let cfg;
    let configErr = null;
    try {
      cfg = loadConfig(process.env);
    } catch (err) {
      configErr = err.message || String(err);
      cfg = loadConfig({ ...process.env, MYBEE_REQUIRE_AUTH: "0", AGENT_KERNEL_REQUIRE_AUTH: "0" });
    }
    let db = null;
    if (fs.existsSync(cfg.dbPath)) {
      try {
        db = new DatabaseSync(cfg.dbPath, { readOnly: true });
      } catch {
        db = null;
      }
    }
    const report = runDoctor({ cfg, db });
    if (configErr) {
      report.checks.unshift({ id: "config_load", status: "fail", detail: configErr });
      report.ok = false;
    }
    if (db) db.close();
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.ok ? 0 : 1;
    return;
  }

  if (cmd === "start") {
    const cfg = loadConfig(process.env);
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg);
    const addr = await app.start({ enableScheduler: true });
    console.log(`[mybee] listening on http://${addr.host}:${addr.port} (bots=${app.db.prepare("SELECT COUNT(*) AS c FROM bots").get().c})`);
    const shutdown = async () => {
      await app.stop();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (cmd === "run" || cmd === "dry-run") {
    const offlineFlag = rest.includes("--offline");
    const cleanArgs = rest.filter((a) => a !== "--offline");
    const botId = cleanArgs[0];
    if (!botId) throw new Error("Usage: mybee run <botId>");
    const instruction = cleanArgs.slice(1).join(" ").trim() || undefined;
    if (!offlineFlag) {
      const cliCfg = safeLoadConfigForCli();
      const forwarded = await tryForwardToRunningDaemon(
        cliCfg,
        "POST",
        `/api/bots/${encodeURIComponent(botId)}/${cmd === "dry-run" ? "dry-run" : "run"}`,
        { ...(instruction ? { instruction } : {}) },
        { timeoutMs: 130_000 },
      );
      if (forwarded.connected) {
        console.log(JSON.stringify(forwarded.data.run ?? forwarded.data, null, 2));
        return;
      }
      assertDaemonMatchOrOffline(forwarded, cmd, false);
    }
    const cfg = loadConfig({
      ...process.env,
      MYBEE_HOST: "127.0.0.1",
      MYBEE_PORT: "0",
      MYBEE_REQUIRE_AUTH: "0",
      MYBEE_PUBLIC_URL: "",
      AGENT_KERNEL_PUBLIC_URL: "",
      MYBEE_EXT_HUB_PORT: "0",
      AGENT_KERNEL_EXT_HUB_PORT: "0",
    });
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg, { routes: "broker-only" });
    await app.start({ enableScheduler: false });
    try {
      const run = await app.scheduler.runBot(botId, { triggerType: "cli", dryRun: cmd === "dry-run", userInstruction: instruction });
      await app.gma.flushSync();
      console.log(JSON.stringify(run, null, 2));
    } finally {
      await app.stop();
    }
    return;
  }

  if (cmd === "vault") {
    const cfg = safeLoadConfigForCli();
    ensureDataDirs(cfg);
    const sub = rest[0] || "list";
    if (sub === "list") {
      const keys = readEncryptedVaultKeys(cfg);
      console.log(JSON.stringify({ ok: true, ageFile: cfg.vaultAgeFile, exists: fs.existsSync(cfg.vaultAgeFile), keys }, null, 2));
      return;
    }
    if (sub === "set") {
      const key = rest[1];
      if (!key || !/^[A-Za-z0-9._:/-]{1,120}$/.test(key)) {
        throw new Error("Usage: printf 'SECRET' | mybee vault set <key> (or pass --from-env ENV_VAR)");
      }
      const envIdx = rest.indexOf("--from-env");
      let val = "";
      if (envIdx !== -1 && rest[envIdx + 1]) {
        val = String(process.env[rest[envIdx + 1]] || "");
      } else if (!process.stdin.isTTY) {
        val = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
      }
      if (!val) {
        throw new Error("Empty secret input. Pipe via stdin (`printf '...' | mybee vault set <key>`) or use `--from-env VAR`.");
      }
      writeEncryptedVaultSecret(cfg, key, val);
      console.log(JSON.stringify({ ok: true, storedKey: key, ageFile: cfg.vaultAgeFile }, null, 2));
      return;
    }
    throw new Error("Usage: mybee vault <list|set <key>>");
  }

  const connSub = rest.filter((a) => a !== "--offline")[0] || "list";
  if (cmd === "connectors" && connSub === "list") {
    const cfg = safeLoadConfigForCli();
    let db = null;
    let dbError = "";
    if (fs.existsSync(cfg.dbPath)) {
      try {
        db = new DatabaseSync(cfg.dbPath, { readOnly: true });
      } catch (err) {
        db = null;
        dbError = err?.message || String(err);
      }
    }
    try {
      const st = loadConnectorsFromFile(cfg.connectorsFile, {
        db,
        readOnly: true,
        approvalUnknown: Boolean(dbError),
      });
      console.log(
        JSON.stringify(
          {
            ok: !st.error && !dbError,
            filePath: cfg.connectorsFile,
            ...st,
            ...(dbError ? { approvalError: dbError } : {}),
          },
          null,
          2,
        ),
      );
    } finally {
      if (db) db.close();
    }
    return;
  }

  if (["inbox", "approve", "reject", "undo", "memory", "policy", "bots", "kill-all", "revive-all", "connectors", "ext-bots"].includes(cmd)) {
    const cfg = safeLoadConfigForCli();
    const offlineFlag = rest.includes("--offline");
    const cmdArgs = rest.filter((a) => a !== "--offline");
    if (cmd === "kill-all") {
      const reason = cmdArgs.join(" ").trim();
      if (!offlineFlag) {
        const forwarded = await tryForwardToRunningDaemon(cfg, "POST", "/api/kill-all", { reason });
        if (forwarded.connected) {
          console.log(JSON.stringify(forwarded.data, null, 2));
          return;
        }
        assertDaemonMatchOrOffline(forwarded, cmd, offlineFlag);
      }
    } else if (cmd === "revive-all") {
      if (!offlineFlag) {
        const forwarded = await tryForwardToRunningDaemon(cfg, "POST", "/api/revive-all", {});
        if (forwarded.connected) {
          console.log(JSON.stringify(forwarded.data, null, 2));
          return;
        }
        assertDaemonMatchOrOffline(forwarded, cmd, offlineFlag);
      }
    } else if (cmd === "connectors" && cmdArgs[0] === "approve") {
      const preview = loadConnectorsFromFile(cfg.connectorsFile, { db: null, allowUnapproved: true, readOnly: true });
      if (preview.error) throw new Error(preview.error);
      if (!preview.fileSha256) throw new Error(`connectors.json does not exist: ${cfg.connectorsFile}`);
      const bad = preview.statuses.filter((s) => s.error);
      if (bad.length > 0) {
        throw new Error(`Connector validation failed: ${bad.map((b) => `${b.id}: ${b.error}`).join("; ")}`);
      }
      if (!offlineFlag) {
        const forwarded = await tryForwardToRunningDaemon(cfg, "POST", "/api/connectors/approve", {
          expectedSha256: preview.fileSha256,
        });
        if (forwarded.connected) {
          console.log(JSON.stringify(forwarded.data, null, 2));
          return;
        }
        assertDaemonMatchOrOffline(forwarded, "connectors approve", offlineFlag);
      }
    } else if (cmd === "ext-bots" && cmdArgs[0] === "revoke") {
      const id = cmdArgs[1];
      if (!id) throw new Error("Usage: mybee ext-bots revoke <id>");
      if (!offlineFlag) {
        const forwarded = await tryForwardToRunningDaemon(cfg, "POST", `/api/external-bots/${encodeURIComponent(id)}/revoke`, {});
        if (forwarded.connected) {
          console.log(JSON.stringify(forwarded.data?.bot || forwarded.data, null, 2));
          return;
        }
        assertDaemonMatchOrOffline(forwarded, "ext-bots revoke", offlineFlag);
      }
    } else if (cmd === "approve") {
      const id = cmdArgs[0];
      if (!id) throw new Error("Usage: mybee approve <ticketId>");
      if (!offlineFlag) {
        const forwarded = await tryForwardToRunningDaemon(cfg, "POST", `/api/tickets/${encodeURIComponent(id)}/approve`, { delayMs: 0 });
        if (forwarded.connected) {
          console.log(JSON.stringify(forwarded.data?.ticket || forwarded.data, null, 2));
          return;
        }
        assertDaemonMatchOrOffline(forwarded, cmd, offlineFlag);
      }
    }
    if (cmd === "approve") {
      const id = cmdArgs[0];
      if (!id) throw new Error("Usage: mybee approve <ticketId>");
      const approveCfg = {
        ...cfg,
        host: "127.0.0.1",
        port: 0,
        publicUrl: "",
        allowedHosts: new Set(),
        allowedOrigins: new Set(),
        extHubHost: "127.0.0.1",
        extHubPort: 0,
        extHubPublicUrl: "",
      };
      ensureDataDirs(approveCfg);
      const app = createKernelApp(approveCfg, { routes: "broker-only", manageSessions: false });
      try {
        await app.start({ enableScheduler: false, recoverPendingState: false });
        console.log(JSON.stringify(await app.broker.approveTicket(id, { delayMs: 0, actor: "cli" }), null, 2));
        const idleTimeoutMs = Math.max(60_000, Number(approveCfg.cliTimeoutMs || 180_000));
        await app.broker.waitForIdle(idleTimeoutMs);
        await app.scheduler.waitForIdle(idleTimeoutMs);
        await app.gma.flushSync();
      } finally {
        await app.stop();
      }
      return;
    }
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg, { manageSessions: false });
    try {
      if (cmd === "inbox") {
        console.log(JSON.stringify(app.broker.listInboxTickets(), null, 2));
      } else if (cmd === "bots") {
        console.log(JSON.stringify(listBots(app.db), null, 2));
      } else if (cmd === "kill-all") {
        const reason = cmdArgs.join(" ").trim();
        console.log(JSON.stringify(await app.scheduler.killAllBots("cli", reason), null, 2));
      } else if (cmd === "revive-all") {
        console.log(JSON.stringify(app.scheduler.reviveAllBots("cli"), null, 2));
      } else if (cmd === "connectors") {
        const sub = cmdArgs[0] || "list";
        if (sub === "list") {
          const st = loadConnectorsFromFile(cfg.connectorsFile, { db: app.db, readOnly: true });
          console.log(JSON.stringify({ ok: !st.error, filePath: cfg.connectorsFile, ...st }, null, 2));
        } else if (sub === "approve") {
          const preview = loadConnectorsFromFile(cfg.connectorsFile, { db: null, allowUnapproved: true, readOnly: true });
          if (preview.error) throw new Error(preview.error);
          if (!preview.fileSha256) throw new Error(`connectors.json does not exist: ${cfg.connectorsFile}`);
          const bad = preview.statuses.filter((s) => s.error);
          if (bad.length > 0) {
            throw new Error(`Connector validation failed: ${bad.map((b) => `${b.id}: ${b.error}`).join("; ")}`);
          }
          const approved = approveConnectorsFile(app.db, cfg.connectorsFile, "cli", {
            expectedSha256: preview.fileSha256,
            preloadedState: preview,
          });
          console.log(
            JSON.stringify(
              {
                ok: true,
                fileSha256: approved.approvedSha256,
                approvedSha256: approved.approvedSha256,
                count: approved.count,
                statuses: approved.statuses,
              },
              null,
              2,
            ),
          );
        } else {
          throw new Error("Usage: mybee connectors <list|approve>");
        }
      } else if (cmd === "ext-bots") {
        const sub = cmdArgs[0] || "list";
        if (sub === "list") {
          console.log(JSON.stringify(listExternalBots(app.db), null, 2));
        } else if (sub === "revoke") {
          const id = cmdArgs[1];
          if (!id) throw new Error("Usage: mybee ext-bots revoke <id>");
          console.log(JSON.stringify(revokeExternalBot(app.db, id, { actor: "cli", broker: app.broker }), null, 2));
        } else {
          throw new Error("Usage: mybee ext-bots <list|revoke <id>>");
        }
      } else if (cmd === "reject") {
        const id = cmdArgs[0];
        const reason = cmdArgs.slice(1).join(" ");
        if (!id) throw new Error("Usage: mybee reject <ticketId> [reason]");
        console.log(JSON.stringify(app.broker.rejectTicket(id, { reason, actor: "cli" }), null, 2));
        await app.gma.flushSync();
      } else if (cmd === "undo") {
        const id = cmdArgs[0];
        if (!id) throw new Error("Usage: mybee undo <undoId>");
        console.log(JSON.stringify(await app.broker.revertUndo(id), null, 2));
      } else if (cmd === "memory") {
        const sub = cmdArgs[0] || "list";
        if (sub === "list") {
          console.log(JSON.stringify(app.gma.redactMemoriesForDisplay(app.gma.list({ scope: cmdArgs[1] || "", query: cmdArgs.slice(2).join(" ") })), null, 2));
        } else if (sub === "search") {
          const query = cmdArgs.slice(1).join(" ");
          if (!query) throw new Error("Usage: mybee memory search <query>");
          console.log(JSON.stringify(app.gma.redactMemoriesForDisplay(await app.gma.recallContext({ query, topK: 12 })), null, 2));
        } else if (sub === "record") {
          const scope = cmdArgs[1];
          const text = cmdArgs.slice(2).join(" ");
          if (!scope || !text) throw new Error("Usage: mybee memory record <scope> <text>");
          console.log(JSON.stringify(app.gma.redactMemoriesForDisplay(app.gma.record({ scope, kind: "rule", text, source: "cli", actor: "human" })), null, 2));
          await app.gma.flushSync();
        } else if (sub === "correct") {
          const id = cmdArgs[1];
          const text = cmdArgs.slice(2).join(" ");
          if (!id || !text) throw new Error("Usage: mybee memory correct <id> <newText>");
          console.log(JSON.stringify(app.gma.redactMemoriesForDisplay(app.gma.correct({ id, text, reason: "CLI 정정", actor: "human" })), null, 2));
          await app.gma.flushSync();
        } else if (sub === "withdraw") {
          const id = cmdArgs[1];
          if (!id) throw new Error("Usage: mybee memory withdraw <id>");
          console.log(JSON.stringify(app.gma.redactMemoriesForDisplay(app.gma.withdraw(id, cmdArgs.slice(2).join(" ") || "CLI 철회")), null, 2));
          await app.gma.flushSync();
        } else {
          throw new Error("Usage: mybee memory <list|search|record|correct|withdraw>");
        }
      } else if (cmd === "policy") {
        const sub = cmdArgs[0] || "list";
        if (sub === "list") {
          console.log(JSON.stringify(app.vault.redactCaseInsensitive(listPolicyRules(app.db)), null, 2));
        } else if (sub === "revoke") {
          const ruleId = cmdArgs[1];
          if (!ruleId) throw new Error("Usage: mybee policy revoke <ruleId>");
          console.log(JSON.stringify(app.vault.redactCaseInsensitive(revokePolicyRule(app.db, ruleId, "cli")), null, 2));
        } else {
          throw new Error("Usage: mybee policy <list|revoke <ruleId>>");
        }
      }
    } finally {
      await app.stop();
    }
    return;
  }

  const usageText = `Usage: mybee <command>
  init                           Initialize ~/.mybee & copy starter bots
  detect                         Detect installed local AI CLIs (claude/codex/gemini/ollama)
  adapters                       Inspect Native, Paseo, and Hermes runtime adapters (JSON)
  doctor                         Run self-audit security & runtime checks (JSON)
  mcp-config                     Print Claude/Codex /mcp & Hermes Gateway setup snippets
  start                          Start MyBee HTTP/MCP server + scheduler
  run <botId> [instruction]      Trigger one bot execution
  dry-run <botId> [instruction]  Preview expected L0/L1/L2 actions without mutating
  bots                           List registered local bots (JSON)
  kill-all [reason]              Engage emergency global kill switch across all bots/adapters
  revive-all                     Release global kill switch (preserving individually killed bots)
  inbox                          List pending L2 approval tickets
  approve <id>                   Approve and deterministically execute a ticket
  reject <id> [why]              Reject a ticket and store a GMA counterexample
  undo <undoId>                  Revert an automatic L1 action
  memory <list|search|record|correct|withdraw>  Inspect or manage GMA grounded memory
  policy <list|revoke <id>>      Inspect or revoke promoted L1 trust rules
  connectors <list|approve>      Inspect or approve declarative connectors.json
  ext-bots <list|revoke <id>>    List or revoke registered External Cloud Bots
  vault <list|set <key>>         Inspect Blind Vault keys or store encrypted secret via stdin`;

  if (cmd === "help" || cmd === "--help" || cmd === "-h") {
    console.log(usageText);
    return;
  }

  console.error(`Unknown command: ${cmd}\n${usageText}`);
  process.exitCode = 1;
}

function safeLoadConfigForCli() {
  try {
    return loadConfig(process.env);
  } catch {
    return loadConfig({ ...process.env, MYBEE_REQUIRE_AUTH: "0", AGENT_KERNEL_REQUIRE_AUTH: "0" });
  }
}

function resolveBin(name) {
  return resolveAgeBinary(name) || name;
}

function readEncryptedVaultKeys(cfg) {
  if (!fs.existsSync(cfg.vaultAgeFile) || !fs.existsSync(cfg.ageIdentityFile)) return [];
  const ageBin = resolveBin("age");
  const raw = execFileSync(ageBin, ["-d", "-i", cfg.ageIdentityFile, cfg.vaultAgeFile], { encoding: "utf8", timeout: 4000 });
  const parsed = JSON.parse(raw || "{}");
  return Object.keys(parsed).sort();
}

const MAX_DAEMON_RESP_BYTES = 2 * 1024 * 1024;

class SingleSocketAgent extends http.Agent {
  constructor() {
    super({ keepAlive: true, maxSockets: 1, maxFreeSockets: 1 });
    this.createdCount = 0;
  }

  createConnection(options, cb) {
    if (this.createdCount > 0) {
      const err = Object.assign(new Error("Refusing second connection during daemon instance verification."), {
        code: "ECONN_NOT_REUSED",
      });
      if (typeof cb === "function") {
        process.nextTick(() => cb(err));
        return undefined;
      }
      throw err;
    }
    this.createdCount += 1;
    return super.createConnection(options, cb);
  }
}

function requestDaemonOnce({ socketPath = "", host, port, method, pathname, headers = {}, payload = null, timeoutMs = 8000, agent = undefined, mutating = false }) {
  return new Promise((resolve, reject) => {
    let timedOut = false;
    let settled = false;
    let resSocket = null;
    const settleResolve = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const settleReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err instanceof Error ? err : new Error(String(err)));
    };
    const reqOpts = {
      ...(socketPath ? { socketPath } : { host: host || "127.0.0.1", port }),
      path: pathname,
      method,
      headers,
      timeout: timeoutMs,
      ...(agent ? { agent } : {}),
    };
    const req = http.request(reqOpts, (res) => {
      resSocket = req.socket || res.socket || null;
      const chunks = [];
      let totalBytes = 0;
      let ended = false;
      res.on("data", (c) => {
        if (settled) return;
        const buf = Buffer.isBuffer(c) ? c : Buffer.from(String(c), "utf8");
        totalBytes += buf.length;
        if (totalBytes > MAX_DAEMON_RESP_BYTES) {
          req.destroy(new Error(`Daemon response exceeded ${MAX_DAEMON_RESP_BYTES} bytes limit`));
          return;
        }
        chunks.push(buf);
      });
      res.on("aborted", () => {
        settleReject(
          Object.assign(new Error("Daemon response aborted before completion; outcome unknown."), {
            code: "DAEMON_RESPONSE_INCOMPLETE",
            outcomeUnknown: true,
          }),
        );
      });
      res.on("error", (resErr) => {
        settleReject(
          Object.assign(new Error(`Daemon response stream error: ${resErr?.message || resErr}`), {
            code: "DAEMON_RESPONSE_INCOMPLETE",
            outcomeUnknown: true,
          }),
        );
      });
      res.on("close", () => {
        if (!ended && !settled) {
          settleReject(
            Object.assign(new Error("Daemon connection closed before response completed; outcome unknown."), {
              code: "DAEMON_RESPONSE_INCOMPLETE",
              outcomeUnknown: true,
            }),
          );
        }
      });
      res.on("end", () => {
        ended = true;
        if (!res.complete) {
          settleReject(
            Object.assign(new Error("Daemon response ended incomplete; outcome unknown."), {
              code: "DAEMON_RESPONSE_INCOMPLETE",
              outcomeUnknown: true,
            }),
          );
          return;
        }
        const raw = Buffer.concat(chunks).toString("utf8");
        let parsed = {};
        try {
          parsed = JSON.parse(raw || "{}");
        } catch {
          parsed = { raw };
        }
        settleResolve({
          statusCode: res.statusCode || 500,
          headers: res.headers || {},
          data: parsed,
          reusedSocket: Boolean(req.reusedSocket),
          socket: resSocket || req.socket || null,
        });
      });
    });
    req.on("timeout", () => {
      timedOut = true;
      req.destroy(
        Object.assign(
          new Error(
            mutating
              ? `Daemon request timed out after ${timeoutMs}ms; outcome unknown.`
              : `Daemon request timed out after ${timeoutMs}ms`,
          ),
          mutating ? { code: "DAEMON_RESPONSE_INCOMPLETE", outcomeUnknown: true } : { code: "DAEMON_REQUEST_TIMEOUT" },
        ),
      );
    });
    req.on("error", (err) => {
      if (!timedOut && (err?.code === "ECONNREFUSED" || err?.code === "ENOENT")) {
        settleResolve({ refused: true });
      } else if (mutating && err && !err.code?.startsWith?.("DAEMON_") && err.code !== "ECONN_NOT_REUSED") {
        settleReject(
          Object.assign(new Error(`Daemon connection error before response completed (${err?.message || err}); outcome unknown.`), {
            code: "DAEMON_RESPONSE_INCOMPLETE",
            outcomeUnknown: true,
          }),
        );
      } else {
        settleReject(err);
      }
    });
    if (payload !== null && payload !== undefined) {
      req.end(payload);
    } else {
      req.end();
    }
  });
}

function verifyIpcSocketPermissions(sockPath) {
  if (!sockPath) return { exists: false, ok: false, reason: "missing IPC socket path" };
  const sockSt = fs.lstatSync(sockPath, { throwIfNoEntry: false });
  if (!sockSt) return { exists: false, ok: false, reason: "IPC socket does not exist" };
  if (sockSt.isSymbolicLink() || !sockSt.isSocket()) {
    return { exists: true, ok: false, reason: "unsafe IPC socket entry (symlink or non-socket)" };
  }
  const dirPath = path.dirname(sockPath);
  const dirSt = fs.lstatSync(dirPath, { throwIfNoEntry: false });
  if (!dirSt || dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
    return { exists: true, ok: false, reason: "unsafe IPC socket directory" };
  }
  if (typeof process.getuid === "function") {
    const uid = process.getuid();
    if (sockSt.uid !== uid || dirSt.uid !== uid) {
      return { exists: true, ok: false, reason: "IPC socket or parent directory owned by different UID" };
    }
  }
  if ((sockSt.mode & 0o077) !== 0 || (dirSt.mode & 0o077) !== 0) {
    return { exists: true, ok: false, reason: "IPC socket or directory permissions too permissive" };
  }
  return { exists: true, ok: true };
}

function isLoopbackHost(rawHost) {
  const norm = String(rawHost || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "");
  return norm === "127.0.0.1" || norm === "::1" || norm === "localhost";
}

function readDaemonMeta(dbPath) {
  let roDb = null;
  try {
    roDb = new DatabaseSync(dbPath, { readOnly: true });
    const rows = roDb
      .prepare(`SELECT key, value FROM kv_meta WHERE key IN ('daemon_challenge_secret', 'daemon_ipc_path')`)
      .all();
    let challengeSecret = "";
    let ipcPath = "";
    for (const r of rows) {
      if (r?.key === "daemon_challenge_secret" && r.value) challengeSecret = String(r.value);
      if (r?.key === "daemon_ipc_path" && r.value) ipcPath = String(r.value);
    }
    return { challengeSecret, ipcPath };
  } catch {
    return { challengeSecret: "", ipcPath: "" };
  } finally {
    if (roDb) {
      try {
        roDb.close();
      } catch {
        // ignore close error
      }
    }
  }
}

function assertDaemonMatchOrOffline(forwarded, cmdLabel, allowOffline) {
  if (!forwarded?.mismatch) return;
  const detail = `daemon verification failed for '${cmdLabel}' (${forwarded.reason || "instance mismatch"})`;
  if (!allowOffline) {
    throw new Error(`${detail}. Refusing silent offline fallback; stop the conflicting daemon or pass --offline explicitly.`);
  }
  console.error(`[mybee] WARNING: ${detail}; falling back to local offline execution due to --offline.`);
}

async function tryForwardToRunningDaemon(cfg, method, pathname, bodyObj, opts = {}) {
  const rawHost = String(cfg.host || "127.0.0.1").trim();
  const normalizedRaw = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
  const host = normalizedRaw === "0.0.0.0" ? "127.0.0.1" : normalizedRaw === "::" ? "::1" : normalizedRaw;
  if (!isLoopbackHost(host)) {
    return {
      connected: false,
      mismatch: true,
      reason: `refusing unencrypted daemon forwarding to non-loopback host '${rawHost}'`,
    };
  }
  const hasDb = Boolean(cfg.dbPath && fs.existsSync(cfg.dbPath));
  const expectedInstance = hasDb
    ? crypto.createHash("sha256").update(fs.realpathSync(cfg.dbPath), "utf8").digest("hex").slice(0, 16)
    : "";
  const { challengeSecret, ipcPath: dbIpcPath } = hasDb
    ? readDaemonMeta(cfg.dbPath)
    : { challengeSecret: "", ipcPath: "" };
  const challenge = crypto.randomBytes(16).toString("hex");
  const isWin = process.platform === "win32";
  const ipcTargetPath = isWin ? dbIpcPath || cfg.ipcSocketPath || "" : cfg.ipcSocketPath || dbIpcPath || "";
  const extraReqHeaders = { Host: "127.0.0.1" };
  let targetConnOpts = null;

  if (ipcTargetPath) {
    if (isWin) {
      targetConnOpts = ipcTargetPath.startsWith("\\\\.\\pipe\\") ? { socketPath: ipcTargetPath } : null;
    } else {
      const ipcPerm = verifyIpcSocketPermissions(ipcTargetPath);
      if (ipcPerm.exists && !ipcPerm.ok) {
        return { connected: false, mismatch: true, reason: ipcPerm.reason };
      }
      if (ipcPerm.exists && ipcPerm.ok) {
        targetConnOpts = { socketPath: ipcTargetPath };
      }
    }
  }

  // If IPC socket/pipe does not exist, probe configured TCP port UNAUTHENTICATED only (never transmit credentials over TCP on any platform!)
  if (!targetConnOpts) {
    if (!cfg.port || cfg.port <= 0) {
      return { connected: false };
    }
    const tcpProbe = await requestDaemonOnce({
      host,
      port: cfg.port,
      method: "GET",
      pathname: "/healthz",
      headers: { Connection: "close" },
      timeoutMs: 2500,
    });
    if (tcpProbe.refused) return { connected: false };
    return {
      connected: false,
      mismatch: true,
      reason: !hasDb
        ? "local DB does not exist while a server is listening on configured port"
        : "TCP loopback listener present without verified local IPC socket/pipe (refusing credential transmission over TCP)",
    };
  }

  const agent = new SingleSocketAgent();

  try {
    // Step 1: Unauthenticated preflight on /healthz with HMAC instance proof + bound listen port check
    const healthProbe = await requestDaemonOnce({
      ...targetConnOpts,
      method: "GET",
      pathname: "/healthz",
      headers: {
        ...extraReqHeaders,
        ...(expectedInstance ? { "X-MyBee-Expected-Instance": expectedInstance } : {}),
        "X-MyBee-Challenge": challenge,
        Connection: "keep-alive",
      },
      timeoutMs: 3000,
      agent,
    });
    if (healthProbe.refused) {
      if (cfg.port > 0) {
        const tcpFallbackProbe = await requestDaemonOnce({
          host,
          port: cfg.port,
          method: "GET",
          pathname: "/healthz",
          headers: { Connection: "close" },
          timeoutMs: 2500,
        });
        if (!tcpFallbackProbe.refused) {
          return {
            connected: false,
            mismatch: true,
            reason: !hasDb
              ? "local DB does not exist while a server is listening on configured port"
              : "TCP loopback listener present while local IPC socket/pipe refused connection (refusing credential transmission over TCP)",
          };
        }
      }
      return { connected: false };
    }
    if (!hasDb) {
      return {
        connected: false,
        mismatch: true,
        reason: "local DB does not exist while a server is listening on configured port",
      };
    }
    const verifiedSocket = healthProbe.socket;
    const matchHeader = String(healthProbe.headers?.["x-mybee-instance-match"] || "").trim();
    const proofHeader = String(healthProbe.headers?.["x-mybee-instance-proof"] || "").trim();
    const listenPortHeader = String(healthProbe.headers?.["x-mybee-listen-port"] || "").trim();
    if (cfg.port > 0 && listenPortHeader !== String(cfg.port)) {
      return {
        connected: false,
        mismatch: true,
        reason: `daemon listen port mismatch (expected ${cfg.port}, got ${listenPortHeader || "none"})`,
      };
    }
    if (
      healthProbe.statusCode !== 200 ||
      healthProbe.data?.ok !== true ||
      !["mybee", "agent-kernel"].includes(healthProbe.data?.service) ||
      matchHeader !== "1"
    ) {
      return {
        connected: false,
        mismatch: true,
        reason: matchHeader === "0" ? "different DB instance" : "missing instance verification header",
      };
    }
    if (!verifiedSocket) {
      return {
        connected: false,
        mismatch: true,
        reason: "daemon preflight socket unavailable for keep-alive pinning",
      };
    }
    if (!challengeSecret) {
      return {
        connected: false,
        mismatch: true,
        reason: "daemon_challenge_secret missing in local DB (refusing unauthenticated port claim)",
      };
    }
    const expectedProof = crypto
      .createHmac("sha256", challengeSecret)
      .update(`${expectedInstance}:${challenge}`)
      .digest("hex");
    if (!proofHeader || !timingSafeEqualStr(proofHeader, expectedProof)) {
      return {
        connected: false,
        mismatch: true,
        reason: "daemon HMAC instance proof mismatch",
      };
    }
    const ipcProofHeader = String(healthProbe.headers?.["x-mybee-ipc-proof"] || "").trim();
    const expectedIpcProof = crypto
      .createHmac("sha256", challengeSecret)
      .update(`ipc:${expectedInstance}:${challenge}:${ipcTargetPath}`)
      .digest("hex");
    if (!ipcProofHeader || !timingSafeEqualStr(ipcProofHeader, expectedIpcProof)) {
      return {
        connected: false,
        mismatch: true,
        reason: "daemon HMAC IPC binding proof mismatch",
      };
    }

    const authHeaders = {};
    if (cfg.apiToken) {
      authHeaders.Authorization = `Bearer ${cfg.apiToken}`;
    } else if (cfg.uiPassword) {
      authHeaders.Authorization = `Basic ${Buffer.from(`${cfg.uiUser}:${cfg.uiPassword}`).toString("base64")}`;
    }

    // Step 2: Authenticated read-only preflight on /api/overview pinned to the exact verified socket
    let preflight;
    try {
      preflight = await requestDaemonOnce({
        ...targetConnOpts,
        method: "GET",
        pathname: "/api/overview",
        headers: {
          ...extraReqHeaders,
          ...authHeaders,
          "X-MyBee-Expected-Instance": expectedInstance,
          Connection: "keep-alive",
        },
        timeoutMs: 4000,
        agent,
      });
    } catch (err) {
      if (err?.code === "ECONN_NOT_REUSED") {
        return { connected: false, mismatch: true, reason: err.message };
      }
      throw err;
    }
    if (preflight.refused) {
      return { connected: false, mismatch: true, reason: "daemon closed pinned socket during preflight" };
    }
    if (!preflight.reusedSocket || preflight.socket !== verifiedSocket) {
      return { connected: false, mismatch: true, reason: "daemon connection was not reused during preflight" };
    }
    if (preflight.statusCode === 409 && preflight.data?.code === "INSTANCE_MISMATCH") {
      return { connected: false, mismatch: true, reason: "different DB instance" };
    }
    if (preflight.statusCode >= 200 && preflight.statusCode < 300) {
      const preInst = String(preflight.headers["x-mybee-instance"] || "").trim();
      if (!preInst || preInst !== expectedInstance) {
        return { connected: false, mismatch: true, reason: "different DB instance" };
      }
    } else {
      throw new Error(preflight.data?.error || `Daemon preflight returned HTTP ${preflight.statusCode}`);
    }

    // Step 3: Send mutating command on the SAME pinned socket; once attempted, NEVER fall back offline
    const payload = JSON.stringify(bodyObj || {});
    let mutResp;
    try {
      mutResp = await requestDaemonOnce({
        ...targetConnOpts,
        method,
        pathname,
        headers: {
          ...extraReqHeaders,
          ...authHeaders,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
          "X-MyBee-Expected-Instance": expectedInstance,
          Connection: "close",
        },
        payload,
        timeoutMs: opts?.timeoutMs || 15_000,
        agent,
        mutating: !["GET", "HEAD"].includes(String(method || "").toUpperCase()),
      });
    } catch (err) {
      if (err?.code === "ECONN_NOT_REUSED") {
        throw new Error("Daemon connection was not reused for mutating command.");
      }
      throw err;
    }
    if (mutResp.refused) {
      throw new Error("Daemon closed connection while applying mutating command.");
    }
    if (!mutResp.reusedSocket || mutResp.socket !== verifiedSocket) {
      throw new Error("Daemon connection was not reused for mutating command.");
    }
    if (mutResp.statusCode === 409 && mutResp.data?.code === "INSTANCE_MISMATCH") {
      throw new Error("Daemon instance changed unexpectedly before mutation.");
    }
    const mutInst = String(mutResp.headers["x-mybee-instance"] || "").trim();
    if (mutResp.statusCode >= 200 && mutResp.statusCode < 300) {
      if (!mutInst || mutInst !== expectedInstance) {
        throw new Error("Daemon response instance header mismatch after mutation.");
      }
      return { connected: true, data: mutResp.data };
    }
    throw new Error(mutResp.data?.error || `Daemon returned HTTP ${mutResp.statusCode}`);
  } finally {
    agent.destroy();
  }
}

function fileSha256OrEmpty(filePath) {
  if (!fs.existsSync(filePath)) return "";
  return crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function withVaultSqliteLock(vaultAgeFile, fn) {
  const lockDbPath = `${vaultAgeFile}.lock.sqlite`;
  fs.mkdirSync(path.dirname(lockDbPath), { recursive: true, mode: 0o700 });
  const lockDb = new DatabaseSync(lockDbPath);
  try {
    try {
      fs.chmodSync(lockDbPath, 0o600);
    } catch {
      // ignore on non-POSIX
    }
    lockDb.exec("PRAGMA busy_timeout = 10000;");
    const deadline = Date.now() + 10_000;
    let locked = false;
    while (Date.now() < deadline) {
      try {
        lockDb.exec("BEGIN EXCLUSIVE");
        locked = true;
        break;
      } catch (err) {
        if (!/locked|busy/i.test(String(err?.message || ""))) throw err;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }
    if (!locked) {
      throw new Error(`Timed out waiting for vault lock: ${lockDbPath}`);
    }
    try {
      const res = fn();
      lockDb.exec("COMMIT");
      return res;
    } catch (err) {
      try {
        lockDb.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  } finally {
    try {
      lockDb.close();
    } catch {
      // ignore close error
    }
  }
}

function writeEncryptedVaultSecret(cfg, key, val) {
  withVaultSqliteLock(cfg.vaultAgeFile, () => {
    const ageBin = resolveBin("age");
    const keygenBin = resolveBin("age-keygen");
    if (!fs.existsSync(cfg.ageIdentityFile)) {
      const generated = execFileSync(keygenBin, [], { encoding: "utf8", timeout: 4000 });
      try {
        fs.writeFileSync(cfg.ageIdentityFile, generated, { mode: 0o600, flag: "wx" });
        try {
          fs.chmodSync(cfg.ageIdentityFile, 0o600);
        } catch {
          // ignore on non-POSIX
        }
      } catch (err) {
        if (err?.code !== "EEXIST") throw err;
      }
    }
    const idRaw = fs.readFileSync(cfg.ageIdentityFile, "utf8");
    const pubMatch = idRaw.match(/# public key:\s*(\S+)/);
    const recipient = pubMatch ? pubMatch[1] : execFileSync(keygenBin, ["-y", cfg.ageIdentityFile], { encoding: "utf8", timeout: 4000 }).trim();

    const preVaultHash = fileSha256OrEmpty(cfg.vaultAgeFile);
    let current = {};
    if (fs.existsSync(cfg.vaultAgeFile)) {
      const raw = execFileSync(ageBin, ["-d", "-i", cfg.ageIdentityFile, cfg.vaultAgeFile], { encoding: "utf8", timeout: 4000 });
      current = JSON.parse(raw || "{}");
    }
    current[key] = val;

    const encrypted = execFileSync(ageBin, ["-r", recipient, "-a"], {
      input: JSON.stringify(current, null, 2),
      encoding: "utf8",
      timeout: 4000,
    });
    const encBuf = Buffer.from(encrypted, "utf8");
    const tmpVault = path.join(path.dirname(cfg.vaultAgeFile), `.vault-${process.pid}-${crypto.randomBytes(6).toString("hex")}.tmp`);
    try {
      const tmpFd = fs.openSync(tmpVault, "wx", 0o600);
      try {
        let offset = 0;
        while (offset < encBuf.length) {
          const written = fs.writeSync(tmpFd, encBuf, offset, encBuf.length - offset);
          if (written <= 0) throw new Error("Short write while writing encrypted vault.");
          offset += written;
        }
        try {
          fs.fsyncSync(tmpFd);
        } catch (syncErr) {
          if (!["EINVAL", "ENOTSUP", "EOPNOTSUPP", "EROFS"].includes(syncErr?.code)) {
            throw syncErr;
          }
        }
      } finally {
        fs.closeSync(tmpFd);
      }
      try {
        fs.chmodSync(tmpVault, 0o600);
      } catch {
        // ignore on non-POSIX
      }
      if (fileSha256OrEmpty(cfg.vaultAgeFile) !== preVaultHash) {
        throw new Error("Vault file changed concurrently during update; retry vault set.");
      }
      fs.renameSync(tmpVault, cfg.vaultAgeFile);
    } catch (err) {
      try {
        if (fs.existsSync(tmpVault)) fs.unlinkSync(tmpVault);
      } catch {
        // ignore cleanup
      }
      throw err;
    }
  });
}

main().catch((err) => {
  let msg = String(err?.message || err || "Unknown error");
  try {
    const envVault = new BlindVault({ allowKeychain: false });
    for (const k of [
      "MYBEE_PASSWORD",
      "MYBEE_UI_PASSWORD",
      "MYBEE_API_TOKEN",
      "MYBEE_MCP_TOKEN",
      "MYBEE_GATEWAY_WEBHOOK_TOKEN",
      "MYBEE_GATEWAY_TOKEN",
      "MYBEE_GMA_MCP_TOKEN",
      "MYBEE_NTFY_TOKEN",
      "CLAUDE_CODE_OAUTH_TOKEN",
      "GEMINI_API_KEY",
      "AGENT_KERNEL_PASSWORD",
      "AGENT_KERNEL_UI_PASSWORD",
      "AGENT_KERNEL_API_TOKEN",
      "AGENT_KERNEL_MCP_TOKEN",
      "AGENT_KERNEL_GATEWAY_WEBHOOK_TOKEN",
      "AGENT_KERNEL_GATEWAY_TOKEN",
      "AGENT_KERNEL_GMA_MCP_TOKEN",
      "AGENT_KERNEL_NTFY_TOKEN",
    ]) {
      const val = String(process.env[k] || "").trim();
      if (val) envVault._trackSecretValue(`env.${k}`, val);
    }
    msg = envVault.redactSearchQuery ? envVault.redactSearchQuery(msg) : envVault.redactOutput(msg);
    try {
      const cfg = safeLoadConfigForCli();
      const vault = new BlindVault({
        ageFile: cfg.vaultAgeFile,
        ageKeyFile: cfg.ageIdentityFile,
        allowKeychain: false,
      }).warmupAgeSecrets();
      for (const v of [
        cfg.uiPassword,
        cfg.apiToken,
        cfg.mcpToken,
        cfg.gatewayToken,
        cfg.gmaToken,
        cfg.ntfyToken,
        cfg.claudeOauthToken,
        cfg.geminiApiKey,
      ]) {
        if (v) vault._trackSecretValue("cli.runtime", v);
      }
      msg = vault.redactSearchQuery ? vault.redactSearchQuery(msg) : vault.redactOutput(msg);
    } catch {
      // safeLoadConfigForCli() failed; env secrets above are already redacted
    }
  } catch {
    // ignore vault lookup errors during crash exit
  }
  console.error(`[mybee] ERROR: ${msg}`);
  process.exit(1);
});
