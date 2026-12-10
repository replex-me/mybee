#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureDataDirs, loadConfig } from "../src/config.mjs";
import { openDatabase } from "../src/db.mjs";
import { createRuntimeAdapterRegistry } from "../src/adapters/registry.mjs";
import { buildHermesGatewayConfig } from "../src/adapters/hermes-adapter.mjs";
import { loadBotsFromDir } from "../src/bot-loader.mjs";
import { detectClis } from "../src/cli-runner.mjs";
import { runDoctor } from "../src/doctor.mjs";
import { resolveAgeBinary } from "../src/vault.mjs";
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
    const bots = loadBotsFromDir(db, cfg.botsDir);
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
    const db = fs.existsSync(cfg.dbPath) ? openDatabase(cfg.dbPath) : null;
    if (db) loadBotsFromDir(db, cfg.botsDir, { workspaceRoot: cfg.workspaceRoot });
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
    const botId = rest[0];
    if (!botId) throw new Error("Usage: mybee run <botId>");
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
      const instruction = rest.slice(1).join(" ").trim() || undefined;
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

  if (["inbox", "approve", "reject", "undo", "memory", "policy"].includes(cmd)) {
    const cfg = safeLoadConfigForCli();
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg);
    try {
      if (cmd === "inbox") {
        console.log(JSON.stringify(app.broker.listInboxTickets(), null, 2));
      } else if (cmd === "approve") {
        const id = rest[0];
        if (!id) throw new Error("Usage: mybee approve <ticketId>");
        console.log(JSON.stringify(await app.broker.approveTicket(id, { delayMs: 0, actor: "cli" }), null, 2));
        await app.gma.flushSync();
      } else if (cmd === "reject") {
        const id = rest[0];
        const reason = rest.slice(1).join(" ");
        if (!id) throw new Error("Usage: mybee reject <ticketId> [reason]");
        console.log(JSON.stringify(app.broker.rejectTicket(id, { reason, actor: "cli" }), null, 2));
        await app.gma.flushSync();
      } else if (cmd === "undo") {
        const id = rest[0];
        if (!id) throw new Error("Usage: mybee undo <undoId>");
        console.log(JSON.stringify(await app.broker.revertUndo(id), null, 2));
      } else if (cmd === "memory") {
        const sub = rest[0] || "list";
        if (sub === "list") {
          console.log(JSON.stringify(app.gma.list({ scope: rest[1] || "", query: rest.slice(2).join(" ") }), null, 2));
        } else if (sub === "search") {
          const query = rest.slice(1).join(" ");
          if (!query) throw new Error("Usage: mybee memory search <query>");
          console.log(JSON.stringify(await app.gma.recallContext({ query, topK: 12 }), null, 2));
        } else if (sub === "record") {
          const scope = rest[1];
          const text = rest.slice(2).join(" ");
          if (!scope || !text) throw new Error("Usage: mybee memory record <scope> <text>");
          console.log(JSON.stringify(app.gma.record({ scope, kind: "rule", text, source: "cli", actor: "human" }), null, 2));
          await app.gma.flushSync();
        } else if (sub === "correct") {
          const id = rest[1];
          const text = rest.slice(2).join(" ");
          if (!id || !text) throw new Error("Usage: mybee memory correct <id> <newText>");
          console.log(JSON.stringify(app.gma.correct({ id, text, reason: "CLI 정정", actor: "human" }), null, 2));
          await app.gma.flushSync();
        } else if (sub === "withdraw") {
          const id = rest[1];
          if (!id) throw new Error("Usage: mybee memory withdraw <id>");
          console.log(JSON.stringify(app.gma.withdraw(id, rest.slice(2).join(" ") || "CLI 철회"), null, 2));
          await app.gma.flushSync();
        } else {
          throw new Error("Usage: mybee memory <list|search|record|correct|withdraw>");
        }
      } else if (cmd === "policy") {
        const sub = rest[0] || "list";
        if (sub === "list") {
          console.log(JSON.stringify(listPolicyRules(app.db), null, 2));
        } else if (sub === "revoke") {
          const ruleId = rest[1];
          if (!ruleId) throw new Error("Usage: mybee policy revoke <ruleId>");
          console.log(JSON.stringify(revokePolicyRule(app.db, ruleId, "cli"), null, 2));
        } else {
          throw new Error("Usage: mybee policy <list|revoke <ruleId>>");
        }
      }
    } finally {
      await app.stop();
    }
    return;
  }

  console.log(`Usage: mybee <command>
  init                           Initialize ~/.mybee & copy starter bots
  detect                         Detect installed local AI CLIs (claude/codex/gemini/ollama)
  adapters                       Inspect Native, Paseo, and Hermes runtime adapters (JSON)
  doctor                         Run self-audit security & runtime checks (JSON)
  mcp-config                     Print Claude/Codex /mcp & Hermes Gateway setup snippets
  start                          Start MyBee HTTP/MCP server + scheduler
  run <botId> [instruction]      Trigger one bot execution
  dry-run <botId> [instruction]  Preview expected L0/L1/L2 actions without mutating
  inbox                          List pending L2 approval tickets
  approve <id>                   Approve and deterministically execute a ticket
  reject <id> [why]              Reject a ticket and store a GMA counterexample
  undo <undoId>                  Revert an automatic L1 action
  memory <list|search|record|correct|withdraw>  Inspect or manage GMA grounded memory
  policy <list|revoke <id>>      Inspect or revoke promoted L1 trust rules
  vault <list|set <key>>         Inspect Blind Vault keys or store encrypted secret via stdin`);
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

function writeEncryptedVaultSecret(cfg, key, val) {
  const ageBin = resolveBin("age");
  const keygenBin = resolveBin("age-keygen");
  if (!fs.existsSync(cfg.ageIdentityFile)) {
    const generated = execFileSync(keygenBin, [], { encoding: "utf8", timeout: 4000 });
    fs.writeFileSync(cfg.ageIdentityFile, generated, { mode: 0o600 });
    try {
      fs.chmodSync(cfg.ageIdentityFile, 0o600);
    } catch {
      // ignore on non-POSIX
    }
  }
  const idRaw = fs.readFileSync(cfg.ageIdentityFile, "utf8");
  const pubMatch = idRaw.match(/# public key:\s*(\S+)/);
  const recipient = pubMatch ? pubMatch[1] : execFileSync(keygenBin, ["-y", cfg.ageIdentityFile], { encoding: "utf8", timeout: 4000 }).trim();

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
  fs.writeFileSync(cfg.vaultAgeFile, encrypted, { mode: 0o600 });
  try {
    fs.chmodSync(cfg.vaultAgeFile, 0o600);
  } catch {
    // ignore on non-POSIX
  }
}

main().catch((err) => {
  console.error(`[mybee] ERROR: ${err.message || err}`);
  process.exit(1);
});
