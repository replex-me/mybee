#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureDataDirs, loadConfig } from "../src/config.mjs";
import { openDatabase } from "../src/db.mjs";
import { loadBotsFromDir } from "../src/bot-loader.mjs";
import { detectClis } from "../src/cli-runner.mjs";
import { runDoctor } from "../src/doctor.mjs";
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

  if (cmd === "init") {
    const cfg = loadConfig({ AGENT_KERNEL_REQUIRE_AUTH: "0", ...process.env });
    ensureDataDirs(cfg);
    // Copy sample bots if botsDir is empty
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
      cfg = loadConfig({ AGENT_KERNEL_REQUIRE_AUTH: "0", ...process.env });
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
    console.log(`[agent-kernel] listening on http://${addr.host}:${addr.port} (bots=${app.db.prepare("SELECT COUNT(*) AS c FROM bots").get().c})`);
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
    if (!botId) throw new Error("Usage: agent-kernel run <botId>");
    const cfg = loadConfig({
      ...process.env,
      AGENT_KERNEL_HOST: "127.0.0.1",
      AGENT_KERNEL_PORT: "0",
      AGENT_KERNEL_REQUIRE_AUTH: "0",
    });
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg, { routes: "broker-only" });
    await app.start({ enableScheduler: false });
    try {
      const run = await app.scheduler.runBot(botId, { triggerType: "cli", dryRun: cmd === "dry-run" });
      console.log(JSON.stringify(run, null, 2));
    } finally {
      await app.stop();
    }
    return;
  }

  if (cmd === "inbox" || cmd === "approve" || cmd === "reject" || cmd === "undo") {
    const cfg = loadConfig({ AGENT_KERNEL_REQUIRE_AUTH: "0", ...process.env });
    ensureDataDirs(cfg);
    const app = createKernelApp(cfg);
    try {
      if (cmd === "inbox") {
        console.log(JSON.stringify(app.broker.listInboxTickets(), null, 2));
      } else if (cmd === "approve") {
        const id = rest[0];
        if (!id) throw new Error("Usage: agent-kernel approve <ticketId>");
        console.log(JSON.stringify(await app.broker.approveTicket(id, { delayMs: 0, actor: "cli" }), null, 2));
      } else if (cmd === "reject") {
        const id = rest[0];
        const reason = rest.slice(1).join(" ");
        if (!id) throw new Error("Usage: agent-kernel reject <ticketId> [reason]");
        console.log(JSON.stringify(app.broker.rejectTicket(id, { reason, actor: "cli" }), null, 2));
      } else if (cmd === "undo") {
        const id = rest[0];
        if (!id) throw new Error("Usage: agent-kernel undo <undoId>");
        console.log(JSON.stringify(await app.broker.revertUndo(id), null, 2));
      }
    } finally {
      await app.stop();
    }
    return;
  }

  console.log(`Usage: agent-kernel <command>
  init              Initialize ~/.local-agent-kernel & copy starter bots
  detect            Detect installed local AI CLIs (claude/codex/gemini/ollama)
  doctor            Run self-audit security & runtime checks
  start             Start Agent Kernel HTTP/MCP server + scheduler
  run <botId>       Trigger one bot execution
  dry-run <botId>   Preview expected L0/L1/L2 actions without mutating
  inbox             List pending L2 approval tickets
  approve <id>      Approve and deterministically execute a ticket
  reject <id> [why] Reject a ticket and store a GMA counterexample
  undo <undoId>     Revert an automatic L1 action`);
}

function safeLoadConfigForCli() {
  try {
    return loadConfig(process.env);
  } catch {
    return loadConfig({ AGENT_KERNEL_REQUIRE_AUTH: "0", ...process.env });
  }
}

main().catch((err) => {
  console.error(`[agent-kernel] ERROR: ${err.message || err}`);
  process.exit(1);
});
