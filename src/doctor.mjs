import fs from "node:fs";
import path from "node:path";
import { detectClis } from "./cli-runner.mjs";

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * Self-audit security and runtime health checks (`agent-kernel doctor`).
 * Verifies loopback bind, auth/MCP token isolation, file permissions, symlink confinement, SQLite WAL, and filter integrity.
 *
 * @param {{ cfg: object, db?: import('node:sqlite').DatabaseSync }} params
 * @returns {{ ok: boolean, checks: Array<{ id: string, status: 'pass'|'warn'|'fail', detail: string }>, clis: Array<object> }}
 */
export function runDoctor({ cfg, db }) {
  const checks = [];

  // 1. Bind address check
  if (LOOPBACK_HOSTS.has(cfg.host)) {
    checks.push({ id: "loopback_bind", status: "pass", detail: `Loopback bind enforced (${cfg.host}:${cfg.port})` });
  } else {
    checks.push({ id: "loopback_bind", status: "fail", detail: `Non-loopback bind detected (${cfg.host})` });
  }

  // 2. Auth enforcement
  if (cfg.requireAuth && (cfg.uiPassword || cfg.apiToken)) {
    checks.push({ id: "auth_enabled", status: "pass", detail: "UI/API authentication active" });
  } else if (LOOPBACK_HOSTS.has(cfg.host) && !cfg.requireAuth) {
    checks.push({ id: "auth_enabled", status: "warn", detail: "Running without auth on loopback (test/local-only)" });
  } else {
    checks.push({ id: "auth_enabled", status: "fail", detail: "Authentication misconfigured" });
  }

  // 3. Dedicated MCP token isolation check
  if (!cfg.requireAuth) {
    checks.push({ id: "mcp_auth", status: "warn", detail: "MCP auth skipped in unauthenticated loopback mode" });
  } else if (cfg.mcpToken && cfg.mcpToken !== cfg.apiToken && cfg.mcpToken !== cfg.uiPassword) {
    checks.push({ id: "mcp_auth", status: "pass", detail: "Dedicated AGENT_KERNEL_MCP_TOKEN configured and isolated" });
  } else {
    checks.push({ id: "mcp_auth", status: "warn", detail: "AGENT_KERNEL_MCP_TOKEN not set (/mcp fails closed until set)" });
  }

  // 4. Data directory & sensitive file permissions (0700 dir / 0600 files)
  if (fs.existsSync(cfg.dataDir)) {
    const mode = fs.statSync(cfg.dataDir).mode & 0o777;
    if ((mode & 0o077) === 0) {
      checks.push({ id: "data_dir_perm", status: "pass", detail: `Strict directory mode ${mode.toString(8)}` });
    } else {
      checks.push({ id: "data_dir_perm", status: "fail", detail: `Data dir mode is ${mode.toString(8)}; must not grant group/other access` });
    }
  } else {
    checks.push({ id: "data_dir_perm", status: "warn", detail: "Data directory not initialized yet" });
  }

  const weakFiles = [];
  for (const fp of [cfg.dbPath, cfg.ageIdentityFile, cfg.vaultAgeFile]) {
    if (!fp || fp === ":memory:" || !fs.existsSync(fp)) continue;
    const st = fs.lstatSync(fp);
    if ((st.mode & 0o077) !== 0) weakFiles.push(`${path.basename(fp)}:${(st.mode & 0o777).toString(8)}`);
  }
  checks.push({
    id: "secret_file_perms",
    status: weakFiles.length === 0 ? "pass" : "fail",
    detail: weakFiles.length === 0 ? "Sensitive DB/vault files have 0600 permissions" : `Over-permissive files: ${weakFiles.join(", ")}`,
  });

  // 5. botsDir must never sit inside workspaceRoot
  if (fs.existsSync(cfg.workspaceRoot) && fs.existsSync(cfg.botsDir)) {
    const wsReal = fs.realpathSync(cfg.workspaceRoot);
    const bdReal = fs.realpathSync(cfg.botsDir);
    const overlaps = bdReal === wsReal || bdReal.startsWith(wsReal + path.sep);
    checks.push({
      id: "bots_dir_isolated",
      status: overlaps ? "fail" : "pass",
      detail: overlaps ? "botsDir resides inside workspaceRoot" : "botsDir is cleanly isolated from workspaceRoot",
    });
  }

  // 6. Sensitive files or symlinks inside workspaceRoot (deep scan up to depth 12)
  let leaked = [];
  if (fs.existsSync(cfg.workspaceRoot)) {
    leaked = scanForbiddenWorkspaceFiles(cfg.workspaceRoot);
  }
  checks.push({
    id: "workspace_clean",
    status: leaked.length === 0 ? "pass" : "fail",
    detail: leaked.length === 0 ? "Zero .env/.git/key files or symlinks inside workspaceRoot" : `Forbidden workspace entries: ${leaked.join(", ")}`,
  });

  // 7. SQLite WAL check
  if (db) {
    const jm = db.prepare(`PRAGMA journal_mode`).get();
    checks.push({
      id: "sqlite_wal",
      status: String(jm?.journal_mode || "").toLowerCase() === "wal" ? "pass" : "warn",
      detail: `SQLite journal_mode=${jm?.journal_mode || "unknown"}`,
    });
  }

  // 8. Bot filter existence, confinement & non-writable check
  if (db) {
    const bots = db.prepare(`SELECT id, filter_cmd FROM bots`).all();
    const badFilters = [];
    const wsReal = fs.existsSync(cfg.workspaceRoot) ? fs.realpathSync(cfg.workspaceRoot) : "";
    for (const b of bots) {
      if (!b.filter_cmd) continue;
      if (!fs.existsSync(b.filter_cmd)) {
        badFilters.push(`${b.id}:missing`);
        continue;
      }
      const st = fs.lstatSync(b.filter_cmd);
      if ((st.mode & 0o022) !== 0) badFilters.push(`${b.id}:writable-mode`);
      if (wsReal) {
        const fReal = fs.realpathSync(b.filter_cmd);
        if (fReal === wsReal || fReal.startsWith(wsReal + path.sep)) badFilters.push(`${b.id}:inside-workspace`);
      }
    }
    checks.push({
      id: "bot_filters",
      status: badFilters.length === 0 ? "pass" : "fail",
      detail: badFilters.length === 0 ? `${bots.length} bot filters verified` : `Filter check failed: ${badFilters.join(", ")}`,
    });
  }

  // 9. CLIs available
  const clis = detectClis(cfg);
  const avail = clis.filter((c) => c.available).map((c) => c.id);
  checks.push({
    id: "cli_detection",
    status: avail.length > 0 ? "pass" : "warn",
    detail: avail.length > 0 ? `Detected CLIs: ${avail.join(", ")}` : "No CLI binaries found in PATH yet",
  });

  const ok = !checks.some((c) => c.status === "fail");
  return { ok, checks, clis };
}

function scanForbiddenWorkspaceFiles(dir, depth = 0, seenDirs = new Set()) {
  if (depth > 12) return [];
  const bad = [];
  let entries;
  try {
    const st = fs.statSync(dir);
    const key = `${st.dev}:${st.ino}`;
    if (seenDirs.has(key)) return [];
    seenDirs.add(key);
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return bad;
  }
  for (const ent of entries) {
    const full = path.join(dir, ent.name);
    if (ent.isSymbolicLink() || /(^\.env(\.|$)|^\.git$|^\.secrets$|\.(key|pem|agekey|p12|pfx|sqlite|sqlite3|db)$)/i.test(ent.name)) {
      bad.push(full);
    } else if (ent.isDirectory()) {
      bad.push(...scanForbiddenWorkspaceFiles(full, depth + 1, seenDirs));
    }
  }
  return bad;
}
