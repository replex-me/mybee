import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

/**
 * Open and initialize the SQLite WAL database for the agent kernel.
 * @param {string} dbPath
 * @returns {DatabaseSync}
 */
export function openDatabase(dbPath) {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(dbPath);
  if (dbPath !== ":memory:") {
    try {
      fs.chmodSync(dbPath, 0o600);
    } catch {
      // ignore if platform does not support POSIX chmod
    }
  }
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS bots (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT '',
      cli_primary TEXT NOT NULL DEFAULT 'claude',
      cli_fallback TEXT NOT NULL DEFAULT 'codex',
      schedule TEXT NOT NULL DEFAULT '',
      filter_cmd TEXT NOT NULL DEFAULT '',
      daily_run_cap INTEGER NOT NULL DEFAULT 24,
      max_tool_calls INTEGER NOT NULL DEFAULT 8,
      max_consecutive_errors INTEGER NOT NULL DEFAULT 3,
      memory_scope TEXT NOT NULL DEFAULT '',
      memory_top_k INTEGER NOT NULL DEFAULT 8,
      output_mode TEXT NOT NULL DEFAULT 'inbox',
      digest_slot TEXT NOT NULL DEFAULT 'morning',
      enabled INTEGER NOT NULL DEFAULT 0,
      killed INTEGER NOT NULL DEFAULT 0,
      prerequisite TEXT NOT NULL DEFAULT '',
      config_json TEXT NOT NULL DEFAULT '{}',
      config_sha256 TEXT NOT NULL DEFAULT '',
      consecutive_errors INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS runs (
      id TEXT PRIMARY KEY,
      bot_id TEXT NOT NULL,
      trigger_type TEXT NOT NULL,
      dry_run INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL,
      cli_used TEXT NOT NULL DEFAULT '',
      started_at TEXT NOT NULL,
      finished_at TEXT,
      summary TEXT NOT NULL DEFAULT '',
      filter_output TEXT NOT NULL DEFAULT '',
      tainted_sources_json TEXT NOT NULL DEFAULT '[]',
      recalled_memory_ids_json TEXT NOT NULL DEFAULT '[]',
      context_summary_json TEXT NOT NULL DEFAULT '{}',
      continue_on_approve_json TEXT,
      error TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_runs_bot_started ON runs(bot_id, started_at DESC);

    CREATE TABLE IF NOT EXISTS steps (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      capability TEXT NOT NULL,
      level TEXT NOT NULL,
      status TEXT NOT NULL,
      input_json TEXT NOT NULL,
      output_json TEXT NOT NULL DEFAULT '{}',
      tainted INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS action_tickets (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      bot_id TEXT NOT NULL,
      capability TEXT NOT NULL,
      title TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      raw_payload_json TEXT NOT NULL,
      payload_hash TEXT NOT NULL DEFAULT '',
      version INTEGER NOT NULL DEFAULT 1,
      edited_payload_json TEXT,
      pending_promote_json TEXT,
      pending_note TEXT NOT NULL DEFAULT '',
      risk_signals_json TEXT NOT NULL DEFAULT '[]',
      evidence_refs_json TEXT NOT NULL DEFAULT '[]',
      recalled_memory_ids_json TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'pending',
      countdown_until TEXT,
      decided_by TEXT,
      decided_at TEXT,
      decision_reason TEXT,
      execution_result_json TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_tickets_status_created ON action_tickets(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_tickets_bot_cap_status ON action_tickets(bot_id, capability, status);

    CREATE TABLE IF NOT EXISTS undo_log (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      bot_id TEXT NOT NULL,
      capability TEXT NOT NULL,
      summary TEXT NOT NULL,
      before_state_json TEXT NOT NULL,
      after_state_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      reverted_at TEXT,
      revert_result TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_undo_created ON undo_log(created_at DESC);

    CREATE TABLE IF NOT EXISTS policy_rules (
      id TEXT PRIMARY KEY,
      bot_id TEXT NOT NULL DEFAULT '*',
      capability TEXT NOT NULL,
      level TEXT NOT NULL,
      match_condition_json TEXT NOT NULL DEFAULT '{}',
      promoted_from_ticket_id TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      expires_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_policy_lookup ON policy_rules(bot_id, capability, enabled);

    CREATE TABLE IF NOT EXISTS digest_items (
      id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      bot_id TEXT NOT NULL,
      digest_slot TEXT NOT NULL DEFAULT 'morning',
      title TEXT NOT NULL,
      summary_md TEXT NOT NULL,
      delivered_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS budget_ledger (
      bot_id TEXT NOT NULL,
      day TEXT NOT NULL,
      cli_runs INTEGER NOT NULL DEFAULT 0,
      tool_calls INTEGER NOT NULL DEFAULT 0,
      consecutive_errors INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (bot_id, day)
    );

    CREATE TABLE IF NOT EXISTS known_domains (
      domain TEXT PRIMARY KEY,
      first_seen_at TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'history'
    );

    CREATE TABLE IF NOT EXISTS gma_experiences (
      id TEXT PRIMARY KEY,
      scope TEXT NOT NULL,
      source TEXT NOT NULL,
      actor TEXT NOT NULL,
      raw_text TEXT NOT NULL,
      metadata_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gma_memories (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      scope TEXT NOT NULL,
      text TEXT NOT NULL,
      condition_text TEXT NOT NULL DEFAULT '',
      provenance TEXT NOT NULL DEFAULT 'human',
      state TEXT NOT NULL DEFAULT 'active',
      supersedes_id TEXT,
      remote_id TEXT NOT NULL DEFAULT '',
      sync_status TEXT NOT NULL DEFAULT 'local',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_gma_mem_scope_state ON gma_memories(scope, state, updated_at DESC);

    CREATE TABLE IF NOT EXISTS gma_links (
      id TEXT PRIMARY KEY,
      from_id TEXT NOT NULL,
      to_id TEXT NOT NULL,
      relation TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      display_reason TEXT,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_gma_links_nodes ON gma_links(to_id, from_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS gma_usage (
      id TEXT PRIMARY KEY,
      memory_id TEXT NOT NULL,
      run_id TEXT NOT NULL,
      bot_id TEXT NOT NULL DEFAULT '',
      match_reason TEXT NOT NULL DEFAULT '',
      outcome TEXT NOT NULL DEFAULT 'injected',
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_gma_usage_mem ON gma_usage(memory_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_gma_usage_run ON gma_usage(run_id);

    CREATE TABLE IF NOT EXISTS audit_events (
      id TEXT PRIMARY KEY,
      actor TEXT NOT NULL,
      event_type TEXT NOT NULL,
      target_id TEXT NOT NULL DEFAULT '',
      detail_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
    BEFORE UPDATE ON audit_events
    BEGIN
      SELECT RAISE(ABORT, 'audit_events is immutable');
    END;

    CREATE TABLE IF NOT EXISTS bot_capability_overrides (
      bot_id TEXT NOT NULL,
      capability TEXT NOT NULL,
      level TEXT NOT NULL,
      actor TEXT NOT NULL DEFAULT 'human',
      updated_at TEXT NOT NULL,
      PRIMARY KEY (bot_id, capability)
    );

    CREATE TABLE IF NOT EXISTS external_bots (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      label TEXT NOT NULL DEFAULT '',
      token_hash TEXT NOT NULL UNIQUE,
      token_prefix TEXT NOT NULL,
      allowed_scopes_json TEXT NOT NULL DEFAULT '[]',
      include_global INTEGER NOT NULL DEFAULT 0,
      allowed_tools_json TEXT NOT NULL DEFAULT '[]',
      allowed_capabilities_json TEXT NOT NULL DEFAULT '[]',
      daily_proposal_cap INTEGER NOT NULL DEFAULT 10,
      enabled INTEGER NOT NULL DEFAULT 1,
      revoked_at TEXT,
      last_seen_at TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS kv_meta (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ui_sessions (
      token_hash TEXT PRIMARY KEY,
      user TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS ui_revoked_families (
      family_id TEXT PRIMARY KEY,
      revoked_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS bot_run_leases (
      bot_id TEXT PRIMARY KEY,
      run_id TEXT NOT NULL,
      owner_pid INTEGER NOT NULL,
      owner_token TEXT NOT NULL,
      cancel_requested INTEGER NOT NULL DEFAULT 0,
      started_at TEXT NOT NULL,
      heartbeat_at TEXT NOT NULL,
      expires_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS filter_state_targets (
      target_path TEXT PRIMARY KEY,
      last_gen INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
    BEFORE DELETE ON audit_events
    BEGIN
      SELECT RAISE(ABORT, 'audit_events is immutable');
    END;
  `);

  runInTx(db, () => {
    ensureColumn(db, "bots", "config_sha256", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "bots", "consecutive_errors", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn(db, "bots", "was_enabled_before_kill", "INTEGER NOT NULL DEFAULT 0");
    ensureColumn(db, "bots", "killed_by", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "action_tickets", "payload_hash", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "action_tickets", "version", "INTEGER NOT NULL DEFAULT 1");
    ensureColumn(db, "action_tickets", "pending_promote_json", "TEXT");
    ensureColumn(db, "action_tickets", "pending_promote_hours", "INTEGER");
    ensureColumn(db, "action_tickets", "pending_note", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "action_tickets", "recalled_memory_ids_json", "TEXT NOT NULL DEFAULT '[]'");
    ensureColumn(db, "action_tickets", "raw_display_payload_json", "TEXT");
    ensureColumn(db, "action_tickets", "edited_display_payload_json", "TEXT");
    ensureColumn(db, "action_tickets", "display_title", "TEXT");
    ensureColumn(db, "action_tickets", "display_summary", "TEXT");
    ensureColumn(db, "action_tickets", "exec_owner_pid", "INTEGER");
    ensureColumn(db, "undo_log", "revert_owner_pid", "INTEGER");
    ensureColumn(db, "runs", "recalled_memory_ids_json", "TEXT NOT NULL DEFAULT '[]'");
    ensureColumn(db, "runs", "context_summary_json", "TEXT NOT NULL DEFAULT '{}'");
    ensureColumn(db, "runs", "owner_pid", "INTEGER");
    ensureColumn(db, "gma_memories", "provenance", "TEXT NOT NULL DEFAULT 'human'");
    ensureColumn(db, "gma_memories", "remote_id", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "gma_memories", "sync_status", "TEXT NOT NULL DEFAULT 'local'");
    ensureColumn(db, "gma_memories", "origin_actor", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "gma_memories", "remote_sync_payload_json", "TEXT");
    ensureColumn(db, "gma_memories", "sync_lease_until", "TEXT");
    ensureColumn(db, "gma_memories", "sync_lease_token", "TEXT");
    ensureColumn(db, "gma_links", "display_reason", "TEXT");
    ensureColumn(db, "ui_sessions", "family_id", "TEXT");
    db.exec(`UPDATE ui_sessions SET family_id = token_hash WHERE family_id IS NULL OR family_id = ''`);
    ensureColumn(db, "runs", "source_external_bot_id", "TEXT");
    ensureColumn(db, "action_tickets", "external_bot_id", "TEXT");
    ensureColumn(db, "action_tickets", "external_request_key", "TEXT");
    ensureColumn(db, "action_tickets", "connector_sha256", "TEXT NOT NULL DEFAULT ''");
    ensureColumn(db, "digest_items", "source_kind", "TEXT NOT NULL DEFAULT 'local'");
    ensureColumn(db, "digest_items", "suggested_action_json", "TEXT");

    const backfillDone = db
      .prepare(`SELECT value FROM kv_meta WHERE key = 'v03_digest_source_kind_backfill_done'`)
      .get();
    if (!backfillDone) {
      // Preserve untrusted provenance when upgrading existing v0.2 digests to v0.3
      db.exec(`
        UPDATE digest_items
        SET source_kind = 'ext_bot'
        WHERE run_id IN (SELECT id FROM runs WHERE source_external_bot_id IS NOT NULL);
        UPDATE digest_items
        SET source_kind = 'local_untrusted'
        WHERE source_kind = 'local'
          AND run_id IN (
            SELECT id FROM runs
            WHERE (tainted_sources_json IS NOT NULL AND tainted_sources_json NOT IN ('', '[]'))
               OR trigger_type LIKE 'gateway:%'
          );
      `);
      db.prepare(
        `INSERT INTO kv_meta (key, value, updated_at)
         VALUES ('v03_digest_source_kind_backfill_done', 'true', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      ).run(new Date().toISOString());
    }

    const movePolicyMigrated = db
      .prepare(`SELECT value FROM kv_meta WHERE key = 'policy_files_move_v031_migrated'`)
      .get();
    if (!movePolicyMigrated) {
      const moveRules = db
        .prepare(`SELECT id, match_condition_json FROM policy_rules WHERE capability = 'files.move'`)
        .all();
      const updMoveRule = db.prepare(`UPDATE policy_rules SET match_condition_json = ? WHERE id = ?`);
      for (const mr of moveRules) {
        try {
          const cond = JSON.parse(mr.match_condition_json || "{}");
          if (cond && typeof cond === "object" && typeof cond.pathPrefix === "string" && !cond.toPrefix) {
            const migrated = { ...cond, toPrefix: cond.pathPrefix };
            delete migrated.pathPrefix;
            updMoveRule.run(JSON.stringify(migrated), mr.id);
          }
        } catch {
          // ignore malformed historical row
        }
      }
      db.prepare(
        `INSERT INTO kv_meta (key, value, updated_at)
         VALUES ('policy_files_move_v031_migrated', '1', ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      ).run(new Date().toISOString());
    }

    db.exec(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_tickets_ext_req
        ON action_tickets(external_bot_id, external_request_key)
        WHERE external_bot_id IS NOT NULL AND external_request_key IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_tickets_ext_created
        ON action_tickets(external_bot_id, created_at DESC);
    `);

    initGmaFts(db);
  });

  return db;
}

/**
 * Shared fail-closed global kill check covering explicit `kv_meta.global_kill_active` flag
 * as well as legacy rows marked with `killed = 1 AND killed_by = 'global'`.
 * @param {import('node:sqlite').DatabaseSync} db
 * @returns {boolean}
 */
export function isGlobalKillActive(db) {
  try {
    const kv = db.prepare(`SELECT value FROM kv_meta WHERE key = 'global_kill_active'`).get();
    if (kv !== undefined && kv !== null) return kv.value === "1";
  } catch {
    // kv_meta might not exist yet on partially initialized DB handles
  }
  return (db.prepare(`SELECT COUNT(*) AS cnt FROM bots WHERE killed = 1 AND killed_by = 'global'`).get()?.cnt || 0) > 0;
}

function initGmaFts(db) {
  try {
    db.exec(`
      CREATE VIRTUAL TABLE IF NOT EXISTS gma_memory_fts USING fts5(
        mem_id UNINDEXED,
        text,
        condition_text,
        scope UNINDEXED,
        tokenize='trigram'
      );
    `);
    backfillGmaFts(db);
  } catch {
    // Graceful fallback if SQLite was compiled without FTS5 trigram
  }
}

/**
 * Sync existing active/candidate GMA memories missing from FTS5 index.
 * @param {DatabaseSync} db
 */
export function backfillGmaFts(db) {
  try {
    const missing = db
      .prepare(
        `SELECT m.id, m.text, m.condition_text, m.scope FROM gma_memories m
         WHERE m.state IN ('active', 'candidate')
           AND NOT EXISTS (SELECT 1 FROM gma_memory_fts f WHERE f.mem_id = m.id)`,
      )
      .all();
    const ins = db.prepare(`INSERT INTO gma_memory_fts (mem_id, text, condition_text, scope) VALUES (?, ?, ?, ?)`);
    for (const row of missing) {
      ins.run(row.id, row.text, row.condition_text || "", row.scope);
    }
  } catch {
    // Ignore when FTS5 table is unavailable
  }
}

function ensureColumn(db, table, colName, colDef) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
  if (!cols.includes(colName)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${colName} ${colDef}`);
  }
}

const _txDepth = new WeakMap();

/**
 * Execute synchronous SQLite statements atomically using `BEGIN IMMEDIATE` at top-level
 * and `SAVEPOINT` for nested calls.
 * @template T
 * @param {DatabaseSync} db
 * @param {() => T} fn
 * @returns {T}
 */
export function runInTx(db, fn) {
  const depth = _txDepth.get(db) || 0;
  const sp = depth > 0 ? `mybee_sp_${depth}` : null;
  db.exec(sp ? `SAVEPOINT ${sp}` : "BEGIN IMMEDIATE");
  _txDepth.set(db, depth + 1);
  try {
    const out = fn();
    db.exec(sp ? `RELEASE SAVEPOINT ${sp}` : "COMMIT");
    return out;
  } catch (err) {
    try {
      db.exec(sp ? `ROLLBACK TO SAVEPOINT ${sp}; RELEASE SAVEPOINT ${sp}` : "ROLLBACK");
    } catch {
      // ignore rollback errors
    }
    throw err;
  } finally {
    if (depth === 0) _txDepth.delete(db);
    else _txDepth.set(db, depth);
  }
}

const _auditRedactors = new WeakMap();

/**
 * Register a redaction function for a database handle so every `recordAudit` call scrubs secrets centrally.
 * @param {DatabaseSync} db
 * @param {(val: unknown) => unknown} fn
 */
export function setAuditRedactor(db, fn) {
  if (db && typeof fn === "function") {
    _auditRedactors.set(db, fn);
  }
}

/**
 * Append a structured immutable audit entry.
 * @param {DatabaseSync} db
 * @param {string} actor
 * @param {string} eventType
 * @param {string} [targetId]
 * @param {object} [detail]
 */
export function recordAudit(db, actor, eventType, targetId = "", detail = {}) {
  const redactor = _auditRedactors.get(db);
  const safeTarget = redactor && typeof targetId === "string" ? String(redactor(targetId)) : targetId;
  const safeDetail = redactor ? redactor(detail) : detail;
  const id = crypto.randomUUID();
  db.prepare(
    `INSERT INTO audit_events (id, actor, event_type, target_id, detail_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(id, actor, eventType, safeTarget, JSON.stringify(safeDetail), new Date().toISOString());
}
