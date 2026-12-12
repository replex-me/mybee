import fs from "node:fs";
import path from "node:path";
import { sha256Hex } from "./config.mjs";
import { recordAudit, runInTx } from "./db.mjs";
import { isLoopbackHost } from "./shared.mjs";
import { createRestrictedCliCapability, createUpstreamMcpCapabilities } from "./capabilities/upstream-proxy.mjs";

const SLUG_RE = /^[a-z0-9][a-z0-9_-]{1,39}$/;
const EXT_CAP_NAME_RE = /^ext\.[a-z0-9][a-z0-9_.-]{1,50}$/;
const UPSTREAM_TOOL_RE = /^[A-Za-z0-9._:-]{1,80}$/;
const SECRET_KEY_RE = /^[A-Za-z0-9._:/-]{1,120}$/;
const ENV_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const MAX_CONNECTORS_BYTES = 256 * 1024;
const FORBIDDEN_SHELL_BASENAMES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "csh",
  "tcsh",
  "ksh",
  "cmd",
  "cmd.exe",
  "powershell",
  "powershell.exe",
  "pwsh",
  "env",
  "xargs",
  "find",
  "awk",
  "gawk",
  "mawk",
  "perl",
  "ruby",
  "osascript",
  "open",
  "npx",
  "uvx",
  "eval",
]);

/**
 * Validate and load declarative connectors from `<dataDir>/connectors.json`.
 * Enforces file ownership/non-writable permissions, allowlist validation, BlindVault key indirection,
 * and SHA-256 change-approval lock before registering capabilities into CapabilityRegistry.
 *
 * @param {string} filePath
 * @param {{ db?: import('node:sqlite').DatabaseSync, allowUnapproved?: boolean, fetchFn?: Function, execFileFn?: Function, resolveHost?: Function }} [opts]
 * @returns {{ capabilities: Array<object>, statuses: Array<object>, fileSha256: string, pendingReapproval: boolean, error: string }}
 */
export function readConnectorsFileSafely(filePath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { exists: false, rawText: "", fileSha256: "" };
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  let fd = null;
  try {
    try {
      fd = fs.openSync(filePath, flags);
    } catch (err) {
      if (err?.code === "ELOOP") {
        throw new Error("connectors.json must be a regular file (symlinks forbidden).");
      }
      throw err;
    }
    const st = fs.fstatSync(fd);
    if (!st.isFile()) {
      throw new Error("connectors.json must be a regular file (symlinks forbidden).");
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error("connectors.json must not be group-writable or world-writable (use chmod 600).");
    }
    if (typeof process.getuid === "function") {
      const uid = process.getuid();
      if (st.uid !== uid && st.uid !== 0) {
        throw new Error("connectors.json owner must match the running user or root.");
      }
    }
    if (st.size > MAX_CONNECTORS_BYTES) {
      throw new Error("connectors.json exceeds 256KB limit.");
    }
    const chunks = [];
    let total = 0;
    const chunkBuf = Buffer.alloc(16384);
    while (true) {
      const n = fs.readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > MAX_CONNECTORS_BYTES) {
        throw new Error("connectors.json exceeds 256KB limit.");
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, n)));
    }
    const rawText = Buffer.concat(chunks, total).toString("utf8");
    return { exists: true, rawText, fileSha256: sha256Hex(rawText) };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

export function loadConnectorsFromFile(filePath, opts = {}) {
  if (!filePath || !fs.existsSync(filePath)) {
    return { capabilities: [], statuses: [], fileSha256: "", pendingReapproval: false, error: "" };
  }

  let rawText = "";
  let fileSha256 = "";
  try {
    const safeFile = readConnectorsFileSafely(filePath);
    if (!safeFile.exists) {
      return { capabilities: [], statuses: [], fileSha256: "", pendingReapproval: false, error: "" };
    }
    rawText = safeFile.rawText;
    fileSha256 = safeFile.fileSha256;
  } catch (err) {
    return {
      capabilities: [],
      statuses: [],
      fileSha256: "",
      pendingReapproval: false,
      error: String(err?.message || err),
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    return {
      capabilities: [],
      statuses: [],
      fileSha256,
      pendingReapproval: false,
      error: `Invalid JSON in connectors.json: ${err.message}`,
    };
  }

  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.connectors)) {
    return {
      capabilities: [],
      statuses: [],
      fileSha256,
      pendingReapproval: false,
      error: "connectors.json must contain a top-level { connectors: [] } array.",
    };
  }

  const db = opts.db;
  let pendingReapproval = false;
  let approvalStatus = "approved";
  if (opts.approvalUnknown) {
    approvalStatus = "unknown";
    pendingReapproval = !opts.allowUnapproved;
  } else if (db) {
    try {
      const existingRow = db.prepare(`SELECT value FROM kv_meta WHERE key = 'connectors_approved_sha256'`).get();
      if (!existingRow) {
        if (opts.readOnly) {
          approvalStatus = "pending";
          if (!opts.allowUnapproved) pendingReapproval = true;
        } else {
          db.prepare(
            `INSERT INTO kv_meta (key, value, updated_at) VALUES ('connectors_approved_sha256', ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
          ).run(fileSha256, new Date().toISOString());
          recordAudit(db, "system", "CONNECTORS_INITIAL_APPROVED", filePath, { sha256: fileSha256 });
        }
      } else if (existingRow.value !== fileSha256 && !opts.allowUnapproved) {
        approvalStatus = "pending";
        pendingReapproval = true;
        if (!opts.readOnly) {
          recordAudit(db, "system", "CONNECTORS_HASH_MISMATCH_BLOCKED", filePath, {
            expectedSha256: existingRow.value,
            actualSha256: fileSha256,
          });
        }
      }
    } catch {
      approvalStatus = "unknown";
      pendingReapproval = !opts.allowUnapproved;
    }
  } else if (opts.readOnly && !opts.allowUnapproved) {
    approvalStatus = "unknown";
    pendingReapproval = true;
  }

  const capabilities = [];
  const statuses = [];
  const seenNames = new Set();

  for (const spec of parsed.connectors) {
    try {
      const built = buildValidatedConnector(spec, fileSha256, opts);
      for (const cap of built.caps) {
        if (seenNames.has(cap.name)) {
          throw new Error(`Duplicate connector capability name: ${cap.name}`);
        }
        seenNames.add(cap.name);
      }
      if (!pendingReapproval && spec?.enabled !== false) {
        capabilities.push(...built.caps);
      }
      statuses.push({
        id: built.id,
        type: built.type,
        enabled: spec?.enabled !== false,
        active: !pendingReapproval && spec?.enabled !== false,
        pendingReapproval: pendingReapproval && spec?.enabled !== false,
        capabilityNames: built.caps.map((c) => c.name),
        externalBotAllowed: built.caps.some((c) => c.externalBotAllowed),
        error: "",
      });
    } catch (err) {
      statuses.push({
        id: String(spec?.serverName || spec?.name || "invalid-connector"),
        type: String(spec?.type || "unknown"),
        enabled: Boolean(spec?.enabled !== false),
        active: false,
        pendingReapproval: false,
        capabilityNames: [],
        externalBotAllowed: false,
        error: String(err?.message || err),
      });
    }
  }

  return { capabilities, statuses, fileSha256, pendingReapproval, approvalStatus, error: "" };
}

/**
 * Mark current `connectors.json` SHA-256 as human-approved after permission/schema verification.
 * @param {import('node:sqlite').DatabaseSync} db
 * @param {string} filePath
 * @param {string} [actor]
 */
export function approveConnectorsFile(
  db,
  filePath,
  actor = "human",
  { expectedSha256 = "", preloadedState = null, fetchFn = undefined, execFileFn = undefined, resolveHost = undefined } = {},
) {
  const probe =
    preloadedState ||
    loadConnectorsFromFile(filePath, {
      db: null,
      allowUnapproved: true,
      fetchFn,
      execFileFn,
      resolveHost,
    });
  if (probe.error) {
    throw new Error(probe.error);
  }
  if (!probe.fileSha256) {
    throw new Error("connectors.json does not exist.");
  }
  if (expectedSha256 && String(expectedSha256).trim() !== probe.fileSha256) {
    const err = new Error("connectors.json changed since inspection; refresh and re-approve the new version.");
    err.statusCode = 409;
    throw err;
  }
  runInTx(db, () => {
    db.prepare(
      `INSERT INTO kv_meta (key, value, updated_at) VALUES ('connectors_approved_sha256', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    ).run(probe.fileSha256, new Date().toISOString());
    recordAudit(db, actor, "CONNECTORS_APPROVED", filePath, {
      sha256: probe.fileSha256,
      count: probe.capabilities.length,
    });
  });
  return {
    approvedSha256: probe.fileSha256,
    count: probe.capabilities.length,
    statuses: probe.statuses,
    state: probe,
  };
}

function buildValidatedConnector(spec, fileSha256, opts) {
  if (!spec || typeof spec !== "object") {
    throw new Error("Connector entry must be an object.");
  }
  if (spec.type === "upstream_mcp") {
    if (!SLUG_RE.test(String(spec.serverName || ""))) {
      throw new Error(`Invalid upstream_mcp serverName: ${spec.serverName}`);
    }
    const parsedUrl = new URL(String(spec.url || ""));
    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      throw new Error(`Unsupported MCP URL protocol: ${parsedUrl.protocol}`);
    }
    if (parsedUrl.username || parsedUrl.password) {
      throw new Error("Credentials in upstream MCP URL are forbidden.");
    }
    if (spec.token || spec.apiKey || spec.headers || spec.authorization) {
      throw new Error("Inline credentials are forbidden in connectors.json; use authTokenVaultKey.");
    }
    if (spec.authTokenVaultKey) {
      if (!SECRET_KEY_RE.test(String(spec.authTokenVaultKey))) {
        throw new Error(`Invalid authTokenVaultKey: ${spec.authTokenVaultKey}`);
      }
      if (parsedUrl.protocol !== "https:" && !isLoopbackHost(parsedUrl.hostname)) {
        throw new Error("Authenticated remote upstream MCP URL must use https://.");
      }
    }
    if (!Array.isArray(spec.tools) || spec.tools.length === 0) {
      throw new Error(`upstream_mcp '${spec.serverName}' requires a non-empty tools array.`);
    }

    const validatedTools = spec.tools.map((t) => {
      const capName = String(t?.name || "");
      if (!EXT_CAP_NAME_RE.test(capName)) {
        throw new Error(`Connector capability '${capName}' must start with 'ext.' and use [a-z0-9_.-].`);
      }
      const upstreamToolName = String(t?.upstreamToolName || "");
      if (!UPSTREAM_TOOL_RE.test(upstreamToolName)) {
        throw new Error(`Invalid upstreamToolName for '${capName}'.`);
      }
      const defaultLevel = t?.defaultLevel ? String(t.defaultLevel).toUpperCase() : "L2";
      if (defaultLevel !== "L2" && defaultLevel !== "L3") {
        throw new Error(`Connector tool '${capName}' defaultLevel must be 'L2' or 'L3' (got ${defaultLevel}).`);
      }
      const schema = validateConnectorSchema(capName, t?.schema);
      return {
        name: capName,
        upstreamToolName,
        title: String(t?.title || `${spec.serverName}: ${upstreamToolName}`).slice(0, 120),
        defaultLevel,
        irreversible: Boolean(t?.irreversible),
        externalEffect: t?.externalEffect !== undefined ? Boolean(t.externalEffect) : true,
        untrustedOutput: true,
        externalBotAllowed: Boolean(t?.externalBotAllowed),
        allowPublicSsrfCheck: t?.allowPublicSsrfCheck !== undefined ? Boolean(t.allowPublicSsrfCheck) : undefined,
        targetFields: Array.isArray(t?.targetFields) ? t.targetFields.map((x) => String(x)) : undefined,
        timeoutMs: Number.isInteger(t?.timeoutMs) ? Math.min(30000, Math.max(500, t.timeoutMs)) : undefined,
        schema,
      };
    });

    const caps = createUpstreamMcpCapabilities(
      {
        serverName: spec.serverName,
        url: parsedUrl.toString(),
        authTokenVaultKey: spec.authTokenVaultKey || "",
        allowPublicSsrfCheck: spec.allowPublicSsrfCheck !== undefined ? Boolean(spec.allowPublicSsrfCheck) : true,
        initializeSession: spec.initializeSession !== false,
        connectorSha256: fileSha256,
        tools: validatedTools,
      },
      { fetchFn: opts.fetchFn, resolveHost: opts.resolveHost },
    );
    return { id: spec.serverName, type: "upstream_mcp", caps };
  }

  if (spec.type === "restricted_cli") {
    const capName = String(spec.name || "");
    if (!EXT_CAP_NAME_RE.test(capName)) {
      throw new Error(`Restricted CLI capability '${capName}' must start with 'ext.'.`);
    }
    if (spec.env || spec.secrets || spec.token) {
      throw new Error("Inline secrets/env are forbidden in connectors.json; use secretEnvMap.");
    }
    const defaultLevel = spec.defaultLevel ? String(spec.defaultLevel).toUpperCase() : "L2";
    if (defaultLevel !== "L2" && defaultLevel !== "L3") {
      throw new Error(`Restricted CLI '${capName}' defaultLevel must be 'L2' or 'L3'.`);
    }
    const verifiedBin = validateSafeExecutablePath(spec.bin);
    const fixedArgs = Array.isArray(spec.fixedArgs) ? spec.fixedArgs.map((a) => String(a)) : [];
    const argSlots = Array.isArray(spec.argSlots) ? spec.argSlots : [];
    const schema = validateConnectorSchema(capName, spec.schema);

    for (const slot of argSlots) {
      if (!slot || typeof slot !== "object" || !["literal", "input"].includes(slot.type)) {
        throw new Error(`Invalid argSlot in restricted_cli '${capName}'.`);
      }
      if (slot.type === "input") {
        const field = String(slot.field || "");
        const prop = schema.properties?.[field];
        if (!prop || prop.type !== "string" || typeof prop.pattern !== "string" || !prop.pattern || !Number.isInteger(prop.maxLength)) {
          throw new Error(`restricted_cli '${capName}' input slot '${field}' requires string schema with pattern and maxLength.`);
        }
      }
    }

    const secretKeys = [];
    if (spec.secretEnvMap && typeof spec.secretEnvMap === "object" && !Array.isArray(spec.secretEnvMap)) {
      for (const [envVar, vaultKey] of Object.entries(spec.secretEnvMap)) {
        if (!ENV_NAME_RE.test(envVar)) throw new Error(`Invalid envVar '${envVar}' in '${capName}'.`);
        if (!SECRET_KEY_RE.test(String(vaultKey))) throw new Error(`Invalid vaultKey for '${envVar}' in '${capName}'.`);
        secretKeys.push({ envVar, vaultKey: String(vaultKey), required: true });
      }
    }

    const cap = createRestrictedCliCapability(
      {
        name: capName,
        title: String(spec.title || capName).slice(0, 120),
        defaultLevel,
        irreversible: spec.irreversible !== undefined ? Boolean(spec.irreversible) : true,
        externalEffect: spec.externalEffect !== undefined ? Boolean(spec.externalEffect) : true,
        untrustedOutput: true,
        externalBotAllowed: Boolean(spec.externalBotAllowed),
        connectorSha256: fileSha256,
        bin: verifiedBin,
        validateBin: () => {
          const rechecked = validateSafeExecutablePath(spec.bin);
          if (rechecked !== verifiedBin) {
            throw new Error(`Restricted CLI bin target changed since load: ${rechecked}`);
          }
          return rechecked;
        },
        secretKeys,
        timeoutMs: Number.isInteger(spec.timeoutMs) ? Math.min(30000, Math.max(500, spec.timeoutMs)) : 15000,
        schema,
        buildArgs: (input) => {
          const argv = [...fixedArgs];
          for (const slot of argSlots) {
            if (slot.type === "literal") {
              argv.push(String(slot.value ?? ""));
              continue;
            }
            const rawVal = input?.[slot.field];
            if (rawVal === undefined || rawVal === null || rawVal === "") {
              if (slot.required !== false) {
                throw new Error(`Missing required argument field '${slot.field}' for ${capName}`);
              }
              continue;
            }
            const strVal = String(rawVal);
            if (strVal.startsWith("-")) {
              throw new Error(`Argument injection refused for '${capName}.${slot.field}' (leading '-' is forbidden).`);
            }
            argv.push(strVal);
          }
          return argv;
        },
      },
      { execFileFn: opts.execFileFn },
    );

    return { id: capName, type: "restricted_cli", caps: [cap] };
  }

  throw new Error(`Unsupported connector type '${spec.type}'. Allowed: upstream_mcp, restricted_cli.`);
}

function validateSafeExecutablePath(rawBin) {
  const raw = String(rawBin || "").trim();
  if (!raw || !path.isAbsolute(raw)) {
    throw new Error(`Restricted CLI bin must be an absolute path (got '${raw}').`);
  }
  const base = path.basename(raw).toLowerCase();
  if (FORBIDDEN_SHELL_BASENAMES.has(base)) {
    throw new Error(`Shell/interpreter binary '${base}' is forbidden in connectors.json.`);
  }
  const resolved = fs.realpathSync(raw);
  const resolvedBase = path.basename(resolved).toLowerCase();
  if (FORBIDDEN_SHELL_BASENAMES.has(resolvedBase)) {
    throw new Error(`Resolved binary '${resolvedBase}' is forbidden in connectors.json.`);
  }
  const st = fs.statSync(resolved);
  if (!st.isFile()) {
    throw new Error(`Restricted CLI bin is not a regular file: ${resolved}`);
  }
  fs.accessSync(resolved, fs.constants.X_OK);
  if ((st.mode & 0o022) !== 0) {
    throw new Error(`Restricted CLI bin must not be group/world-writable: ${resolved}`);
  }
  const parentStat = fs.statSync(path.dirname(resolved));
  if ((parentStat.mode & 0o002) !== 0) {
    throw new Error(`Restricted CLI parent directory must not be world-writable: ${path.dirname(resolved)}`);
  }
  if (typeof process.getuid === "function") {
    const uid = process.getuid();
    if ((st.uid !== uid && st.uid !== 0) || (parentStat.uid !== uid && parentStat.uid !== 0)) {
      throw new Error(`Restricted CLI binary and parent directory must be owned by current user or root: ${resolved}`);
    }
  }
  return resolved;
}

function validateConnectorSchema(capName, rawSchema) {
  if (!rawSchema || typeof rawSchema !== "object" || rawSchema.additionalProperties !== false) {
    throw new Error(`Connector capability '${capName}' must define schema with additionalProperties: false.`);
  }
  if (!rawSchema.properties || typeof rawSchema.properties !== "object") {
    throw new Error(`Connector capability '${capName}' schema must define properties.`);
  }
  return {
    type: "object",
    additionalProperties: false,
    required: Array.isArray(rawSchema.required) ? rawSchema.required.map(String) : [],
    properties: rawSchema.properties,
  };
}
