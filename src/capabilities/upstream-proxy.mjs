import { execFile } from "node:child_process";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";
import { validatePublicHttpTarget } from "./web-watch.mjs";

const MAX_TAINT_CHARS = 16384;

function defaultExecFileAsync(bin, args, execOpts) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { ...execOpts, shell: false, encoding: "utf8", maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || err.message || err).slice(0, 300);
        reject(new Error(`Restricted CLI '${bin}' failed: ${detail}`));
        return;
      }
      resolve({ stdout: String(stdout || ""), stderr: String(stderr || "") });
    });
  });
}

function normalizeSecretSpecs(secretKeys = []) {
  return secretKeys.map((entry) => {
    if (typeof entry === "string") {
      const idx = entry.indexOf(":");
      return idx !== -1
        ? { vaultKey: entry.slice(0, idx), envVar: entry.slice(idx + 1), required: true }
        : { vaultKey: entry, envVar: entry.toUpperCase().replace(/[^A-Z0-9]+/g, "_"), required: true };
    }
    return {
      vaultKey: String(entry.vaultKey || ""),
      envVar: String(entry.envVar || ""),
      required: entry.required !== false,
    };
  });
}

function buildTaintExcerpt(text, untrustedOutput) {
  if (!untrustedOutput) return "";
  return String(text || "").slice(0, MAX_TAINT_CHARS);
}

/**
 * Create a Fail-Closed declarative Restricted CLI Capability wrapped behind CapabilityBroker.
 * Executes `execFile` with fixed argv (`shell: false`), sanitized env + execution-time BlindVault secret injection,
 * automatic secret redaction, and untrusted taint marking.
 *
 * @param {object} spec
 * @param {{ execFileFn?: Function }} [opts]
 * @returns {object}
 */
export function createRestrictedCliCapability(spec, opts = {}) {
  if (!spec || !spec.name || !spec.bin || typeof spec.buildArgs !== "function") {
    throw new Error("Restricted CLI capability requires name, bin, and buildArgs(input).");
  }
  const execFileFn = opts.execFileFn || defaultExecFileAsync;
  const untrustedOutput = spec.untrustedOutput !== false;
  const secretSpecs = normalizeSecretSpecs(spec.secretKeys || []);

  return {
    name: spec.name,
    title: spec.title || spec.name,
    defaultLevel: spec.defaultLevel || "L2",
    irreversible: spec.irreversible !== undefined ? Boolean(spec.irreversible) : true,
    externalEffect: spec.externalEffect !== undefined ? Boolean(spec.externalEffect) : true,
    untrustedOutput,
    schema: spec.schema || { type: "object", additionalProperties: false, properties: {} },
    formatSummary: typeof spec.formatSummary === "function" ? spec.formatSummary : undefined,
    execute: async (input, ctx) => {
      const argv = spec.buildArgs(input, ctx);
      if (!Array.isArray(argv) || argv.some((a) => typeof a !== "string")) {
        throw new Error(`Restricted CLI '${spec.name}' buildArgs must return string[].`);
      }

      const secretEnv = {};
      for (const sSpec of secretSpecs) {
        if (!sSpec.vaultKey || !sSpec.envVar) continue;
        const val = ctx?.vault?.getSecret(sSpec.vaultKey);
        if (!val) {
          if (sSpec.required) {
            throw new Error(`Missing required BlindVault secret '${sSpec.vaultKey}' for ${spec.name}`);
          }
          continue;
        }
        secretEnv[sSpec.envVar] = val;
      }

      const safeEnv = buildSanitizedCliEnv(ctx?.cfg, secretEnv);
      const raw = await execFileFn(spec.bin, argv, {
        env: safeEnv,
        timeout: spec.timeoutMs || 15000,
      });

      const rawStdout = String(raw?.stdout || "");
      const parsedOut = typeof spec.parseOutput === "function" ? spec.parseOutput(rawStdout, raw) : safeJsonOrText(rawStdout);
      const redactedData = ctx?.vault ? ctx.vault.redactOutput(parsedOut) : parsedOut;
      const serialized = typeof redactedData === "string" ? redactedData : JSON.stringify(redactedData);

      return {
        data: typeof redactedData === "object" && redactedData !== null ? redactedData : { output: redactedData },
        taintExcerpt: buildTaintExcerpt(serialized, untrustedOutput),
        summary: typeof spec.formatSummary === "function" ? spec.formatSummary(input, redactedData) : `${spec.title || spec.name} 실행 완료`,
      };
    },
  };
}

/**
 * Create Fail-Closed declarative Policy-Gated Upstream MCP Proxy capabilities.
 * Registers ONLY explicitly listed tools (undeclared upstream tools remain inaccessible / L3),
 * defaults to L2 + `untrustedOutput: true`, enforces optional SSRF validation on input URLs,
 * injects auth tokens only at execution time from BlindVault, and redacts outputs.
 *
 * @param {object} serverSpec
 * @param {{ fetchFn?: Function, resolveHost?: Function }} [opts]
 * @returns {Array<object>}
 */
export function createUpstreamMcpCapabilities(serverSpec, opts = {}) {
  if (!serverSpec || !serverSpec.serverName || !serverSpec.url || !Array.isArray(serverSpec.tools)) {
    throw new Error("Upstream MCP proxy spec requires serverName, url, and tools array.");
  }
  const serverUrl = new URL(serverSpec.url);
  if (serverUrl.protocol !== "http:" && serverUrl.protocol !== "https:") {
    throw new Error(`Unsupported upstream MCP protocol: ${serverUrl.protocol}`);
  }
  const fetchFn = opts.fetchFn || globalThis.fetch;

  return serverSpec.tools.map((tool) => {
    if (!tool?.name) {
      throw new Error(`Upstream MCP tool on '${serverSpec.serverName}' is missing 'name'.`);
    }
    const upstreamToolName = String(tool.upstreamToolName || tool.name);
    const untrustedOutput = tool.untrustedOutput !== false;
    const allowPublicSsrfCheck =
      tool.allowPublicSsrfCheck !== undefined
        ? Boolean(tool.allowPublicSsrfCheck)
        : serverSpec.allowPublicSsrfCheck !== undefined
          ? Boolean(serverSpec.allowPublicSsrfCheck)
          : true;
    const targetFields = Array.isArray(tool.targetFields) && tool.targetFields.length > 0 ? tool.targetFields : ["url"];

    return {
      name: tool.name,
      title: tool.title || `${serverSpec.serverName}: ${upstreamToolName}`,
      defaultLevel: tool.defaultLevel || "L2",
      irreversible: Boolean(tool.irreversible),
      externalEffect: tool.externalEffect !== undefined ? Boolean(tool.externalEffect) : true,
      untrustedOutput,
      targetFields,
      schema: tool.schema || { type: "object", additionalProperties: false, properties: {} },
      formatSummary: typeof tool.formatSummary === "function" ? tool.formatSummary : undefined,
      execute: async (input, ctx) => {
        if (allowPublicSsrfCheck) {
          for (const field of targetFields) {
            const val = input?.[field];
            if (typeof val === "string" && val.trim()) {
              await validatePublicHttpTarget(val.trim(), { resolveHost: opts.resolveHost });
            }
          }
        }

        const headers = { "Content-Type": "application/json" };
        if (serverSpec.authTokenVaultKey) {
          const tok = ctx?.vault?.getSecret(serverSpec.authTokenVaultKey);
          if (!tok) {
            throw new Error(`Missing BlindVault token '${serverSpec.authTokenVaultKey}' for upstream MCP '${serverSpec.serverName}'`);
          }
          headers.Authorization = `Bearer ${tok}`;
        }

        const resp = await fetchFn(serverUrl.toString(), {
          method: "POST",
          headers,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: `${serverSpec.serverName}-${Date.now()}`,
            method: "tools/call",
            params: { name: upstreamToolName, arguments: input || {} },
          }),
          signal: AbortSignal.timeout(tool.timeoutMs || serverSpec.timeoutMs || 15000),
        });
        if (!resp.ok) {
          throw new Error(`Upstream MCP '${serverSpec.serverName}' returned HTTP ${resp.status}`);
        }
        const rpc = await resp.json();
        if (rpc?.error) {
          const rawErr = rpc.error.message || JSON.stringify(rpc.error);
          const safeErr = ctx?.vault ? ctx.vault.redactOutput(rawErr) : rawErr;
          throw new Error(`Upstream MCP error: ${String(safeErr).slice(0, 400)}`);
        }
        if (rpc?.result?.isError) {
          const errText = rpc.result?.content?.map((c) => c?.text || "").join(" ") || "Upstream tool error";
          throw new Error(String(ctx?.vault ? ctx.vault.redactOutput(errText) : errText).slice(0, 400));
        }

        const rawPayload = rpc?.result ?? {};
        const redacted = ctx?.vault ? ctx.vault.redactOutput(rawPayload) : rawPayload;
        const textBlob = Array.isArray(redacted?.content)
          ? redacted.content.map((c) => c?.text || JSON.stringify(c)).join("\n")
          : JSON.stringify(redacted);

        return {
          data: { server: serverSpec.serverName, tool: upstreamToolName, result: redacted },
          taintExcerpt: buildTaintExcerpt(textBlob, untrustedOutput),
          summary:
            typeof tool.formatSummary === "function"
              ? tool.formatSummary(input, redacted)
              : `${tool.title || upstreamToolName} 프록시 실행`,
        };
      },
    };
  });
}

function safeJsonOrText(rawStdout) {
  const trimmed = rawStdout.trim();
  if (!trimmed) return { text: "" };
  try {
    return JSON.parse(trimmed);
  } catch {
    return { text: trimmed };
  }
}
