import { execFile } from "node:child_process";
import crypto from "node:crypto";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";
import { validatePublicHttpTarget } from "./web-watch.mjs";

const MAX_TAINT_CHARS = 16384;
const MAX_UPSTREAM_MCP_BYTES = 512 * 1024;

function hasRpcError(obj) {
  return Boolean(obj && typeof obj === "object" && !Array.isArray(obj) && obj.error);
}

function findRpcErrorInParsed(parsed) {
  if (Array.isArray(parsed)) {
    for (const item of parsed) {
      if (hasRpcError(item)) return item.error;
    }
    return null;
  }
  return hasRpcError(parsed) ? parsed.error : null;
}

function hasRpcPayload(obj) {
  return Object.hasOwn(obj, "result") || hasRpcError(obj);
}

function isMatchingRpcItem(item, expectedId) {
  if (!item || typeof item !== "object" || Array.isArray(item)) return false;
  if (!hasRpcPayload(item)) return false;
  if (expectedId !== null && item.id !== expectedId) return false;
  return true;
}

function splitSseBlocks(buf, flush = false) {
  let hold = "";
  let working = buf;
  if (!flush && working.endsWith("\r") && !working.endsWith("\r\r")) {
    hold = "\r";
    working = working.slice(0, -1);
  }
  const normalized = working.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const parts = normalized.split("\n\n");
  if (flush) {
    return { blocks: parts, rest: "" };
  }
  const last = parts.pop() || "";
  return { blocks: parts, rest: last + hold };
}

function isSharedArrayBuffer(value) {
  return typeof SharedArrayBuffer !== "undefined" && value instanceof SharedArrayBuffer;
}

function chunkByteLength(value) {
  if (typeof value === "string") return Buffer.byteLength(value, "utf8");
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer || isSharedArrayBuffer(value)) return value.byteLength;
  if (Array.isArray(value)) return value.length;
  throw new Error("Unsupported upstream MCP stream chunk type.");
}

function toChunkBuffer(value) {
  if (Buffer.isBuffer(value)) return value;
  if (ArrayBuffer.isView(value)) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer || isSharedArrayBuffer(value)) return Buffer.from(value);
  if (typeof value === "string") return Buffer.from(value, "utf8");
  if (Array.isArray(value)) return Buffer.from(value);
  throw new Error("Unsupported upstream MCP stream chunk type.");
}

async function settleWithTimeout(promise, ms = 25) {
  let timer;
  try {
    await Promise.race([
      Promise.resolve(promise).catch(() => {}),
      new Promise((resolve) => {
        timer = setTimeout(resolve, ms);
        timer.unref?.();
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

async function* iterateBodyChunks(body, maxBytes = MAX_UPSTREAM_MCP_BYTES) {
  let total = 0;
  if (typeof body?.getReader === "function") {
    const reader = body.getReader();
    let aborted = true;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) {
          aborted = false;
          break;
        }
        total += chunkByteLength(value);
        if (total > maxBytes) {
          throw new Error("Upstream MCP response exceeded 512KB limit.");
        }
        yield toChunkBuffer(value);
      }
    } finally {
      if (aborted) {
        await settleWithTimeout(reader.cancel());
      }
      try {
        reader.releaseLock?.();
      } catch {
        // ignore release errors
      }
    }
    return;
  }
  if (typeof body?.[Symbol.asyncIterator] === "function") {
    let aborted = true;
    const iter = body[Symbol.asyncIterator]();
    try {
      while (true) {
        const { value, done } = await iter.next();
        if (done) {
          aborted = false;
          break;
        }
        total += chunkByteLength(value);
        if (total > maxBytes) {
          throw new Error("Upstream MCP response exceeded 512KB limit.");
        }
        yield toChunkBuffer(value);
      }
    } finally {
      if (aborted) {
        try {
          body.destroy?.();
        } catch {
          // ignore destroy errors
        }
        await settleWithTimeout(iter.return?.());
      }
    }
  }
}

function isStreamableBody(body) {
  return Boolean(body && (typeof body.getReader === "function" || typeof body[Symbol.asyncIterator] === "function"));
}

function matchSseJsonRpcFrame(block, expectedId) {
  const dataLines = [];
  for (const line of block.split(/\r\n|\r|\n/)) {
    if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
  }
  if (dataLines.length === 0) return null;
  const joined = dataLines.join("\n").trim();
  if (!joined || joined === "[DONE]") return null;
  let parsed;
  try {
    parsed = JSON.parse(joined);
  } catch {
    return null;
  }
  if (Array.isArray(parsed)) {
    return parsed.find((item) => isMatchingRpcItem(item, expectedId)) || null;
  }
  return isMatchingRpcItem(parsed, expectedId) ? parsed : null;
}

function validateJsonRpcObject(parsed, expectedId) {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Upstream MCP returned invalid JSON-RPC payload.");
  }
  if (!hasRpcPayload(parsed)) {
    throw new Error("Upstream MCP returned JSON without result or error.");
  }
  if (expectedId !== null) {
    if (Object.hasOwn(parsed, "result") && !hasRpcError(parsed) && parsed.id !== expectedId) {
      throw new Error("Upstream MCP JSON-RPC response id mismatch.");
    }
    if (Object.hasOwn(parsed, "id") && parsed.id !== null && parsed.id !== expectedId) {
      throw new Error("Upstream MCP JSON-RPC response id mismatch.");
    }
  }
  return parsed;
}

async function readBoundedBodyText(resp, maxBytes = MAX_UPSTREAM_MCP_BYTES) {
  if (!resp.body && typeof resp.text !== "function" && typeof resp.json === "function") {
    const obj = await resp.json();
    const serialized = JSON.stringify(obj ?? null);
    if (Buffer.byteLength(serialized, "utf8") > maxBytes) {
      throw new Error("Upstream MCP response exceeded 512KB limit.");
    }
    return serialized;
  }
  if (!isStreamableBody(resp.body)) {
    const raw = typeof resp.text === "function" ? await resp.text() : "";
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw new Error("Upstream MCP response exceeded 512KB limit.");
    }
    return raw;
  }
  const chunks = [];
  for await (const buf of iterateBodyChunks(resp.body, maxBytes)) {
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function readBoundedMcpResponse(resp, expectedId = null, maxBytes = MAX_UPSTREAM_MCP_BYTES) {
  const contentType = String(resp.headers?.get?.("content-type") || "").toLowerCase();
  const headerSse = contentType.includes("text/event-stream");

  if (!resp.body && typeof resp.text !== "function" && typeof resp.json === "function") {
    return validateJsonRpcObject(await resp.json(), expectedId);
  }

  if (!isStreamableBody(resp.body)) {
    const raw = await resp.text();
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      throw new Error("Upstream MCP response exceeded 512KB limit.");
    }
    const trimmed = raw.trim();
    if (headerSse || /^(event|data):/m.test(trimmed)) {
      const { blocks } = splitSseBlocks(trimmed, true);
      for (const block of blocks) {
        const hit = matchSseJsonRpcFrame(block, expectedId);
        if (hit) return hit;
      }
      throw new Error("Upstream MCP SSE stream ended without a matching JSON-RPC result or error.");
    }
    return validateJsonRpcObject(JSON.parse(trimmed), expectedId);
  }

  const decoder = new TextDecoder("utf-8");
  const rawChunks = [];
  let sseText = "";
  let looksSse = headerSse;

  for await (const buf of iterateBodyChunks(resp.body, maxBytes)) {
    rawChunks.push(buf);
    const chunkStr = decoder.decode(buf, { stream: true });
    sseText += chunkStr;
    if (!looksSse && /^(event|data):/m.test(sseText.trimStart())) {
      looksSse = true;
    }
    if (looksSse) {
      const { blocks, rest } = splitSseBlocks(sseText, false);
      sseText = rest;
      for (const block of blocks) {
        const hit = matchSseJsonRpcFrame(block, expectedId);
        if (hit) {
          return hit;
        }
      }
    }
  }

  sseText += decoder.decode();
  if (looksSse) {
    const { blocks } = splitSseBlocks(sseText, true);
    for (const block of blocks) {
      const hit = matchSseJsonRpcFrame(block, expectedId);
      if (hit) return hit;
    }
    throw new Error("Upstream MCP SSE stream ended without a matching JSON-RPC result or error.");
  }

  const fullText = Buffer.concat(rawChunks).toString("utf8").trim();
  if (!fullText) {
    throw new Error("Upstream MCP returned empty response body without JSON-RPC result.");
  }
  return validateJsonRpcObject(JSON.parse(fullText), expectedId);
}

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
    externalBotAllowed: Boolean(spec.externalBotAllowed),
    connectorSha256: String(spec.connectorSha256 || ""),
    schema: spec.schema || { type: "object", additionalProperties: false, properties: {} },
    formatSummary: typeof spec.formatSummary === "function" ? spec.formatSummary : undefined,
    execute: async (input, ctx) => {
      const execBin = typeof spec.validateBin === "function" ? spec.validateBin() : spec.bin;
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
      const raw = await execFileFn(execBin, argv, {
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
  let cachedSessionId = "";
  let negotiatedProtocolVersion = "";
  let sessionInitialized = false;
  let initPromise = null;

  async function ensureMcpSession(baseHeaders, timeoutMs) {
    if (sessionInitialized) return;
    if (initPromise) return initPromise;
    initPromise = (async () => {
      const initId = `init-${crypto.randomUUID()}`;
      const initResp = await fetchFn(serverUrl.toString(), {
        method: "POST",
        redirect: "manual",
        headers: {
          ...baseHeaders,
          Accept: "application/json, text/event-stream",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: initId,
          method: "initialize",
          params: {
            protocolVersion: "2025-06-18",
            capabilities: {},
            clientInfo: { name: "mybee-upstream-proxy", version: "0.3.0" },
          },
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (initResp.status >= 300 && initResp.status < 400) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' redirect refused (${initResp.status})`);
      }
      if (!initResp.ok) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' initialize failed with HTTP ${initResp.status}`);
      }
      const nextSid = initResp.headers?.get?.("mcp-session-id") || "";
      const initRpc = await readBoundedMcpResponse(initResp, initId);
      if (hasRpcError(initRpc)) {
        throw new Error(`Upstream MCP initialize error: ${initRpc.error.message || "unknown"}`);
      }
      if (!Object.hasOwn(initRpc, "result") || initRpc.id !== initId) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' initialize returned response without matching result.`);
      }
      const serverProto = String(initRpc?.result?.protocolVersion || "").trim();
      if (!serverProto) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' initialize response missing protocolVersion.`);
      }
      if (serverProto !== "2025-06-18" && serverProto !== "2025-03-26" && serverProto !== "2024-11-05") {
        throw new Error(`Upstream MCP returned unsupported protocolVersion '${serverProto}'`);
      }
      const protoForHeaders = serverProto;

      const notifHeaders = {
        ...baseHeaders,
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": protoForHeaders,
      };
      if (nextSid) notifHeaders["Mcp-Session-Id"] = nextSid;
      const notifResp = await fetchFn(serverUrl.toString(), {
        method: "POST",
        redirect: "manual",
        headers: notifHeaders,
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        signal: AbortSignal.timeout(Math.min(5000, timeoutMs)),
      });
      if (notifResp.status >= 300 && notifResp.status < 400) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' notifications/initialized redirect refused (${notifResp.status})`);
      }
      if (!notifResp.ok && notifResp.status !== 202 && notifResp.status !== 204) {
        throw new Error(`Upstream MCP '${serverSpec.serverName}' notifications/initialized failed with HTTP ${notifResp.status}`);
      }
      if (notifResp.status !== 204) {
        const rawNotifText = await readBoundedBodyText(notifResp);
        const notifText = rawNotifText.trim();
        if (notifText) {
          let notifErr = null;
          let parsedWhole = false;
          try {
            const parsedNotif = JSON.parse(notifText);
            parsedWhole = true;
            notifErr = findRpcErrorInParsed(parsedNotif);
          } catch {
            // Inspect every SSE frame in full without early break
          }
          if (!parsedWhole) {
            const { blocks } = splitSseBlocks(notifText, true);
            for (const block of blocks) {
              const dataLines = block
                .split(/\r\n|\r|\n/)
                .filter((l) => l.startsWith("data:"))
                .map((l) => l.slice(5).trimStart());
              if (dataLines.length === 0) continue;
              const joined = dataLines.join("\n").trim();
              if (!joined || joined === "[DONE]") continue;
              try {
                const errInFrame = findRpcErrorInParsed(JSON.parse(joined));
                if (errInFrame) {
                  notifErr = errInFrame;
                  break;
                }
              } catch {
                // ignore partial/non-JSON frame
              }
            }
          }
          if (notifErr) {
            throw new Error(
              `Upstream MCP '${serverSpec.serverName}' notifications/initialized error: ${notifErr.message || "rejected"}`,
            );
          }
        }
        if (notifResp.status === 202 && rawNotifText.length > 0) {
          throw new Error(
            `Upstream MCP '${serverSpec.serverName}' notifications/initialized returned unexpected non-empty 202 body.`,
          );
        }
      }
      if (nextSid) cachedSessionId = nextSid;
      negotiatedProtocolVersion = protoForHeaders;
      sessionInitialized = true;
    })().finally(() => {
      initPromise = null;
    });
    return initPromise;
  }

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
      externalBotAllowed: Boolean(tool.externalBotAllowed),
      connectorSha256: String(tool.connectorSha256 || serverSpec.connectorSha256 || ""),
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

        const headers = {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
        };
        if (serverSpec.authTokenVaultKey) {
          const tok = ctx?.vault?.getSecret(serverSpec.authTokenVaultKey);
          if (!tok) {
            throw new Error(`Missing BlindVault token '${serverSpec.authTokenVaultKey}' for upstream MCP '${serverSpec.serverName}'`);
          }
          headers.Authorization = `Bearer ${tok}`;
        }

        const timeoutMs = tool.timeoutMs || serverSpec.timeoutMs || 15000;
        if (serverSpec.initializeSession) {
          await ensureMcpSession(headers, timeoutMs);
        }

        const callId = `${serverSpec.serverName}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
        const sendCall = async () => {
          const usedSid = cachedSessionId;
          const callHeaders = { ...headers };
          if (usedSid) callHeaders["Mcp-Session-Id"] = usedSid;
          if (negotiatedProtocolVersion) callHeaders["MCP-Protocol-Version"] = negotiatedProtocolVersion;
          const resp = await fetchFn(serverUrl.toString(), {
            method: "POST",
            redirect: "manual",
            headers: callHeaders,
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: callId,
              method: "tools/call",
              params: { name: upstreamToolName, arguments: input || {} },
            }),
            signal: AbortSignal.timeout(timeoutMs),
          });
          return { resp, usedSid };
        };

        let { resp, usedSid } = await sendCall();
        if (resp.status >= 300 && resp.status < 400) {
          throw new Error(`Upstream MCP '${serverSpec.serverName}' returned redirect HTTP ${resp.status}`);
        }
        if ((resp.status === 400 || resp.status === 404) && !serverSpec.skipAutoInit) {
          if (cachedSessionId === usedSid) {
            sessionInitialized = false;
            cachedSessionId = "";
            negotiatedProtocolVersion = "";
          }
          await ensureMcpSession(headers, timeoutMs);
          ({ resp, usedSid } = await sendCall());
          if (resp.status >= 300 && resp.status < 400) {
            throw new Error(`Upstream MCP '${serverSpec.serverName}' returned redirect HTTP ${resp.status}`);
          }
        }
        if (!resp.ok) {
          throw new Error(`Upstream MCP '${serverSpec.serverName}' returned HTTP ${resp.status}`);
        }
        const rpc = await readBoundedMcpResponse(resp, callId);
        if (hasRpcError(rpc)) {
          const rawErr = rpc.error.message || JSON.stringify(rpc.error);
          const safeErr = ctx?.vault ? ctx.vault.redactOutput(rawErr) : rawErr;
          throw new Error(`Upstream MCP error: ${String(safeErr).slice(0, 400)}`);
        }
        if (!Object.hasOwn(rpc, "result") || rpc.id !== callId) {
          throw new Error(`Upstream MCP '${serverSpec.serverName}' returned response without matching result.`);
        }
        const nextSid = resp.headers?.get?.("mcp-session-id");
        if (nextSid && cachedSessionId === usedSid) cachedSessionId = nextSid;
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
