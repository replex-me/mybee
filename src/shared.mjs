import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/** Control and bidirectional override characters stripped or rejected across policy, risk, GMA, and capabilities. */
export const CTRL_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;
export const CTRL_BIDI_TEST_RE = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;
export const CTRL_BIDI_HEADER_RE = /[\r\n\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/;

export const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

/**
 * Normalize text into a single whitespace-collapsed line free of control/bidi characters.
 * @param {unknown} raw
 * @param {number} [maxLen]
 * @returns {string}
 */
export function sanitizeLine(raw, maxLen = 200) {
  return String(raw || "").replace(CTRL_BIDI_RE, " ").replace(/\s+/g, " ").trim().slice(0, maxLen);
}

/**
 * Unicode-NFKC canonicalization stripping control/bidi characters for taint & allowlist comparison.
 * @param {unknown} raw
 * @returns {string}
 */
export function normalizeKey(raw) {
  return String(raw || "").normalize("NFKC").replace(CTRL_BIDI_RE, "").toLowerCase();
}

/**
 * Return true strictly for loopback hostnames (`127.0.0.1`, `localhost`, `::1`, or `[::1]`).
 * @param {unknown} host
 * @returns {boolean}
 */
export function isLoopbackHost(host) {
  const bare = String(host || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
  return LOOPBACK_HOSTS.has(bare);
}

/**
 * Create an Error annotated with an HTTP status code.
 * @param {number} statusCode
 * @param {string} message
 * @returns {Error & { statusCode: number }}
 */
export function httpError(statusCode, message) {
  const err = new Error(message);
  err.statusCode = statusCode;
  return err;
}

/**
 * Check whether an OS process ID currently exists (`kill(pid, 0)`).
 * @param {unknown} pid
 * @returns {boolean}
 */
export function isPidAlive(pid) {
  const num = Number(pid);
  if (!Number.isInteger(num) || num <= 0) return false;
  try {
    process.kill(num, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

/**
 * Safely parse JSON returning `fallback` on empty input or syntax error.
 * @template T
 * @param {unknown} raw
 * @param {T} [fallback]
 * @returns {any | T}
 */
export function safeParseJson(raw, fallback = null) {
  if (raw === null || raw === undefined || raw === "") return fallback;
  try {
    return JSON.parse(String(raw));
  } catch {
    return fallback;
  }
}

/**
 * Extract trimmed Bearer token from an Authorization header value, or null.
 * @param {unknown} authHeader
 * @returns {string | null}
 */
export function extractBearerToken(authHeader) {
  const header = String(authHeader || "");
  if (!header.startsWith("Bearer ")) return null;
  const tok = header.slice(7).trim();
  return tok || null;
}

/**
 * Resolve first executable binary path across explicit candidate paths followed by PATH lookup.
 * @param {string | string[]} names
 * @param {string[]} [extraPaths]
 * @returns {string | null}
 */
export function resolveBinary(names, extraPaths = []) {
  const list = Array.isArray(names) ? names : [names];
  const pathDirs = (process.env.PATH || "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    .split(":")
    .filter(Boolean);
  for (const name of list) {
    if (!name) continue;
    const candidates = [...extraPaths, ...pathDirs.map((d) => path.join(d, name))];
    for (const candidate of candidates) {
      try {
        if (candidate && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          fs.accessSync(candidate, fs.constants.X_OK);
          return candidate;
        }
      } catch {
        // continue checking remaining candidates
      }
    }
  }
  return null;
}

function decodeBoundedUtf8(chunks, totalBytes, maxBytes) {
  const buf = Buffer.concat(chunks);
  if (totalBytes <= maxBytes || buf.length === 0) return buf.toString("utf8");
  let end = buf.length;
  // Walk back at most 3 continuation bytes to strip any truncated trailing multi-byte sequence.
  let idx = end - 1;
  while (idx > 0 && end - idx <= 3 && (buf[idx] & 0xc0) === 0x80) {
    idx -= 1;
  }
  const lead = buf[idx];
  if ((lead & 0x80) !== 0) {
    let expected = 1;
    if ((lead & 0xe0) === 0xc0) expected = 2;
    else if ((lead & 0xf0) === 0xe0) expected = 3;
    else if ((lead & 0xf8) === 0xf0) expected = 4;
    if (end - idx < expected) end = idx;
  }
  return buf.subarray(0, end).toString("utf8");
}

/**
 * Spawn an isolated child process (`shell: false`, new process group) with bounded stdout/stderr
 * capture, AbortSignal cancellation, timeout SIGKILL cleanup, and optional external abort hook.
 *
 * @param {object} params
 * @param {string} params.bin
 * @param {string[]} params.args
 * @param {string} [params.cwd]
 * @param {Record<string, string>} params.env
 * @param {string} [params.stdinText]
 * @param {number} params.timeoutMs
 * @param {AbortSignal | null} [params.signal]
 * @param {number} [params.maxBytes]
 * @param {string} [params.label]
 * @param {number} [params.errorSnippetMax]
 * @param {Function} [params.spawnFn]
 * @param {(abortFn: Function | null) => void} [params.onAbortRegister]
 * @param {string} [params.preAbortMessage]
 * @param {string} [params.cancelMessage]
 * @param {string} [params.timeoutMessage]
 * @returns {Promise<{ stdout: string, stderr: string }>}
 */
export function spawnBoundedSubprocess({
  bin,
  args,
  cwd,
  env,
  stdinText = undefined,
  timeoutMs,
  signal = null,
  maxBytes = 2 * 1024 * 1024,
  label = "Subprocess",
  errorSnippetMax = 300,
  spawnFn = spawn,
  onAbortRegister = null,
  preAbortMessage = `${label} aborted before start.`,
  cancelMessage = `${label} cancelled by kill switch.`,
  timeoutMessage = `${label} timed out after ${timeoutMs}ms.`,
}) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error(preAbortMessage));
      return;
    }

    const useStdinPipe = stdinText !== undefined;
    const spawnOpts = {
      env,
      detached: true,
      stdio: [useStdinPipe ? "pipe" : "ignore", "pipe", "pipe"],
    };
    if (cwd) spawnOpts.cwd = cwd;

    const child = spawnFn(bin, args, spawnOpts);
    const safeTimeoutMs = Number.isFinite(Number(timeoutMs)) && Number(timeoutMs) > 0 ? Number(timeoutMs) : 30_000;
    let outBytes = 0;
    let errBytes = 0;
    const outChunks = [];
    const errChunks = [];
    let settled = false;
    let timer = null;

    const killGroup = () => {
      if (child?.pid) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            // already dead
          }
        }
      }
    };

    const finish = (err, stdout = "", stderr = "") => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (onAbortRegister) onAbortRegister(null);
      if (err) reject(err);
      else resolve({ stdout, stderr });
    };

    const onAbort = () => {
      killGroup();
      finish(new Error(cancelMessage));
    };
    if (onAbortRegister) onAbortRegister(onAbort);
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    timer = setTimeout(() => {
      killGroup();
      finish(new Error(timeoutMessage));
    }, safeTimeoutMs);
    if (typeof timer.unref === "function") timer.unref();

    const pushBounded = (chunk, chunks, currentBytes) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      if (currentBytes < maxBytes) {
        const remaining = maxBytes - currentBytes;
        chunks.push(buf.length <= remaining ? buf : buf.subarray(0, remaining));
      }
      return currentBytes + buf.length;
    };

    child.stdout?.on("data", (c) => {
      outBytes = pushBounded(c, outChunks, outBytes);
    });
    child.stderr?.on("data", (c) => {
      errBytes = pushBounded(c, errChunks, errBytes);
    });
    child.on("error", (err) => finish(err));
    child.on("close", (code, sig) => {
      const stdout = decodeBoundedUtf8(outChunks, outBytes, maxBytes);
      const stderr = decodeBoundedUtf8(errChunks, errBytes, maxBytes);
      if (code === 0) {
        finish(null, stdout, stderr);
      } else {
        const msg = `${label} exited (${sig || code}) ${(stderr || stdout || "").slice(0, errorSnippetMax)}`.trim();
        finish(new Error(msg));
      }
    });

    if (useStdinPipe && child.stdin) {
      child.stdin.on("error", () => {});
      if (stdinText) {
        child.stdin.write(stdinText);
      }
      child.stdin.end();
    }
  });
}

export const SUPPORTED_MCP_VERSIONS = ["2025-06-18", "2025-03-26"];

/**
 * Check whether an incoming HTTP JSON-RPC payload is a 2025-03-26 batch array.
 * @param {unknown} payload
 * @returns {boolean}
 */
export function isJsonRpcBatch(payload) {
  return Array.isArray(payload);
}

/**
 * Validate a JSON-RPC 2.0 request object and handle standard MCP lifecycle methods
 * (`initialize`, `notifications/initialized`, `ping`, and notification suppression).
 *
 * @param {unknown} rpc
 * @param {{ name: string, version: string }} serverInfo
 * @returns {{ handled: true, response: object | null } | { handled: false, id: unknown, method: string, params: object }}
 */
export function dispatchMcpCommon(rpc, serverInfo) {
  if (Array.isArray(rpc)) {
    return {
      handled: true,
      response: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch requests must use batch dispatcher." } },
    };
  }
  if (!rpc || typeof rpc !== "object") {
    return {
      handled: true,
      response: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request." } },
    };
  }
  const hasId = Object.hasOwn(rpc, "id") && rpc.id !== undefined;
  const hasMethod = typeof rpc.method === "string" && rpc.method.length > 0;
  const isClientResponse = hasId && !hasMethod && (Object.hasOwn(rpc, "result") || Object.hasOwn(rpc, "error"));
  if (isClientResponse) {
    return { handled: true, response: null };
  }
  const { id = null, method, params = {} } = rpc;
  if (!hasMethod) {
    return {
      handled: true,
      response: { jsonrpc: "2.0", id: hasId ? id : null, error: { code: -32600, message: "Invalid JSON-RPC request: method is required." } },
    };
  }
  const isNotification = !hasId;
  if (method === "initialize") {
    if (isNotification) {
      return {
        handled: true,
        response: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "initialize requires a JSON-RPC id." } },
      };
    }
    const requested = typeof params?.protocolVersion === "string" ? params.protocolVersion.trim() : "";
    const negotiated = requested
      ? SUPPORTED_MCP_VERSIONS.includes(requested)
        ? requested
        : "2025-03-26"
      : "2025-03-26";
    return {
      handled: true,
      response: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: negotiated,
          capabilities: { tools: {} },
          serverInfo,
        },
      },
    };
  }
  if (method === "notifications/initialized" || method === "ping") {
    return { handled: true, response: isNotification ? null : { jsonrpc: "2.0", id, result: {} } };
  }
  if (isNotification) {
    return { handled: true, response: null };
  }
  return { handled: false, id, method, params: params && typeof params === "object" ? params : {} };
}

/**
 * Dispatch either a single JSON-RPC object or a 2025-03-26 JSON-RPC batch array to a single-request handler.
 * Empty batches, batches containing `initialize`, or batches sent under `2025-06-18` fail with -32600.
 *
 * @param {unknown} payload
 * @param {(rpc: object) => Promise<object | null>} singleHandler
 * @param {{ protocolVersion?: string }} [opts]
 * @returns {Promise<object | object[] | null>}
 */
export async function dispatchJsonRpcWithBatch(payload, singleHandler, opts = {}) {
  if (!Array.isArray(payload)) {
    return singleHandler(payload);
  }
  if (opts?.protocolVersion === "2025-06-18") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "JSON-RPC batching is not supported in MCP 2025-06-18." } };
  }
  if (payload.length === 0) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty batch request." } };
  }
  if (payload.length > 20) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch request exceeds limit (20)." } };
  }
  if (payload.some((item) => item && typeof item === "object" && item.method === "initialize")) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "initialize cannot be batched." } };
  }
  const results = [];
  for (const item of payload) {
    const out = await singleHandler(item);
    if (out !== null && out !== undefined) results.push(out);
  }
  return results.length > 0 ? results : null;
}

/**
 * Normalize an Ollama model identifier and reject cloud tags/variants (including spaces before/after ':' or '@').
 * @param {string} rawModel
 * @returns {{ model: string, isCloud: boolean }}
 */
export function resolveAndValidateLocalOllamaModel(rawModel) {
  const model = String(rawModel || "").trim() || "llama3.2";
  const hasWhitespace = /\s/.test(model);
  const compact = model.replace(/\s+/g, "");
  const withoutDigest = compact.split("@")[0];
  const lastColon = withoutDigest.lastIndexOf(":");
  const namePart = lastColon !== -1 ? withoutDigest.slice(0, lastColon) : withoutDigest;
  const tagPart = lastColon !== -1 ? withoutDigest.slice(lastColon + 1) : "";
  const isCloud =
    hasWhitespace ||
    /^cloud$/i.test(tagPart) ||
    /-cloud$/i.test(tagPart) ||
    /:cloud(?:$|[-@])/i.test(compact) ||
    /(?:^|\/)(?:[^/]*-)?cloud$/i.test(namePart);
  return { model, isCloud };
}
