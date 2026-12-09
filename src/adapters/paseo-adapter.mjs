import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";

const PASEO_CACHE_TTL_MS = 30_000;
const _paseoDetectCache = new Map();

/**
 * Explicit allowlist of Paseo providers that support read-only plan mode.
 * Codex/Pi do not support `--mode plan`, so they are fail-closed rejected on Paseo.
 */
export const PASEO_READONLY_MODES = Object.freeze({
  claude: "plan",
});

/**
 * Clear cached Paseo CLI detection entries (primarily for tests).
 */
export function clearPaseoDetectCache() {
  _paseoDetectCache.clear();
}

/**
 * Resolve installed Paseo CLI binary without ever reading Paseo private credential/keypair files.
 * @param {object} [cfg]
 * @returns {string | null}
 */
export function resolvePaseoBin(cfg = {}) {
  const configured = cfg?.paseo?.binPath ? String(cfg.paseo.binPath).trim() : "";
  const pathDirs = (process.env.PATH || "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    .split(":")
    .filter(Boolean)
    .map((d) => path.join(d, "paseo"));

  const candidates = [
    ...(configured ? [configured] : []),
    "/Applications/Paseo.app/Contents/Resources/bin/paseo",
    "/opt/homebrew/bin/paseo",
    "/usr/local/bin/paseo",
    ...pathDirs,
  ];

  for (const cand of candidates) {
    try {
      if (cand && fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        fs.accessSync(cand, fs.constants.X_OK);
        return cand;
      }
    } catch {
      // continue checking remaining candidates
    }
  }
  return null;
}

function buildStatusArgs(cfg) {
  const args = ["status", "--json"];
  if (cfg?.paseo?.host) args.push("--host", String(cfg.paseo.host));
  if (cfg?.paseo?.home) args.push("--home", String(cfg.paseo.home));
  return args;
}

function buildStatusResult(binPath, rawStdout, err = null) {
  if (!binPath) {
    return {
      id: "paseo",
      available: false,
      daemonRunning: false,
      daemonVersion: null,
      listen: null,
      serverId: null,
      providers: [],
      binPath: null,
      hint: "Paseo CLI 미설치",
    };
  }
  const parsed = safeJsonParse(rawStdout);
  if (!parsed || typeof parsed !== "object") {
    return {
      id: "paseo",
      available: true,
      daemonRunning: false,
      daemonVersion: null,
      listen: null,
      serverId: null,
      providers: [],
      binPath,
      hint: err ? `Paseo 데몬 응답 없음 (${String(err.message || err).slice(0, 120)})` : "Paseo 데몬 상태 파싱 불가",
    };
  }
  const daemonRunning = parsed.localDaemon === "running" || parsed.connectedDaemon === "reachable";
  const providers = Array.isArray(parsed.providers)
    ? parsed.providers.map((p) => ({
        provider: String(p?.provider || ""),
        available: Boolean(p?.available),
        error: p?.error || null,
      }))
    : [];
  return {
    id: "paseo",
    available: true,
    daemonRunning,
    daemonVersion: parsed.daemonVersion || null,
    listen: parsed.listen || null,
    serverId: parsed.serverId || null,
    providers,
    binPath,
    hint: daemonRunning
      ? `Paseo v${parsed.daemonVersion || "?"} (${parsed.listen || "connected"} · 읽기·계획 전용)`
      : "Paseo 데몬 중지됨 (paseo start 필요)",
  };
}

function paseoCacheKey(cfg) {
  return `${cfg?.paseo?.binPath || ""}|${cfg?.paseo?.host || ""}|${cfg?.paseo?.home || ""}`;
}

/**
 * Synchronously detect Paseo CLI & daemon state (cached 30s) for `doctor`.
 * @param {object} [cfg]
 * @returns {object}
 */
export function detectPaseo(cfg = {}) {
  const key = paseoCacheKey(cfg);
  const cached = _paseoDetectCache.get(key);
  if (cached && Date.now() - cached.ts < PASEO_CACHE_TTL_MS) {
    return cached.value;
  }
  const binPath = resolvePaseoBin(cfg);
  let out = "";
  let runErr = null;
  if (binPath) {
    try {
      out = execFileSync(binPath, buildStatusArgs(cfg), {
        encoding: "utf8",
        timeout: 2000,
        env: buildSanitizedCliEnv(cfg),
      });
    } catch (err) {
      runErr = err;
      out = String(err?.stdout || "");
    }
  }
  const value = buildStatusResult(binPath, out, runErr);
  _paseoDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

/**
 * Asynchronously detect Paseo CLI & daemon state (cached 30s) for HTTP API & Scheduler.
 * @param {object} [cfg]
 * @returns {Promise<object>}
 */
export async function detectPaseoAsync(cfg = {}) {
  const key = paseoCacheKey(cfg);
  const cached = _paseoDetectCache.get(key);
  if (cached && Date.now() - cached.ts < PASEO_CACHE_TTL_MS) {
    return cached.value;
  }
  const binPath = resolvePaseoBin(cfg);
  let value;
  if (!binPath) {
    value = buildStatusResult(null, "");
  } else {
    value = await new Promise((resolve) => {
      execFile(
        binPath,
        buildStatusArgs(cfg),
        { encoding: "utf8", timeout: 2000, env: buildSanitizedCliEnv(cfg) },
        (err, stdout) => {
          resolve(buildStatusResult(binPath, stdout || "", err));
        },
      );
    });
  }
  _paseoDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

function buildConnArgs(cfg, hostOverride = "", homeOverride = "") {
  const args = [];
  const host = hostOverride || cfg?.paseo?.host || "";
  const home = homeOverride || cfg?.paseo?.home || "";
  if (host) args.push("--host", String(host));
  if (home) args.push("--home", String(home));
  return args;
}

/**
 * Build interactive read-only Paseo runtime adapter.
 * Uses `run --no-wait --json --mode plan --label kernel-run=<id>` -> `wait --timeout` lifecycle,
 * guarantees `paseo stop` (with label-lookup fallback) on cancel/timeout/failure,
 * never executes external mutations or passes run/operator tokens in CLI argv.
 *
 * @param {{ execFn?: Function, spawnFn?: Function }} [opts]
 */
export function createPaseoAdapter(opts = {}) {
  const execFn = opts.execFn || null;
  const spawnFn = opts.spawnFn || null;
  /** @type {Map<string, Set<{ agentId: string | null, runLabel: string, title: string, binPath: string, host: string, home: string, cfg: object, cancelled: boolean, stoppedIds: Set<string>, stopByLabelPromise: Promise<Array<string>> | null }>>} */
  const activeAgents = new Map();
  /** @type {Map<string, Set<Function>>} */
  const activeAborters = new Map();

  function trackRun(botId, rec, aborter) {
    if (!activeAgents.has(botId)) activeAgents.set(botId, new Set());
    activeAgents.get(botId).add(rec);
    if (aborter) {
      if (!activeAborters.has(botId)) activeAborters.set(botId, new Set());
      activeAborters.get(botId).add(aborter);
    }
    return () => {
      activeAgents.get(botId)?.delete(rec);
      if (aborter) activeAborters.get(botId)?.delete(aborter);
    };
  }

  async function runSubprocess(binPath, args, { env, timeoutMs = 15000, signal = null } = {}) {
    if (execFn) {
      const res = await execFn(binPath, args, { env, timeout: timeoutMs, signal });
      return { stdout: String(res?.stdout || ""), stderr: String(res?.stderr || "") };
    }
    const runner = spawnFn || spawn;
    return await new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new Error("Paseo subprocess aborted before start."));
        return;
      }
      const child = runner(binPath, args, {
        env,
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      const outChunks = [];
      const errChunks = [];
      let settled = false;

      const killProc = () => {
        if (child?.pid) {
          try {
            process.kill(-child.pid, "SIGKILL");
          } catch {
            try {
              child.kill("SIGKILL");
            } catch {
              /* ignore */
            }
          }
        }
      };
      const finish = (err, stdout = "", stderr = "") => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (signal) signal.removeEventListener("abort", onAbort);
        if (err) reject(err);
        else resolve({ stdout, stderr });
      };
      const onAbort = () => {
        killProc();
        finish(new Error("Paseo turn cancelled by kill switch."));
      };
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      const timer = setTimeout(() => {
        killProc();
        finish(new Error(`Paseo subprocess timed out after ${timeoutMs}ms.`));
      }, timeoutMs);

      child.stdout?.on("data", (chunk) => outChunks.push(Buffer.from(chunk)));
      child.stderr?.on("data", (chunk) => errChunks.push(Buffer.from(chunk)));
      child.on("error", (err) => finish(err));
      child.on("close", (code, sig) => {
        const o = Buffer.concat(outChunks).toString("utf8");
        const e = Buffer.concat(errChunks).toString("utf8");
        if (code === 0) finish(null, o, e);
        else finish(new Error(`Paseo exited (${sig || code}) ${(e || o).slice(0, 300)}`.trim()));
      });
    });
  }

  async function stopTrackedOrByLabel(rec, effectiveCfg = null) {
    if (!rec) return [];
    const cfgToUse = effectiveCfg || rec.cfg || {};
    const safeEnv = buildSanitizedCliEnv(cfgToUse);
    const connArgs = buildConnArgs(cfgToUse, rec.host, rec.home);

    const stopOne = async (id) => {
      if (!id || rec.stoppedIds.has(id)) return false;
      rec.stoppedIds.add(id);
      await runSubprocess(rec.binPath, ["stop", id, ...connArgs], { env: safeEnv, timeoutMs: 5000 });
      return true;
    };

    if (rec.agentId) {
      return (await stopOne(rec.agentId)) ? [rec.agentId] : [];
    }
    if (!rec.runLabel) return [];
    if (rec.stopByLabelPromise) return rec.stopByLabelPromise;

    rec.stopByLabelPromise = (async () => {
      const stopped = [];
      try {
        const lsRes = await runSubprocess(
          rec.binPath,
          ["ls", "--global", "--label", rec.runLabel, "--json", ...connArgs],
          { env: safeEnv, timeoutMs: 5000 },
        );
        for (const id of extractAgentIds(lsRes.stdout)) {
          if (!rec.agentId) rec.agentId = id;
          try {
            if (await stopOne(id)) stopped.push(id);
          } catch {
            // continue stopping any other matched agent IDs
          }
        }
      } catch {
        // best-effort fallback lookup
      }
      return stopped;
    })();
    return rec.stopByLabelPromise;
  }

  async function cancelBotRuns(botId, cfg = {}) {
    const entries = [...(activeAgents.get(botId) || [])];
    for (const rec of entries) rec.cancelled = true;
    const aborters = [...(activeAborters.get(botId) || [])];
    for (const abortFn of aborters) {
      try {
        abortFn();
      } catch {
        /* ignore */
      }
    }
    const stopped = [];
    for (const rec of entries) {
      try {
        const ids = await stopTrackedOrByLabel(rec, cfg || rec.cfg);
        stopped.push(...ids);
      } catch {
        // best-effort stop cascade
      }
    }
    activeAgents.delete(botId);
    activeAborters.delete(botId);
    return stopped;
  }

  async function cancelAllRuns(cfg = {}) {
    const botIds = new Set([...activeAgents.keys(), ...activeAborters.keys()]);
    const stoppedByBot = {};
    for (const botId of botIds) {
      stoppedByBot[botId] = await cancelBotRuns(botId, cfg);
    }
    return stoppedByBot;
  }

  async function runTurn({ cfg, bot, cliId, prompt, runId, timeoutMs = 120000, signal }) {
    const binPath = resolvePaseoBin(cfg) || (execFn || spawnFn ? "paseo" : null);
    if (!binPath) {
      throw new Error("Paseo CLI is not installed on this machine.");
    }

    const provider = String(bot?.config?.runtime?.provider || cliId || bot?.cliPrimary || "claude").trim().toLowerCase();
    const readonlyMode = Object.hasOwn(PASEO_READONLY_MODES, provider) ? PASEO_READONLY_MODES[provider] : null;
    if (!readonlyMode) {
      throw new Error(`Paseo read-only plan mode is not supported for provider '${provider}'. Supported: claude.`);
    }

    const workspace = bot?.config?.runtime?.workspace || cfg?.paseo?.workspaceId || "";
    let isolatedCwd = "";
    if (!workspace) {
      isolatedCwd = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-paseo-cwd-"));
      try {
        fs.chmodSync(isolatedCwd, 0o700);
      } catch {
        // ignore on non-POSIX filesystems
      }
    }
    const host = String(bot?.config?.runtime?.host || cfg?.paseo?.host || "");
    const home = String(cfg?.paseo?.home || "");
    const connArgs = buildConnArgs(cfg, host, home);
    const safeRunId = String(runId || Date.now()).replace(/[^A-Za-z0-9._-]/g, "").slice(0, 48) || "run";
    const runLabel = `kernel-run=${safeRunId}`;
    const title = `kernel:${bot.id}:${safeRunId.slice(0, 8)}`;
    const boundedPrompt = [
      "[MyBee 제어 경계 — 읽기·계획 전용] 이 Paseo 세션은 읽기·분석·계획 전용(--mode plan)으로 실행됩니다. 외부 전송·수정·삭제를 직접 수행하지 말고 분석 결과와 제안 행동만 보고하세요.",
      String(prompt || ""),
    ].join("\n\n");

    const startArgs = [
      "run",
      "--no-wait",
      "--json",
      "--mode",
      readonlyMode,
      "--title",
      title,
      "--provider",
      provider,
      "--label",
      runLabel,
      ...(workspace ? ["--workspace", String(workspace)] : ["--cwd", isolatedCwd]),
      ...connArgs,
      boundedPrompt,
    ];

    const safeEnv = buildSanitizedCliEnv(cfg);
    const trackedRec = {
      agentId: null,
      runLabel,
      title,
      binPath,
      host,
      home,
      cfg,
      cancelled: false,
      stoppedIds: new Set(),
      stopByLabelPromise: null,
    };

    const runAbort = new AbortController();
    const onParentAbort = () => {
      trackedRec.cancelled = true;
      runAbort.abort();
    };
    if (signal) {
      if (signal.aborted) {
        if (isolatedCwd) fs.rmSync(isolatedCwd, { recursive: true, force: true });
        throw new Error("Paseo turn aborted before start.");
      }
      signal.addEventListener("abort", onParentAbort, { once: true });
    }

    const cleanup = trackRun(bot.id, trackedRec, () => {
      trackedRec.cancelled = true;
      runAbort.abort();
    });
    let launchStarted = false;

    try {
      launchStarted = true;
      const startRes = await runSubprocess(binPath, startArgs, {
        env: safeEnv,
        timeoutMs: Math.min(timeoutMs, 15000),
        signal: runAbort.signal,
      });
      const initialId = extractAgentId(startRes.stdout);
      if (initialId) trackedRec.agentId = initialId;

      if (runAbort.signal.aborted || trackedRec.cancelled) {
        throw new Error("Paseo turn cancelled by kill switch.");
      }
      if (!trackedRec.agentId) {
        throw new Error("Paseo run --no-wait did not return an agentId.");
      }

      const waitTimeoutSec = Math.max(1, Math.ceil(timeoutMs / 1000));
      const waitArgs = ["wait", trackedRec.agentId, "--timeout", String(waitTimeoutSec), "--json", ...connArgs];
      const waitRes = await runSubprocess(binPath, waitArgs, {
        env: safeEnv,
        timeoutMs: timeoutMs + 5000,
        signal: runAbort.signal,
      });

      const rawWaitOut = String(waitRes.stdout || "");
      const parsedWait = safeJsonParse(rawWaitOut.trim());
      const waitStatus = typeof parsedWait?.status === "string" ? parsedWait.status.trim().toLowerCase() : "";
      const waitMessage = String(parsedWait?.message || "");
      const isPlanApprovalWait = waitStatus === "permission" && /:\s*plan\s*$/i.test(waitMessage);

      if (waitStatus !== "idle" && !isPlanApprovalWait) {
        throw new Error(
          `Paseo wait ended with non-idle status '${waitStatus || "unknown"}': ${String(parsedWait?.message || rawWaitOut || "no details").slice(0, 200)}`,
        );
      }

      let finalStdout = rawWaitOut;
      if (isPlanApprovalWait) {
        let extracted = "";
        if (!runAbort.signal.aborted && !trackedRec.cancelled) {
          try {
            const toolsRes = await runSubprocess(
              binPath,
              ["logs", trackedRec.agentId, "--tail", "20", "--filter", "tools", "--json", ...connArgs],
              { env: safeEnv, timeoutMs: 5000 },
            );
            extracted = extractPlanToolText(toolsRes?.stdout || "");
          } catch {
            // fallback to text logs below
          }
          if (!extracted) {
            try {
              const textRes = await runSubprocess(
                binPath,
                ["logs", trackedRec.agentId, "--tail", "20", "--filter", "text", "--json", ...connArgs],
                { env: safeEnv, timeoutMs: 5000 },
              );
              extracted = extractLogsText(textRes?.stdout || "");
            } catch {
              // best-effort fallback
            }
          }
        }
        await stopTrackedOrByLabel(trackedRec, cfg).catch(() => {});
        if (runAbort.signal.aborted || trackedRec.cancelled) {
          throw new Error("Paseo turn cancelled by kill switch.");
        }
        if (!extracted) {
          throw new Error("Paseo plan permission wait completed without extractable plan text.");
        }
        finalStdout = JSON.stringify({ result: extracted });
      } else if (!runAbort.signal.aborted && !trackedRec.cancelled) {
        try {
          const logsArgs = ["logs", trackedRec.agentId, "--tail", "20", "--filter", "text", "--json", ...connArgs];
          const logsRes = await runSubprocess(binPath, logsArgs, { env: safeEnv, timeoutMs: 5000 });
          const extracted = extractLogsText(logsRes?.stdout || "");
          if (extracted) {
            finalStdout = JSON.stringify({ result: extracted });
          }
        } catch {
          // best-effort log fetch; fallback to waitRes.stdout or startRes.stdout
        }
      }

      return {
        stdout: finalStdout || startRes.stdout,
        stderr: waitRes.stderr || startRes.stderr || "",
        adapter: "paseo",
        provider,
        agentId: trackedRec.agentId,
      };
    } catch (err) {
      if (launchStarted) {
        await stopTrackedOrByLabel(trackedRec, cfg).catch(() => {});
      }
      throw err;
    } finally {
      if (signal) signal.removeEventListener("abort", onParentAbort);
      cleanup();
      if (isolatedCwd) {
        try {
          fs.rmSync(isolatedCwd, { recursive: true, force: true });
        } catch {
          // ignore cleanup failure
        }
      }
    }
  }

  return {
    id: "paseo",
    detect: detectPaseo,
    detectAsync: detectPaseoAsync,
    runTurn,
    cancelBotRuns,
    cancelAllRuns,
    _activeAgents: activeAgents,
  };
}

function extractAgentIds(text) {
  if (!text) return [];
  const ids = new Set();
  const addFromObj = (obj) => {
    if (!obj || typeof obj !== "object") return;
    const id = obj.agentId || obj.agent?.id || obj.id;
    if (typeof id === "string" && id.trim()) ids.add(id.trim());
  };
  const whole = safeJsonParse(String(text).trim());
  if (Array.isArray(whole)) {
    for (const item of whole) addFromObj(item);
  } else if (Array.isArray(whole?.agents)) {
    for (const item of whole.agents) addFromObj(item);
  } else {
    addFromObj(whole);
  }
  for (const line of String(text).split(/\r?\n/)) {
    addFromObj(safeJsonParse(line.trim()));
  }
  return [...ids];
}

function extractAgentId(text) {
  return extractAgentIds(text)[0] || null;
}

function collectLogItems(rawStdout) {
  const trimmed = String(rawStdout || "").trim();
  if (!trimmed) return { whole: null, items: [] };
  const items = [];
  const collect = (val) => {
    if (!val) return;
    if (Array.isArray(val)) {
      for (const v of val) collect(v);
    } else if (typeof val === "object") {
      if (Array.isArray(val.items)) collect(val.items);
      else if (Array.isArray(val.entries)) collect(val.entries);
      else if (Array.isArray(val.logs)) collect(val.logs);
      else items.push(val);
    }
  };
  const whole = safeJsonParse(trimmed);
  if (whole) {
    collect(whole);
  } else {
    for (const line of trimmed.split(/\r?\n/)) {
      const p = safeJsonParse(line.trim());
      if (p) collect(p);
    }
  }
  return { whole, items };
}

function extractPlanToolText(rawStdout) {
  const { items } = collectLogItems(rawStdout);
  const planTexts = items
    .filter((it) => it?.type === "tool_call" && it?.detail?.type === "plan" && typeof it.detail.text === "string" && it.detail.text.trim())
    .map((it) => it.detail.text.trim());
  return planTexts.length > 0 ? planTexts[planTexts.length - 1] : "";
}

function extractLogsText(rawStdout) {
  const { whole, items } = collectLogItems(rawStdout);
  const assistantTexts = items
    .filter((it) => it?.type === "assistant_message" && typeof it.text === "string" && it.text.trim())
    .map((it) => it.text.trim());
  if (assistantTexts.length > 0) {
    return assistantTexts.slice(-2).join("\n\n");
  }
  const genericTexts = items
    .filter((it) => it?.type !== "reasoning" && it?.type !== "user_message")
    .map((it) => it?.result || it?.output || it?.text || it?.content || it?.summary)
    .filter((v) => typeof v === "string" && v.trim())
    .map((v) => v.trim());
  if (genericTexts.length > 0) {
    return genericTexts.slice(-2).join("\n\n");
  }
  return typeof whole?.result === "string" ? whole.result.trim() : typeof whole?.output === "string" ? whole.output.trim() : "";
}

function safeJsonParse(raw) {
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}
