import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildSanitizedCliEnv } from "../cli-runner.mjs";
import { isLoopbackHost, resolveAndValidateLocalOllamaModel, resolveBinary, spawnBoundedSubprocess } from "../shared.mjs";

const HERMES_CACHE_TTL_MS = 30_000;
const _hermesDetectCache = new Map();

/**
 * Clear cached Hermes CLI detection entries (primarily for tests).
 */
export function clearHermesDetectCache() {
  _hermesDetectCache.clear();
}

/**
 * Return true strictly for loopback HTTP/HTTPS endpoints so local LLMs never incur unexpected API billing.
 * @param {string} urlStr
 * @returns {boolean}
 */
export function isLoopbackEndpoint(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return false;
  try {
    const u = new URL(urlStr.trim());
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return isLoopbackHost(u.hostname);
  } catch {
    return false;
  }
}

/**
 * Fail-closed billing guard for Hermes execution: blocks non-loopback / paid API runs unless explicitly enabled.
 * @param {object} cfg
 * @param {object} bot
 */
export function assertHermesBillingGuard(cfg = {}, bot = {}) {
  const endpoint = String(cfg?.hermes?.localEndpoint || "").trim();
  const hasLoopbackEndpoint = Boolean(endpoint && isLoopbackEndpoint(endpoint));
  const isOllama = bot?.config?.runtime?.provider === "ollama";
  const mustBlockCloudModel = bot?.config?.allowCloud === false || cfg?.hermes?.allowApiBilling !== true;
  if (mustBlockCloudModel && (isOllama || bot?.config?.runtime?.model || hasLoopbackEndpoint)) {
    const ollamaSpec = resolveAndValidateLocalOllamaModel(
      bot?.config?.runtime?.model || process.env.MYBEE_OLLAMA_MODEL || process.env.AGENT_KERNEL_OLLAMA_MODEL || "llama3.2",
    );
    if (ollamaSpec.isCloud) {
      throw new Error(
        `Hermes Ollama cloud model '${ollamaSpec.model}' blocked when paid API billing is disabled or allowCloud=false.`,
      );
    }
  }
  if (bot?.config?.allowCloud === false) {
    if (endpoint && !hasLoopbackEndpoint) {
      throw new Error(
        "Hermes non-loopback endpoint blocked for local-only bot (allowCloud=false).",
      );
    }
    if (isOllama || hasLoopbackEndpoint) return;
    throw new Error(
      "Hermes paid API execution blocked for local-only bot (allowCloud=false): configure runtime.provider='ollama' or a loopback local endpoint.",
    );
  }
  if (cfg?.hermes?.allowApiBilling === true) return;
  if (isOllama) return;
  if (hasLoopbackEndpoint) return;
  throw new Error(
    "Hermes paid API execution blocked: set MYBEE_HERMES_ALLOW_API=1 or configure a loopback local endpoint/ollama.",
  );
}

/**
 * Resolve installed Hermes binary without importing heavy frameworks.
 * @param {object} [cfg]
 * @returns {string | null}
 */
export function resolveHermesBin(cfg = {}) {
  const configured = cfg?.hermes?.binPath ? String(cfg.hermes.binPath).trim() : "";
  const extra = [
    ...(configured ? [configured] : []),
    path.join(os.homedir(), ".local", "bin", "hermes"),
    "/opt/homebrew/bin/hermes",
    "/usr/local/bin/hermes",
  ];
  return resolveBinary("hermes", extra);
}

function buildHermesStatus(binPath, version, cfg) {
  const allowApi = cfg?.hermes?.allowApiBilling === true;
  const localEndpoint = cfg?.hermes?.localEndpoint || "";
  return {
    id: "hermes",
    available: Boolean(binPath),
    binPath,
    version: binPath ? version || "installed" : null,
    billingMode: allowApi ? "api-allowed" : "local-only",
    localEndpoint,
    hint: binPath
      ? `Hermes ${version || "installed"} (${allowApi ? "API 허용" : localEndpoint ? `로컬 ${localEndpoint}` : "로컬 전용 가드"})`
      : "Hermes CLI 미설치 (게이트웨이 스니펫은 mcp-config로 생성 가능)",
  };
}

/**
 * Synchronously detect Hermes binary & billing mode (cached 30s) for `doctor`.
 * @param {object} [cfg]
 * @returns {object}
 */
export function detectHermes(cfg = {}) {
  const key = `${cfg?.hermes?.binPath || ""}|${cfg?.hermes?.localEndpoint || ""}|${cfg?.hermes?.allowApiBilling ? "1" : "0"}`;
  const cached = _hermesDetectCache.get(key);
  if (cached && Date.now() - cached.ts < HERMES_CACHE_TTL_MS) {
    return cached.value;
  }
  const binPath = resolveHermesBin(cfg);
  let version = null;
  if (binPath) {
    try {
      version = execFileSync(binPath, ["--version"], {
        encoding: "utf8",
        timeout: 2000,
        env: buildSanitizedCliEnv(cfg),
      })
        .trim()
        .split("\n")[0];
    } catch {
      version = "installed";
    }
  }
  const value = buildHermesStatus(binPath, version, cfg);
  _hermesDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

/**
 * Asynchronously detect Hermes binary & billing mode (cached 30s).
 * @param {object} [cfg]
 * @returns {Promise<object>}
 */
export async function detectHermesAsync(cfg = {}) {
  const key = `${cfg?.hermes?.binPath || ""}|${cfg?.hermes?.localEndpoint || ""}|${cfg?.hermes?.allowApiBilling ? "1" : "0"}`;
  const cached = _hermesDetectCache.get(key);
  if (cached && Date.now() - cached.ts < HERMES_CACHE_TTL_MS) {
    return cached.value;
  }
  const binPath = resolveHermesBin(cfg);
  let version = null;
  if (binPath) {
    version = await new Promise((resolve) => {
      execFile(binPath, ["--version"], { encoding: "utf8", timeout: 2000, env: buildSanitizedCliEnv(cfg) }, (err, stdout) => {
        resolve(err ? "installed" : String(stdout || "").trim().split("\n")[0]);
      });
    });
  }
  const value = buildHermesStatus(binPath, version, cfg);
  _hermesDetectCache.set(key, { ts: Date.now(), value });
  return value;
}

/**
 * Build isolated HERMES_HOME `config.yaml` allowing ONLY `/broker/mcp` and disabling independent memory/cron/yolo.
 * Never embeds `/mcp` operator admin tokens.
 */
function buildIsolatedHermesConfigYaml({ brokerUrl, runToken, cfg, bot }) {
  const lines = [
    "yolo: false",
    "memory:",
    "  enabled: false",
    "cron:",
    "  enabled: false",
    "mcp_servers:",
    "  kernel:",
    '    transport: "http"',
    `    url: ${JSON.stringify(brokerUrl)}`,
    "    headers:",
    `      Authorization: ${JSON.stringify(`Bearer ${runToken}`)}`,
  ];
  const endpoint = cfg?.hermes?.localEndpoint || "";
  const allowEndpoint = Boolean(
    endpoint && (bot?.config?.allowCloud !== false || isLoopbackEndpoint(endpoint)),
  );
  const ollamaSpec = resolveAndValidateLocalOllamaModel(
    bot?.config?.runtime?.model || process.env.MYBEE_OLLAMA_MODEL || process.env.AGENT_KERNEL_OLLAMA_MODEL || "llama3.2",
  );
  const mustBlockCloudModel = bot?.config?.allowCloud === false || cfg?.hermes?.allowApiBilling !== true;
  if (mustBlockCloudModel && ollamaSpec.isCloud) {
    throw new Error(
      `Hermes Ollama cloud model '${ollamaSpec.model}' blocked when paid API billing is disabled or allowCloud=false.`,
    );
  }
  const verifiedModel = ollamaSpec.model;
  if (allowEndpoint) {
    lines.push("model:", `  base_url: ${JSON.stringify(endpoint)}`);
    if (mustBlockCloudModel || bot?.config?.runtime?.model) {
      lines.push(`  default: ${JSON.stringify(verifiedModel)}`);
    }
  } else if (bot?.config?.runtime?.provider === "ollama") {
    lines.push("model:", '  provider: "ollama"', `  default: ${JSON.stringify(verifiedModel)}`);
  }
  return `${lines.join("\n")}\n`;
}

/**
 * Build safe Hermes Messenger Gateway YAML pointing ONLY to `/api/gateway/inbound` with isolated webhook token.
 * Disables Hermes built-in memory/cron to prevent Split-Brain with GMA & Kernel scheduler,
 * and never exposes `/mcp` operator admin endpoints to messenger LLMs (prevents L2 self-approval).
 *
 * @param {object} [cfg]
 * @returns {string}
 */
export function buildHermesGatewayConfig(cfg = {}) {
  const host = cfg?.host === "::1" ? "[::1]" : cfg?.host || "127.0.0.1";
  const port = cfg?.port || 4380;
  const inboundUrl = `http://${host}:${port}/api/gateway/inbound`;
  return [
    "# Hermes Messenger Gateway -> MyBee (Ingress Only, No Operator Admin Access)",
    "memory:",
    "  enabled: false   # GMA(/api/memory)를 단일 기억 정본으로 유지",
    "cron:",
    "  enabled: false   # MyBee BotScheduler를 단일 스케줄 정본으로 유지",
    "gateway:",
    "  mode: relay_only",
    "  channels:",
    "    - telegram",
    "    - slack",
    "    - discord",
    "    - whatsapp",
    "  webhook:",
    `    url: "${inboundUrl}"`,
    '    method: "POST"',
    "    headers:",
    '      Authorization: "Bearer ${MYBEE_GATEWAY_WEBHOOK_TOKEN}"',
    '      Content-Type: "application/json"',
    "  security_note: |",
    "    외부 메신저 입력은 MyBee에서 자동으로 tainted 태깅됩니다.",
    "    결재/관리자 토큰을 외부 메신저 LLM 컨텍스트에 절대 주입하지 마세요.",
  ].join("\n");
}

/**
 * Create Hermes runtime adapter with billing guard, isolated `0700` `HERMES_HOME`, and process kill support.
 * @param {{ spawnFn?: Function }} [opts]
 */
export function createHermesAdapter(opts = {}) {
  const spawnFn = opts.spawnFn || spawn;
  /** @type {Map<string, Set<Function>>} */
  const activeAborters = new Map();

  async function cancelBotRuns(botId) {
    const aborters = [...(activeAborters.get(botId) || [])];
    for (const fn of aborters) {
      try { fn(); } catch { /* ignore */ }
    }
    activeAborters.delete(botId);
    return aborters.length;
  }

  async function cancelAllRuns() {
    let count = 0;
    for (const botId of [...activeAborters.keys()]) {
      count += await cancelBotRuns(botId);
    }
    return count;
  }

  async function runTurn({ cfg, bot, cliId, prompt, brokerUrl, runToken, timeoutMs = 120000, signal }) {
    assertHermesBillingGuard(cfg, bot);

    const binPath = resolveHermesBin(cfg) || (opts.spawnFn ? "hermes" : null);
    if (!binPath) {
      throw new Error("Hermes CLI is not installed on this machine.");
    }

    const hermesHome = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-hermes-"));
    const safeEnv = buildSanitizedCliEnv(cfg, { HERMES_HOME: hermesHome });
    const provider = String(bot?.config?.runtime?.provider || cliId || (cfg?.hermes?.localEndpoint ? "local" : "hermes"));
    const args = ["chat", "--oneshot", "--quiet", "--format", "stream-json", "-q", String(prompt || "")];

    let localAbort = null;
    if (!activeAborters.has(bot.id)) activeAborters.set(bot.id, new Set());
    const aborter = () => {
      if (localAbort) localAbort();
    };
    activeAborters.get(bot.id).add(aborter);

    try {
      try {
        fs.chmodSync(hermesHome, 0o700);
      } catch {
        // ignore on non-POSIX
      }

      const configPath = path.join(hermesHome, "config.yaml");
      fs.writeFileSync(configPath, buildIsolatedHermesConfigYaml({ brokerUrl, runToken, cfg, bot }), { mode: 0o600 });
      try {
        fs.chmodSync(configPath, 0o600);
      } catch {
        // ignore on non-POSIX
      }

      const out = await spawnBoundedSubprocess({
        bin: binPath,
        args,
        cwd: hermesHome,
        env: safeEnv,
        timeoutMs,
        signal,
        label: "Hermes",
        spawnFn,
        onAbortRegister: (fn) => {
          localAbort = fn;
        },
        preAbortMessage: "Hermes turn aborted before start.",
        cancelMessage: "Hermes turn cancelled by kill switch.",
        timeoutMessage: `Hermes turn timed out after ${timeoutMs}ms.`,
      });

      return { stdout: out.stdout, stderr: out.stderr, adapter: "hermes", provider };
    } finally {
      activeAborters.get(bot.id)?.delete(aborter);
      try {
        fs.rmSync(hermesHome, { recursive: true, force: true });
      } catch {
        // ignore cleanup failure
      }
    }
  }

  return {
    id: "hermes",
    detect: detectHermes,
    detectAsync: detectHermesAsync,
    runTurn,
    cancelBotRuns,
    cancelAllRuns,
  };
}
