import { execFile, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveAndValidateLocalOllamaModel, resolveBinary, spawnBoundedSubprocess } from "./shared.mjs";

const CLI_CANDIDATES = [
  { id: "claude", binNames: ["claude"], versionArgs: ["--version"], paths: ["/opt/homebrew/bin/claude", "/usr/local/bin/claude"] },
  { id: "codex", binNames: ["codex"], versionArgs: ["--version"], paths: ["/opt/homebrew/bin/codex", "/usr/local/bin/codex"] },
  { id: "gemini", binNames: ["gemini"], versionArgs: ["--version"], paths: ["/opt/homebrew/bin/gemini", "/usr/local/bin/gemini"] },
  { id: "ollama", binNames: ["ollama"], versionArgs: ["--version"], paths: ["/opt/homebrew/bin/ollama", "/usr/local/bin/ollama"] },
];

const _cliDetectCache = new Map();
const CLI_CACHE_TTL_MS = 60_000;

/**
 * Detect installed user AI CLIs (cached for 60s) synchronously for startup/CLI commands.
 * @param {object} cfg
 * @returns {Array<{ id: string, available: boolean, binPath: string|null, version: string|null, authReady: boolean, authHint: string }>}
 */
export function detectClis(cfg) {
  const hasClaudeTok = Boolean(cfg?.claudeOauthToken || process.env.CLAUDE_CODE_OAUTH_TOKEN);
  const hasGemKey = Boolean(cfg?.geminiApiKey || process.env.GEMINI_API_KEY);
  const cacheKey = `${cfg?.cliHomeAllowlist?.claudeDir || ""}|${cfg?.cliHomeAllowlist?.codexDir || ""}|${cfg?.cliHomeAllowlist?.geminiDir || ""}|${hasClaudeTok ? "1" : "0"}|${hasGemKey ? "1" : "0"}`;
  const cached = _cliDetectCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < CLI_CACHE_TTL_MS) {
    return cached.value;
  }
  const value = CLI_CANDIDATES.map((cand) => {
    const binPath = resolveExecutable(cand.binNames, cand.paths);
    let version = null;
    if (binPath) {
      try {
        version = execFileSync(binPath, cand.versionArgs, {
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
    const { authReady, authHint } = inspectAuthState(cand.id, cfg, Boolean(binPath));
    return {
      id: cand.id,
      available: Boolean(binPath),
      binPath,
      version,
      authReady,
      authHint,
    };
  });
  _cliDetectCache.set(cacheKey, { ts: Date.now(), value });
  return value;
}

/**
 * Async non-blocking CLI detection (uses 60s TTL cache) for HTTP API handlers.
 * @param {object} cfg
 */
export async function detectClisAsync(cfg) {
  const hasClaudeTok = Boolean(cfg?.claudeOauthToken || process.env.CLAUDE_CODE_OAUTH_TOKEN);
  const hasGemKey = Boolean(cfg?.geminiApiKey || process.env.GEMINI_API_KEY);
  const cacheKey = `${cfg?.cliHomeAllowlist?.claudeDir || ""}|${cfg?.cliHomeAllowlist?.codexDir || ""}|${cfg?.cliHomeAllowlist?.geminiDir || ""}|${hasClaudeTok ? "1" : "0"}|${hasGemKey ? "1" : "0"}`;
  const cached = _cliDetectCache.get(cacheKey);
  if (cached && Date.now() - cached.ts < CLI_CACHE_TTL_MS) {
    return cached.value;
  }
  const value = await Promise.all(
    CLI_CANDIDATES.map(async (cand) => {
      const binPath = resolveExecutable(cand.binNames, cand.paths);
      let version = null;
      if (binPath) {
        version = await new Promise((resolve) => {
          execFile(
            binPath,
            cand.versionArgs,
            { encoding: "utf8", timeout: 2000, env: buildSanitizedCliEnv(cfg) },
            (err, stdout) => {
              resolve(err ? "installed" : String(stdout || "").trim().split("\n")[0]);
            },
          );
        });
      }
      const auth = await inspectAuthStateAsync(cand.id, cfg, Boolean(binPath));
      return {
        id: cand.id,
        available: Boolean(binPath),
        binPath,
        version,
        authReady: auth.authReady,
        authHint: auth.authHint,
      };
    }),
  );
  _cliDetectCache.set(cacheKey, { ts: Date.now(), value });
  return value;
}

/**
 * Build a sanitized child environment containing ONLY minimal PATH/HOME/LANG and explicit per-run overrides.
 * External service secrets (mail, billing, SOPS age, server passwords, API tokens) are never passed.
 * @param {object} cfg
 * @param {Record<string, string>} [extraEnv]
 * @returns {NodeJS.ProcessEnv}
 */
export function buildSanitizedCliEnv(cfg, extraEnv = {}) {
  const safeEnv = {
    HOME: os.homedir(),
    USER: os.userInfo().username,
    LANG: "en_US.UTF-8",
    PATH: "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
    NO_COLOR: "1",
    TERM: "dumb",
    XDG_CONFIG_HOME: path.join(os.homedir(), ".config"),
    ...extraEnv,
  };
  if (!safeEnv.CLAUDE_CONFIG_DIR && cfg?.cliHomeAllowlist?.claudeDir) {
    safeEnv.CLAUDE_CONFIG_DIR = cfg.cliHomeAllowlist.claudeDir;
  }
  return safeEnv;
}

const GEMINI_BUILTIN_EXCLUDES = [
  "run_shell_command",
  "write_file",
  "replace",
  "read_file",
  "list_directory",
  "glob",
  "grep_search",
  "web_fetch",
  "google_web_search",
  "save_memory",
];

const MCP_CAPABLE_CLIS = new Set(["claude", "codex", "gemini"]);
const LOCAL_ONLY_CLIS = new Set(["ollama"]);

/**
 * Select the best installed, authenticated CLI respecting bot tool-calling needs and `allowCloud` privacy boundaries.
 * Never silently routes a local-only (`allowCloud: false`) bot to cloud CLIs, and never routes tool-using bots to prompt-only `ollama`.
 * @param {{ bot: object, cfg: object, clis: Array<object> }} params
 * @returns {string}
 */
export function selectAutoCli({ bot, cfg, clis }) {
  const priority = Array.isArray(cfg?.cliPriority) && cfg.cliPriority.length > 0 ? cfg.cliPriority : ["claude", "codex", "gemini", "ollama"];
  const needsTools = Object.keys(bot?.config?.capabilityLevels || {}).length > 0;
  const allowCloud = bot?.config?.allowCloud !== false;

  for (const id of priority) {
    if (!allowCloud && !LOCAL_ONLY_CLIS.has(id)) continue;
    if (needsTools && !MCP_CAPABLE_CLIS.has(id)) continue;
    const info = (clis || []).find((c) => c.id === id);
    if (info?.available && info?.authReady) {
      return id;
    }
  }
  if (!allowCloud) {
    throw new Error("Local-only bot (allowCloud=false) requires local CLI readiness (e.g. ollama without MCP tools).");
  }
  throw new Error(
    needsTools
      ? "No MCP-capable ready CLI found for auto routing (tried: claude, codex, gemini)."
      : "No ready CLI found for auto routing.",
  );
}

/**
 * Verify Gemini CLI `-o json` execution result for runtime errors or any non-kernel built-in tool invocation.
 * @param {string} stdout
 */
export function verifyGeminiJsonOutput(stdout) {
  let parsed = null;
  try {
    parsed = JSON.parse(String(stdout || ""));
  } catch {
    throw new Error("Gemini CLI returned non-JSON output; built-in tool audit failed.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Gemini CLI returned invalid JSON output; built-in tool audit failed.");
  }
  if (parsed?.error) {
    throw new Error(parsed.error.message || JSON.stringify(parsed.error));
  }
  const byName = parsed?.stats?.tools?.byName;
  if (byName && typeof byName === "object") {
    for (const [toolName, stats] of Object.entries(byName)) {
      const count = Number(stats?.count ?? stats?.calls ?? 0);
      if (count > 0 && !toolName.startsWith("mcp_kernel_") && toolName !== "kernel") {
        throw new Error(`Gemini CLI security violation: non-kernel tool invoked (${toolName})`);
      }
    }
  }
  return parsed;
}

/**
 * Execute an agent turn using the user's installed CLI in an isolated per-turn sandbox,
 * disabling host shell tools & unrelated user MCP servers, wiring only `/broker/mcp`.
 *
 * @param {object} params
 * @param {object} params.cfg
 * @param {string} params.cliId
 * @param {string} params.prompt
 * @param {string} params.brokerUrl
 * @param {string} params.runToken
 * @param {number} [params.timeoutMs]
 * @param {AbortSignal} [params.signal]
 * @param {Function} [params.mockHandler]
 */
export async function runCliTurn({ cfg, cliId, prompt, brokerUrl, runToken, timeoutMs = 120000, signal, mockHandler = null, bot = null }) {
  const ollamaSpec = resolveAndValidateLocalOllamaModel(
    bot?.config?.runtime?.model || process.env.MYBEE_OLLAMA_MODEL || process.env.AGENT_KERNEL_OLLAMA_MODEL || "llama3.2",
  );
  if (cliId === "ollama" && bot?.config?.allowCloud === false && ollamaSpec.isCloud) {
    throw new Error(`Refusing Ollama cloud model '${ollamaSpec.model}' for local-only bot (allowCloud=false).`);
  }
  if (mockHandler) {
    return mockHandler({ cliId, prompt, brokerUrl, runToken, signal });
  }

  const detected = (await detectClisAsync(cfg)).find((c) => c.id === cliId);
  if (!detected || !detected.available || !detected.binPath) {
    throw new Error(`CLI '${cliId}' is not installed on this machine.`);
  }

  const sandboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "mybee-turn-"));
  try {
    fs.chmodSync(sandboxDir, 0o700);
  } catch {
    // ignore on non-POSIX filesystems
  }

  const mcpCfgPath = path.join(sandboxDir, "mcp.json");
  fs.writeFileSync(
    mcpCfgPath,
    JSON.stringify(
      {
        mcpServers: {
          kernel: {
            type: "http",
            url: brokerUrl,
            headers: {
              Authorization: `Bearer ${runToken}`,
            },
          },
        },
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );

  try {
    if (cliId === "claude") {
      const args = [
        "--print",
        "--restricted",
        "--permission-mode",
        "dontAsk",
        "--strict-mcp-config",
        "--mcp-config",
        mcpCfgPath,
        "--tools",
        "",
        "--setting-sources",
        "",
        "--no-session-persistence",
        "--allowedTools",
        "mcp__kernel__*",
        "--output-format",
        "json",
      ];
      const claudeOauthToken = cfg?.claudeOauthToken || process.env.CLAUDE_CODE_OAUTH_TOKEN || "";
      const res = await spawnIsolatedChild({
        bin: detected.binPath,
        args,
        cwd: sandboxDir,
        env: buildSanitizedCliEnv(cfg, claudeOauthToken ? { CLAUDE_CODE_OAUTH_TOKEN: claudeOauthToken } : {}),
        stdinText: prompt,
        timeoutMs,
        signal,
      });
      try {
        const parsed = JSON.parse(res.stdout);
        if (parsed?.is_error) {
          throw new Error(parsed.result || parsed.api_error || "Claude CLI returned error");
        }
      } catch (err) {
        if (err instanceof SyntaxError) {
          // non-JSON stdout falls through
        } else {
          throw err;
        }
      }
      return res;
    }

    if (cliId === "codex") {
      // Isolate CODEX_HOME to symlinked auth.json + minimal kernel-only config.toml with shell tools disabled
      const codexHome = path.join(sandboxDir, "codex-home");
      fs.mkdirSync(codexHome, { mode: 0o700 });
      const srcCodexDir = cfg?.cliHomeAllowlist?.codexDir || path.join(os.homedir(), ".codex");
      const srcAuth = path.join(srcCodexDir, "auth.json");
      if (fs.existsSync(srcAuth)) {
        fs.symlinkSync(srcAuth, path.join(codexHome, "auth.json"));
      }
      const escapedUrl = brokerUrl.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      fs.writeFileSync(
        path.join(codexHome, "config.toml"),
        [
          'approval_policy = "never"',
          "",
          "[features]",
          "shell_tool = false",
          "unified_exec = false",
          "sleep_tool = false",
          "",
          "[mcp_servers.kernel]",
          `url = "${escapedUrl}"`,
          'bearer_token_env_var = "MYBEE_RUN_TOKEN"',
          'default_tools_approval_mode = "approve"',
          "",
        ].join("\n"),
        { mode: 0o600 },
      );

      const args = [
        "exec",
        "--strict-config",
        "--ephemeral",
        "-s",
        "read-only",
        "--skip-git-repo-check",
        "-",
      ];
      return await spawnIsolatedChild({
        bin: detected.binPath,
        args,
        cwd: sandboxDir,
        env: buildSanitizedCliEnv(cfg, {
          CODEX_HOME: codexHome,
          MYBEE_RUN_TOKEN: runToken,
        }),
        stdinText: prompt,
        timeoutMs,
        signal,
      });
    }

    if (cliId === "gemini") {
      const geminiHome = path.join(sandboxDir, "gemini-home");
      const geminiCfgDir = path.join(geminiHome, ".gemini");
      fs.mkdirSync(geminiCfgDir, { recursive: true, mode: 0o700 });
      const srcGeminiDir = cfg?.cliHomeAllowlist?.geminiDir || path.join(os.homedir(), ".gemini");
      for (const fname of ["oauth_creds.json", "google_accounts.json", "gemini-credentials.json", "installation_id"]) {
        const srcFile = path.join(srcGeminiDir, fname);
        if (fs.existsSync(srcFile)) {
          fs.copyFileSync(srcFile, path.join(geminiCfgDir, fname));
          fs.chmodSync(path.join(geminiCfgDir, fname), 0o600);
        }
      }

      let selectedAuthType = null;
      const srcSettings = path.join(srcGeminiDir, "settings.json");
      if (fs.existsSync(srcSettings)) {
        try {
          const parsedUserSettings = JSON.parse(fs.readFileSync(srcSettings, "utf8"));
          selectedAuthType = parsedUserSettings?.security?.auth?.selectedType || null;
        } catch {
          // ignore malformed host settings
        }
      }

      const geminiSettings = {
        tools: {
          core: ["mcp_kernel_*"],
          exclude: GEMINI_BUILTIN_EXCLUDES,
        },
        mcpServers: {
          kernel: {
            httpUrl: brokerUrl,
            headers: {
              Authorization: `Bearer ${runToken}`,
            },
            trust: true,
          },
        },
        security: {
          folderTrust: { enabled: false },
          ...(selectedAuthType ? { auth: { selectedType: selectedAuthType } } : {}),
        },
      };
      fs.writeFileSync(path.join(geminiCfgDir, "settings.json"), JSON.stringify(geminiSettings, null, 2), { mode: 0o600 });

      const policyTomlPath = path.join(sandboxDir, "admin-policy.toml");
      fs.writeFileSync(
        policyTomlPath,
        [
          "[[rule]]",
          'toolName = "*"',
          'mcpName = "kernel"',
          'decision = "allow"',
          "priority = 900",
          "",
          "[[rule]]",
          'toolName = "*"',
          'decision = "deny"',
          "priority = 100",
          "",
        ].join("\n"),
        { mode: 0o600 },
      );

      const geminiApiKey = cfg?.geminiApiKey || process.env.GEMINI_API_KEY || "";
      const args = [
        "--prompt",
        "",
        "--output-format",
        "json",
        "--allowed-mcp-server-names",
        "kernel",
        "--admin-policy",
        policyTomlPath,
        "--skip-trust",
      ];
      const res = await spawnIsolatedChild({
        bin: detected.binPath,
        args,
        cwd: sandboxDir,
        env: buildSanitizedCliEnv(cfg, {
          GEMINI_CLI_HOME: geminiHome,
          ...(geminiApiKey ? { GEMINI_API_KEY: geminiApiKey } : {}),
        }),
        stdinText: prompt,
        timeoutMs,
        signal,
      });
      verifyGeminiJsonOutput(res.stdout);
      return res;
    }

    if (cliId === "ollama") {
      const args = ["run", ollamaSpec.model];
      return await spawnIsolatedChild({
        bin: detected.binPath,
        args,
        cwd: sandboxDir,
        env: buildSanitizedCliEnv(cfg),
        stdinText: prompt,
        timeoutMs,
        signal,
      });
    }

    throw new Error(`Unsupported CLI adapter: ${cliId}`);
  } finally {
    try {
      fs.rmSync(sandboxDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup failures
    }
  }
}

function spawnIsolatedChild({ bin, args, cwd, env, stdinText, timeoutMs, signal }) {
  return spawnBoundedSubprocess({
    bin,
    args,
    cwd,
    env,
    stdinText: stdinText || "",
    timeoutMs,
    signal,
    label: "CLI",
    errorSnippetMax: 400,
    preAbortMessage: "CLI turn aborted before start.",
    cancelMessage: "CLI turn cancelled by kill switch.",
    timeoutMessage: `CLI turn timed out after ${timeoutMs}ms.`,
  });
}

function resolveExecutable(names, extraPaths) {
  return resolveBinary(names, extraPaths);
}

async function inspectAuthStateAsync(cliId, cfg, installed) {
  if (!installed) return { authReady: false, authHint: "CLI 미설치" };
  if (cliId === "claude") {
    if (cfg?.claudeOauthToken || process.env.CLAUDE_CODE_OAUTH_TOKEN) {
      return { authReady: true, authHint: "Claude OAuth 토큰 확인됨" };
    }
    const claudeDir = cfg?.cliHomeAllowlist?.claudeDir || path.join(os.homedir(), ".claude");
    const hasCreds = fs.existsSync(path.join(claudeDir, ".credentials.json")) || fs.existsSync(path.join(claudeDir, "settings.json"));
    if (process.platform === "darwin") {
      const ok = await new Promise((resolve) => {
        execFile(
          "/usr/bin/security",
          ["find-generic-password", "-s", "Claude Code-credentials"],
          { timeout: 1000, env: buildSanitizedCliEnv(cfg) },
          (err) => {
            resolve(!err);
          },
        );
      });
      if (ok) return { authReady: true, authHint: "Claude Keychain OAuth 확인됨" };
    }
    return hasCreds
      ? { authReady: true, authHint: "Claude 설정 존재 (로그인 확인 권장: claude login)" }
      : { authReady: false, authHint: "로그인 필요: claude login" };
  }
  return inspectAuthState(cliId, cfg, installed);
}

function inspectAuthState(cliId, cfg, installed) {
  if (!installed) return { authReady: false, authHint: "CLI 미설치" };
  if (cliId === "claude") {
    if (cfg?.claudeOauthToken || process.env.CLAUDE_CODE_OAUTH_TOKEN) {
      return { authReady: true, authHint: "Claude OAuth 토큰 확인됨" };
    }
    const claudeDir = cfg?.cliHomeAllowlist?.claudeDir || path.join(os.homedir(), ".claude");
    const hasCreds = fs.existsSync(path.join(claudeDir, ".credentials.json")) || fs.existsSync(path.join(claudeDir, "settings.json"));
    if (process.platform === "darwin") {
      try {
        execFileSync("/usr/bin/security", ["find-generic-password", "-s", "Claude Code-credentials"], {
          stdio: "ignore",
          timeout: 1000,
          env: buildSanitizedCliEnv(cfg),
        });
        return { authReady: true, authHint: "Claude Keychain OAuth 확인됨" };
      } catch {
        // check directory
      }
    }
    return hasCreds
      ? { authReady: true, authHint: "Claude 설정 존재 (로그인 확인 권장: claude login)" }
      : { authReady: false, authHint: "로그인 필요: claude login" };
  }
  if (cliId === "codex") {
    const codexDir = cfg?.cliHomeAllowlist?.codexDir || path.join(os.homedir(), ".codex");
    const hasAuth = fs.existsSync(path.join(codexDir, "auth.json"));
    return hasAuth ? { authReady: true, authHint: "Codex auth.json 확인됨" } : { authReady: false, authHint: "로그인 필요: codex login" };
  }
  if (cliId === "gemini") {
    if (cfg?.geminiApiKey || process.env.GEMINI_API_KEY) {
      return { authReady: true, authHint: "Gemini API 키 확인됨" };
    }
    const geminiDir = cfg?.cliHomeAllowlist?.geminiDir || path.join(os.homedir(), ".gemini");
    const hasOauth =
      fs.existsSync(path.join(geminiDir, "oauth_creds.json")) ||
      fs.existsSync(path.join(geminiDir, "gemini-credentials.json"));
    return hasOauth
      ? { authReady: true, authHint: "Gemini CLI OAuth 인증 확인됨" }
      : { authReady: false, authHint: "로그인 필요: gemini 실행 후 Google 로그인" };
  }
  if (cliId === "ollama") {
    return { authReady: true, authHint: "로컬 모델 (API 키 불필요)" };
  }
  return { authReady: false, authHint: "수동 인증 확인 필요" };
}
