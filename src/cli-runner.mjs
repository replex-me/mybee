import { execFile, execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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
  const cacheKey = `${cfg?.cliHomeAllowlist?.claudeDir || ""}|${cfg?.cliHomeAllowlist?.codexDir || ""}|${hasClaudeTok ? "1" : "0"}`;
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
  const cacheKey = `${cfg?.cliHomeAllowlist?.claudeDir || ""}|${cfg?.cliHomeAllowlist?.codexDir || ""}|${hasClaudeTok ? "1" : "0"}`;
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
export async function runCliTurn({ cfg, cliId, prompt, brokerUrl, runToken, timeoutMs = 120000, signal, mockHandler = null }) {
  if (mockHandler) {
    return mockHandler({ cliId, prompt, brokerUrl, runToken });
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

    if (cliId === "ollama") {
      const args = ["run", process.env.MYBEE_OLLAMA_MODEL || process.env.AGENT_KERNEL_OLLAMA_MODEL || "llama3.2"];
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
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error("CLI turn aborted before start."));
      return;
    }

    const child = spawn(bin, args, {
      cwd,
      env,
      detached: true,
      stdio: ["pipe", "pipe", "pipe"],
    });

    const MAX_OUT = 2 * 1024 * 1024;
    let outBytes = 0;
    let errBytes = 0;
    const outChunks = [];
    const errChunks = [];
    let settled = false;

    const killGroup = () => {
      if (child.pid) {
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

    const onAbort = () => {
      killGroup();
      finish(new Error("CLI turn cancelled by kill switch."));
    };
    if (signal) signal.addEventListener("abort", onAbort, { once: true });

    const timer = setTimeout(() => {
      killGroup();
      finish(new Error(`CLI turn timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    const finish = (err, stdout = "", stderr = "") => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onAbort);
      if (err) reject(err);
      else resolve({ stdout, stderr });
    };

    child.stdout.on("data", (c) => {
      outBytes += c.length;
      if (outBytes <= MAX_OUT) outChunks.push(c);
    });
    child.stderr.on("data", (c) => {
      errBytes += c.length;
      if (errBytes <= MAX_OUT) errChunks.push(c);
    });
    child.on("error", (err) => finish(err));
    child.on("close", (code, sig) => {
      const stdout = Buffer.concat(outChunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      if (code === 0) {
        finish(null, stdout, stderr);
      } else {
        const msg = `CLI exited (${sig || code}) ${(stderr || stdout || "").slice(0, 400)}`.trim();
        finish(new Error(msg));
      }
    });

    if (stdinText) {
      child.stdin.write(stdinText);
    }
    child.stdin.end();
  });
}

function resolveExecutable(names, extraPaths) {
  const pathDirs = (process.env.PATH || "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin").split(":");
  for (const name of names) {
    for (const candidate of [...extraPaths, ...pathDirs.map((d) => path.join(d, name))]) {
      try {
        if (candidate && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          fs.accessSync(candidate, fs.constants.X_OK);
          return candidate;
        }
      } catch {
        // continue
      }
    }
  }
  return null;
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
  if (cliId === "ollama") {
    return { authReady: true, authHint: "로컬 모델 (API 키 불필요)" };
  }
  return { authReady: false, authHint: "수동 인증 확인 필요" };
}
