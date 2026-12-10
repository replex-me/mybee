import { detectClis, detectClisAsync, runCliTurn } from "../cli-runner.mjs";
import { detectMailCalendarDrivers, detectMailCalendarDriversAsync } from "../capabilities/mail-drivers.mjs";
import { createHermesAdapter, detectHermes, detectHermesAsync } from "./hermes-adapter.mjs";
import { createPaseoAdapter, detectPaseo, detectPaseoAsync, PASEO_READONLY_MODES } from "./paseo-adapter.mjs";

export const VALID_RUNTIME_ADAPTERS = Object.freeze(["native", "paseo", "hermes", "auto"]);
export const SUPERVISED_NON_NATIVE_TRIGGERS = Object.freeze(new Set(["manual", "command"]));

function buildNativeStatus(clis) {
  const ready = clis.filter((c) => c.available && c.authReady);
  const availNames = clis.filter((c) => c.available).map((c) => c.id);
  return {
    id: "native",
    available: availNames.length > 0,
    clis,
    hint:
      availNames.length > 0
        ? `봉인된 네이티브 CLI 감지: ${availNames.join(", ")} (준비 ${ready.length}개)`
        : "네이티브 CLI 미감지",
  };
}

/**
 * Create the unified Runtime Adapter Registry (`native`, `paseo`, `hermes`).
 * Preserves sealed `native` sandbox as the default for unattended/untrusted bots,
 * while enabling optional interactive `paseo` and local/gateway `hermes` execution.
 *
 * @param {{ cfg?: object, paseoOpts?: object, hermesOpts?: object, nativeOpts?: object }} [opts]
 */
export function createRuntimeAdapterRegistry(opts = {}) {
  const nativeAdapter = {
    id: "native",
    runTurn: async ({ cfg, cliId, prompt, brokerUrl, runToken, timeoutMs, signal, bot }) =>
      runCliTurn({
        cfg,
        cliId,
        prompt,
        brokerUrl,
        runToken,
        timeoutMs,
        signal,
        bot,
        mockHandler: opts.nativeOpts?.mockHandler || null,
      }),
    cancelBotRuns: async () => 0,
    cancelAllRuns: async () => 0,
  };

  const paseoAdapter = createPaseoAdapter(opts.paseoOpts || {});
  const hermesAdapter = createHermesAdapter(opts.hermesOpts || {});

  const adapters = new Map([
    ["native", nativeAdapter],
    ["paseo", paseoAdapter],
    ["hermes", hermesAdapter],
  ]);

  /**
   * Synchronous adapter detection for `runDoctor`.
   * @param {object} cfg
   */
  function detectAll(cfg = {}) {
    const nativeStatus = buildNativeStatus(detectClis(cfg));
    const paseoStatus = detectPaseo(cfg);
    const hermesStatus = detectHermes(cfg);
    const drivers = detectMailCalendarDrivers(cfg);
    return {
      defaultAdapter: cfg?.runtimeDefault || "native",
      adapters: [nativeStatus, paseoStatus, hermesStatus],
      drivers,
    };
  }

  /**
   * Non-blocking adapter detection for API, Scheduler, and CLI.
   * @param {object} cfg
   */
  async function detectAllAsync(cfg = {}) {
    const [clis, paseoStatus, hermesStatus, drivers] = await Promise.all([
      detectClisAsync(cfg),
      detectPaseoAsync(cfg),
      detectHermesAsync(cfg),
      detectMailCalendarDriversAsync(cfg),
    ]);
    return {
      defaultAdapter: cfg?.runtimeDefault || "native",
      adapters: [buildNativeStatus(clis), paseoStatus, hermesStatus],
      drivers,
    };
  }

  /**
   * Resolve runtime adapter cleanly for a bot run.
   * Only explicitly supervised human triggers (`manual`, `command`) without untrusted taint may leave sealed `native`.
   * All other triggers (`cron`, `gateway:*`, `continuation`, `mcp`, `cli`, unspecified) and tainted sessions
   * are UNCONDITIONALLY pinned to sealed `native`, regardless of bot `runtime.adapter` or `MYBEE_RUNTIME_DEFAULT`.
   * Interactive supervised `auto` runs upgrade to `paseo` only when its daemon + a read-only-capable provider (`claude`) are ready.
   * Paid-risk `hermes` is NEVER auto-selected.
   *
   * @param {object} bot
   * @param {object} cfg
   * @param {{ adapters?: Array<object> } | Array<object>} [statuses]
   * @param {{ triggerType?: string, interactive?: boolean, hasUntrustedContext?: boolean }} [ctx]
   */
  function selectAdapter(bot, cfg = {}, statuses = null, ctx = {}) {
    const trigger = typeof ctx?.triggerType === "string" ? ctx.triggerType.trim().toLowerCase() : "";
    if (!SUPERVISED_NON_NATIVE_TRIGGERS.has(trigger) || ctx?.hasUntrustedContext) {
      return nativeAdapter;
    }

    const requested = String(bot?.config?.runtime?.adapter || cfg?.runtimeDefault || "native").trim().toLowerCase();
    if (requested === "auto") {
      const isInteractive = Boolean(ctx?.interactive || bot?.config?.runtime?.interactive);
      if (isInteractive) {
        const list = Array.isArray(statuses) ? statuses : statuses?.adapters || [];
        const paseo = list.find((a) => a?.id === "paseo");
        const targetProvider = String(bot?.config?.runtime?.provider || bot?.cliPrimary || "claude").trim().toLowerCase();
        const readonlySupported = Object.hasOwn(PASEO_READONLY_MODES, targetProvider);
        const providerOk =
          readonlySupported &&
          Array.isArray(paseo?.providers) &&
          paseo.providers.some((p) => String(p?.provider || "").toLowerCase() === targetProvider && p?.available);
        if (paseo?.available && paseo?.daemonRunning && providerOk) {
          return paseoAdapter;
        }
      }
      return nativeAdapter;
    }

    const chosen = adapters.get(requested);
    if (!chosen) {
      throw new Error(`Unsupported runtime adapter '${requested}'`);
    }
    return chosen;
  }

  async function cancelBotRuns(botId, cfg = {}) {
    const results = {};
    for (const [id, adapter] of adapters.entries()) {
      if (typeof adapter.cancelBotRuns === "function") {
        results[id] = await adapter.cancelBotRuns(botId, cfg);
      }
    }
    return results;
  }

  async function cancelAllRuns(cfg = {}) {
    const results = {};
    for (const [id, adapter] of adapters.entries()) {
      if (typeof adapter.cancelAllRuns === "function") {
        results[id] = await adapter.cancelAllRuns(cfg);
      }
    }
    return results;
  }

  return {
    adapters,
    detectAll,
    detectAllAsync,
    selectAdapter,
    cancelBotRuns,
    cancelAllRuns,
  };
}
