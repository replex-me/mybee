import { preserveUnredactedMemoryFields } from "./gma-bridge.mjs";
import { buildOverview } from "./overview.mjs";
import { listPolicyRules, revokePolicyRule } from "./policy.mjs";
import { dispatchJsonRpcWithBatch, dispatchMcpCommon, httpError, sanitizeLine } from "./shared.mjs";

const OPERATOR_TOOLS = [
  { name: "kernel_status", description: "로컬 에이전트 커널 전체 상태 및 미결재 건수 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
  { name: "kernel_inbox", description: "결재함(L2 대기 티켓) 목록 조회", inputSchema: { type: "object", additionalProperties: false, properties: { limit: { type: "integer" }, offset: { type: "integer" } } } },
  { name: "kernel_approve", description: "L2 결재 티켓 승인 및 결정론 실행", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, delayMs: { type: "number" }, expectedVersion: { type: "integer" } }, required: ["ticketId"] } },
  { name: "kernel_reject", description: "L2 결재 티켓 거절 및 GMA 반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, reason: { type: "string" } }, required: ["ticketId"] } },
  { name: "kernel_run_bot", description: "특정 봇 실행 또는 Dry-Run 점검", inputSchema: { type: "object", additionalProperties: false, properties: { botId: { type: "string" }, dryRun: { type: "boolean" }, instruction: { type: "string" } }, required: ["botId"] } },
  { name: "kernel_undo", description: "L1 자동 실행 작업 1클릭 되돌리기", inputSchema: { type: "object", additionalProperties: false, properties: { undoId: { type: "string" } }, required: ["undoId"] } },
  { name: "kernel_memory_list", description: "GMA 판단 기준·예외 기억 조회", inputSchema: { type: "object", additionalProperties: false, properties: { scope: { type: "string" }, query: { type: "string" }, state: { type: "string" }, limit: { type: "integer" }, offset: { type: "integer" } } } },
  { name: "kernel_memory_search", description: "GMA 상황 회상(FTS5 트라이그램 + 그래프 확산 + gma-hub 연동)", inputSchema: { type: "object", additionalProperties: false, properties: { query: { type: "string" }, scope: { type: "string" }, limit: { type: "integer" } }, required: ["query"] } },
  { name: "kernel_memory_record", description: "GMA 기준·선호·반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { text: { type: "string" }, scope: { type: "string" }, kind: { type: "string" }, condition: { type: "string" } }, required: ["text"] } },
  { name: "kernel_memory_correct", description: "기존 GMA 기준 정정(이력 보존)", inputSchema: { type: "object", additionalProperties: false, properties: { id: { type: "string" }, text: { type: "string" }, condition: { type: "string" }, reason: { type: "string" } }, required: ["id"] } },
  { name: "kernel_policy_rules", description: "승격된 L1 신뢰 규칙 목록 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
  { name: "kernel_policy_revoke", description: "승격된 L1 신뢰 규칙 즉시 회수", inputSchema: { type: "object", additionalProperties: false, properties: { ruleId: { type: "string" } }, required: ["ruleId"] } },
  { name: "kernel_adapters", description: "런타임 어댑터(Native/Paseo/Hermes) 감지 및 상태 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
  { name: "kernel_kill_all", description: "전체 봇 비상 정지 및 모든 런타임 어댑터 실행 즉시 중단", inputSchema: { type: "object", additionalProperties: false, properties: { reason: { type: "string" } } } },
];

/**
 * Handle External Operator Control MCP (`/mcp`) JSON-RPC requests for the user's own CLI.
 * Exposes all 14 control tools with strict BlindVault output redaction.
 */
export async function handleOperatorMcp(payload, ctx) {
  return dispatchJsonRpcWithBatch(payload, (rpc) => handleSingleOperatorRpc(rpc, ctx), {
    protocolVersion: ctx?.protocolVersion,
  });
}

async function handleSingleOperatorRpc(rpc, { db, cfg, broker, scheduler, gma, vault, adapterRegistry, listenPort, extHubPort = 0, onEvent = null }) {
  const common = dispatchMcpCommon(rpc, { name: "mybee-operator", version: "0.3.1" });
  if (common.handled) return common.response;
  const { id, method, params } = common;

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: OPERATOR_TOOLS },
    };
  }
  if (method === "tools/call") {
    try {
      const name = String(params?.name || "");
      const toolDef = OPERATOR_TOOLS.find((t) => t.name === name);
      if (!toolDef) throw httpError(404, `Unknown operator tool: ${name}`);
      const args = validateOperatorToolArgs(toolDef, params?.arguments);
      const emit = (ev, data) => {
        if (typeof onEvent === "function") {
          const safeEv = vault
            ? ev.startsWith("policy.")
              ? vault.redactCaseInsensitive(data)
              : vault.redactOutput(data)
            : data;
          onEvent(ev, safeEv);
        }
      };

      let result;
      if (name === "kernel_status") result = await buildOverview({ db, cfg, broker, adapterRegistry, gma, vault, listenPort, extHubPort });
      else if (name === "kernel_inbox") {
        const limit = Math.min(200, Math.max(1, Math.floor(Number(args.limit ?? 100) || 100)));
        const offset = Math.min(100_000, Math.max(0, Math.floor(Number(args.offset ?? 0) || 0)));
        result = broker.listInboxTickets({ limit, offset });
      } else if (name === "kernel_approve") {
        let delayMs = 0;
        if (args.delayMs !== undefined) {
          if (typeof args.delayMs !== "number" || !Number.isFinite(args.delayMs) || args.delayMs < 0 || args.delayMs > 60000) {
            throw httpError(400, `Invalid delayMs (must be 0..60000): ${args.delayMs}`);
          }
          delayMs = Math.floor(args.delayMs);
        }
        const approveOpts = { delayMs, actor: "mcp" };
        if (args.expectedVersion !== undefined) approveOpts.expectedVersion = args.expectedVersion;
        result = await broker.approveTicket(args.ticketId, approveOpts);
      } else if (name === "kernel_reject") {
        result = broker.rejectTicket(args.ticketId, { reason: args.reason || "", actor: "mcp" });
      } else if (name === "kernel_run_bot") {
        if (args.dryRun !== undefined && typeof args.dryRun !== "boolean") {
          throw httpError(400, "Field 'dryRun' must be a boolean.");
        }
        const rawInst = args.instruction !== undefined ? String(args.instruction) : undefined;
        const safeInst =
          rawInst !== undefined
            ? String(
                vault ? (vault.redactSearchQuery ? vault.redactSearchQuery(rawInst) : vault.redactOutput(rawInst)) : rawInst,
              ).slice(0, 2000)
            : undefined;
        result = await scheduler.runBot(args.botId, { triggerType: "mcp", dryRun: Boolean(args.dryRun), userInstruction: safeInst });
      } else if (name === "kernel_undo") {
        result = await broker.revertUndo(args.undoId);
      } else if (name === "kernel_memory_list") {
        const limit = args.limit !== undefined ? Math.min(200, Math.max(1, Math.floor(args.limit))) : 50;
        const offset = args.offset !== undefined ? Math.min(100_000, Math.max(0, Math.floor(args.offset))) : 0;
        result = gma.redactMemoriesForDisplay(gma.list({ scope: args.scope || "", query: args.query || "", state: args.state || "", limit, offset }));
      } else if (name === "kernel_memory_search") {
        const q = String(args.query || "").trim();
        if (!q) throw httpError(400, "Field 'query' must not be empty.");
        const clampedTopK = Math.min(50, Math.max(1, Math.floor(Number(args.limit ?? 10) || 10)));
        result = gma.redactMemoriesForDisplay(await gma.recallContext({ query: q, scope: args.scope || "", topK: clampedTopK }));
      } else if (name === "kernel_memory_record") {
        result = gma.redactMemoriesForDisplay(gma.record({ text: args.text, scope: args.scope || "global", kind: args.kind || "rule", condition: args.condition || "", source: "mcp", actor: "human" }));
        emit("memory.updated", result);
      } else if (name === "kernel_memory_correct") {
        if (args.text === undefined && args.condition === undefined) {
          throw httpError(400, "Field 'text' or 'condition' is required for kernel_memory_correct.");
        }
        if (args.text !== undefined && !String(args.text).trim()) {
          throw httpError(400, "Field 'text' must not be empty for kernel_memory_correct.");
        }
        const existingMem = gma.getMemory(args.id);
        const preserved = preserveUnredactedMemoryFields(existingMem, vault, {
          text: args.text,
          condition: args.condition,
        });
        result = gma.redactMemoriesForDisplay(
          gma.correct({
            id: args.id,
            text: preserved.text,
            condition: preserved.condition,
            displayText: preserved.displayText,
            displayCondition: preserved.displayCondition,
            reason: args.reason || "MCP 정정",
            actor: "human",
          }),
        );
        emit("memory.updated", result);
      } else if (name === "kernel_policy_rules") {
        result = vault ? vault.redactCaseInsensitive(listPolicyRules(db)) : listPolicyRules(db);
      } else if (name === "kernel_policy_revoke") {
        result = vault ? vault.redactCaseInsensitive(revokePolicyRule(db, args.ruleId, "mcp")) : revokePolicyRule(db, args.ruleId, "mcp");
        emit("policy.updated", result);
      } else if (name === "kernel_adapters") {
        result = adapterRegistry ? await adapterRegistry.detectAllAsync(cfg) : { defaultAdapter: cfg.runtimeDefault || "native", adapters: [] };
      } else if (name === "kernel_kill_all") {
        const reason = args.reason ? sanitizeLine(String(args.reason), 240) : "";
        result = await scheduler.killAllBots("mcp", reason);
      }

      const safeResult = vault
        ? name.startsWith("kernel_policy_")
          ? vault.redactCaseInsensitive(result)
          : vault.redactOutput(result)
        : result;
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(safeResult, null, 2) }] },
      };
    } catch (err) {
      const rawErr = err?.message || String(err);
      const safeErr = String(vault ? vault.redactOutput(String(rawErr)) : rawErr);
      return {
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: safeErr }] },
      };
    }
  }
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

function validateOperatorToolArgs(toolDef, rawArgs) {
  const args = rawArgs === undefined || rawArgs === null ? {} : rawArgs;
  if (typeof args !== "object" || Array.isArray(args)) {
    throw httpError(400, `Arguments for ${toolDef.name} must be an object.`);
  }
  const props = toolDef.inputSchema?.properties || {};
  const clean = {};
  for (const k of Object.keys(args)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") {
      throw httpError(400, `Forbidden argument key '${k}'.`);
    }
    if (!Object.hasOwn(props, k)) {
      throw httpError(400, `Unknown argument '${k}' for ${toolDef.name}.`);
    }
    const spec = props[k];
    const val = args[k];
    if (val === undefined || val === null) continue;
    if (spec.type === "string" && typeof val !== "string") throw httpError(400, `Field '${k}' must be a string.`);
    if (spec.type === "boolean" && typeof val !== "boolean") throw httpError(400, `Field '${k}' must be a boolean.`);
    if (spec.type === "number" && (typeof val !== "number" || !Number.isFinite(val))) throw httpError(400, `Field '${k}' must be a finite number.`);
    if (spec.type === "integer" && (typeof val !== "number" || !Number.isInteger(val))) throw httpError(400, `Field '${k}' must be an integer.`);
    clean[k] = val;
  }
  for (const reqKey of toolDef.inputSchema?.required || []) {
    if (!Object.hasOwn(clean, reqKey) || (typeof clean[reqKey] === "string" && !clean[reqKey].trim())) {
      throw httpError(400, `Missing required field '${reqKey}' for ${toolDef.name}.`);
    }
  }
  return clean;
}
