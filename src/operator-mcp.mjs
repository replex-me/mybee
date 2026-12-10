import { buildOverview } from "./overview.mjs";
import { listPolicyRules, revokePolicyRule } from "./policy.mjs";
import { dispatchJsonRpcWithBatch, dispatchMcpCommon } from "./shared.mjs";

const OPERATOR_TOOLS = [
  { name: "kernel_status", description: "로컬 에이전트 커널 전체 상태 및 미결재 건수 조회", inputSchema: { type: "object", additionalProperties: false, properties: {} } },
  { name: "kernel_inbox", description: "결재함(L2 대기 티켓) 목록 조회", inputSchema: { type: "object", additionalProperties: false, properties: { limit: { type: "integer" }, offset: { type: "integer" } } } },
  { name: "kernel_approve", description: "L2 결재 티켓 승인 및 결정론 실행", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, delayMs: { type: "number" }, expectedVersion: { type: "integer" } }, required: ["ticketId"] } },
  { name: "kernel_reject", description: "L2 결재 티켓 거절 및 GMA 반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { ticketId: { type: "string" }, reason: { type: "string" } }, required: ["ticketId"] } },
  { name: "kernel_run_bot", description: "특정 봇 실행 또는 Dry-Run 점검", inputSchema: { type: "object", additionalProperties: false, properties: { botId: { type: "string" }, dryRun: { type: "boolean" }, instruction: { type: "string" } }, required: ["botId"] } },
  { name: "kernel_undo", description: "L1 자동 실행 작업 1클릭 되돌리기", inputSchema: { type: "object", additionalProperties: false, properties: { undoId: { type: "string" } }, required: ["undoId"] } },
  { name: "kernel_memory_list", description: "GMA 판단 기준·예외 기억 조회", inputSchema: { type: "object", additionalProperties: false, properties: { scope: { type: "string" }, query: { type: "string" }, state: { type: "string" } } } },
  { name: "kernel_memory_search", description: "GMA 상황 회상(FTS5 트라이그램 + 그래프 확산 + gma-hub 연동)", inputSchema: { type: "object", additionalProperties: false, properties: { query: { type: "string" }, scope: { type: "string" }, limit: { type: "integer" } }, required: ["query"] } },
  { name: "kernel_memory_record", description: "GMA 기준·선호·반례 기록", inputSchema: { type: "object", additionalProperties: false, properties: { text: { type: "string" }, scope: { type: "string" }, kind: { type: "string" }, condition: { type: "string" } }, required: ["text"] } },
  { name: "kernel_memory_correct", description: "기존 GMA 기준 정정(이력 보존)", inputSchema: { type: "object", additionalProperties: false, properties: { id: { type: "string" }, text: { type: "string" }, condition: { type: "string" }, reason: { type: "string" } }, required: ["id", "text"] } },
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

async function handleSingleOperatorRpc(rpc, { db, cfg, broker, scheduler, gma, vault, adapterRegistry, listenPort, extHubPort = 0 }) {
  const common = dispatchMcpCommon(rpc, { name: "mybee-operator", version: "0.3.0" });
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
      const name = params.name;
      const args = params.arguments || {};
      let result;
      if (name === "kernel_status") result = await buildOverview({ db, cfg, broker, adapterRegistry, gma, listenPort, extHubPort });
      else if (name === "kernel_inbox") {
        const limit = Math.min(200, Math.max(1, Math.floor(Number(args.limit || 100) || 100)));
        const offset = Math.min(100_000, Math.max(0, Math.floor(Number(args.offset || 0) || 0)));
        result = broker.listInboxTickets({ limit, offset });
      }
      else if (name === "kernel_approve") {
        const approveOpts = { delayMs: args.delayMs ?? 0, actor: "mcp" };
        if (args.expectedVersion !== undefined) approveOpts.expectedVersion = args.expectedVersion;
        result = await broker.approveTicket(args.ticketId, approveOpts);
      }
      else if (name === "kernel_reject") result = broker.rejectTicket(args.ticketId, { reason: args.reason || "", actor: "mcp" });
      else if (name === "kernel_run_bot") {
        const safeInst = args.instruction !== undefined ? String(args.instruction).slice(0, 2000) : undefined;
        result = await scheduler.runBot(args.botId, { triggerType: "mcp", dryRun: Boolean(args.dryRun), userInstruction: safeInst });
      }
      else if (name === "kernel_undo") result = await broker.revertUndo(args.undoId);
      else if (name === "kernel_memory_list") result = gma.list({ scope: args.scope || "", query: args.query || "", state: args.state || "" });
      else if (name === "kernel_memory_search") {
        const clampedTopK = Math.min(50, Math.max(1, Math.floor(Number(args.limit || 10) || 10)));
        result = await gma.recallContext({ query: args.query, scope: args.scope || "", topK: clampedTopK });
      }
      else if (name === "kernel_memory_record") result = gma.record({ text: args.text, scope: args.scope || "global", kind: args.kind || "rule", condition: args.condition || "", source: "mcp", actor: "human" });
      else if (name === "kernel_memory_correct") result = gma.correct({ id: args.id, text: args.text, condition: args.condition, reason: args.reason || "MCP 정정", actor: "human" });
      else if (name === "kernel_policy_rules") result = listPolicyRules(db);
      else if (name === "kernel_policy_revoke") result = revokePolicyRule(db, args.ruleId, "mcp");
      else if (name === "kernel_adapters") result = adapterRegistry ? await adapterRegistry.detectAllAsync(cfg) : { defaultAdapter: cfg.runtimeDefault || "native", adapters: [] };
      else if (name === "kernel_kill_all") result = await scheduler.killAllBots("mcp");
      else throw new Error(`Unknown operator tool: ${name}`);

      const safeResult = vault ? vault.redactOutput(result) : result;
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
