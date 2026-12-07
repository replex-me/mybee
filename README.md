# local-agent-kernel

> **내 PC·홈서버에 이미 설치·로그인해 둔 CLI(`claude`, `codex`, `gemini`, `ollama`)를 그대로 연결해 24시간 안전하게 굴리는 자립형 로컬 봇 운영 커널**

- **Zero External Dependencies**: 순수 Node.js(`>=22.13`) + 내장 `node:sqlite` WAL (`dependencies: {}`). Docker / PostgreSQL / Redis 불필요.
- **요금 폭탄 차단**: 0원 1차 필터(`NO_REPLY`) + 일일 호출 상한 + 연속 오류 3회 서킷 브레이커 + 기존 CLI 구독 재사용.
- **Blind Credential Vault**: 외부 서비스 비밀 키(메일·캘린더·API)는 CLI 프로세스에 0바이트 노출되며, 실행 순간에만 Broker가 주입하고 응답에서 자동 마스킹.
- **L0~L3 권한 사다리 + 1초 결재함**: 되돌릴 수 있는 `L1`은 자동 실행 + 1클릭 `Undo`, 되돌리기 어려운 `L2`만 멈춰 카드 1장(`Edit-in-Place` + 5초 취소 유예 + 승인 시 LLM 미호출 0.2초 결정론 실행), `L3`는 영구 차단.
- **Grounded Memory (GMA)**: 결재함에서의 `[수정 후 승인]`과 `[거절 + 이유]`가 반례·적용 조건·정정으로 자동 저장되어 쓸수록 실수가 줄어듭니다.

## 3분 시작하기

```bash
git clone <repo> && cd local-agent-kernel
node ./bin/agent-kernel.mjs init
node ./bin/agent-kernel.mjs detect
node ./bin/agent-kernel.mjs doctor
AGENT_KERNEL_PASSWORD='your-strong-password' node ./bin/agent-kernel.mjs start
```

브라우저에서 `http://127.0.0.1:4380/` 을 열거나, 원격 접속은 Tailscale Serve HTTPS(`tailscale serve --bg --https=4380 4380`) 뒤에 붙이세요.

## 자신의 터미널 CLI에서 봇 원격 조종하기 (Operator MCP)

`POST http://127.0.0.1:4380/mcp` (Authorization: `Bearer $AGENT_KERNEL_MCP_TOKEN`)에 연결하면 `kernel_status`, `kernel_inbox`, `kernel_approve`, `kernel_reject`, `kernel_run_bot`, `kernel_undo`, `kernel_memory_list` 도구를 쓸 수 있습니다.
