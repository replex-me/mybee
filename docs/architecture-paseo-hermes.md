# MyBee — Control Plane · Runtime Adapter · 선언형 정책 관문 아키텍처

> **핵심 원칙:** Paseo와 Hermes 등 외부 도구는 **읽기·계획 및 채널 계층**으로 연결하고, **권한(L0–L3)·결재함·비밀(Blind Vault)·근거 기반 기억(GMA)·오염 차단(Taint)·전역 킬 스위치의 단일 정본**은 [MyBee](..)가 독점합니다.

---

## 1. 3계층 구조와 단일 정본 경계

```text
[메신저·외부 채널] Hermes Gateway(실험적 계약) / Telegram·Slack·Discord·WhatsApp
        │  POST /api/gateway/inbound (전용 MYBEE_GATEWAY_WEBHOOK_TOKEN, 자동 tainted 태깅)
        ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Layer 1 · Control Plane (유일 정본: MyBee)                                  │
│  - L0–L3 권한 사다리 · Action Inbox(2계층 결재 + 5초 유예 + 무LLM 결정론 실행) │
│  - Blind Vault (age + Keychain, 자식 프로세스·프로브 환경 비밀 0바이트)     │
│  - GMA (SQLite FTS5 + 그래프 + gma-hub, 후보 격리) · Taint 추적 · 전역 정지 │
│  - BotScheduler (0원 Stage-1 필터 · 일일 예산 · 서킷브레이커 · Kill Top Bar) │
└───────────────────────────────┬────────────────────────────────────────────┘
                                │ 용도별 어댑터 선택 (비감독·오염 실행은 Native 고정)
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
[Sealed Native (기본·실행 정본)] [Paseo (대화형 읽기·계획)] [Hermes (실험적 로컬/채널)]
 - ../src/cli-runner.mjs        - paseo-adapter.mjs      - hermes-adapter.mjs
 - /broker/mcp 도구 단일 경로    - claude --mode plan 전용 - 루프백/ollama 기본 강제
 - manual/command 외 무조건 강제 - 빈 0700 --cwd 임시 격리 - 자체 memory·cron 비활성
 - 셸 차단 (--tools "")         - 공유 브라우저 인계 L2     - /broker/mcp 격리 YAML
        │                                               │
        └───────────────────────┬───────────────────────┘
                                │ 모든 외부 실행은 Broker MCP 단일 경로로만 통과
                                ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Layer 3 · Capabilities & 선언형 정책 관문 · 메일/캘린더 드라이버            │
│  - 내장 도구 (files / web.fetch_feed / memory / system / browser.paseo_*) │
│  - Mail/Calendar Drivers (mail-drivers.mjs: gws + himalaya + local)        │
│  - Restricted CLI Driver (upstream-proxy.mjs: 무셸 execFile + Vault 주입)   │
│  - Policy-Gated Upstream MCP Proxy (미선언 L3 · 기본 SSRF 차단 · 오류 마스킹)│
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. 왜 네이티브 실행부를 유지하고 역할을 분리했는가

1. **보안 경계 보전**: [cli-runner.mjs](../src/cli-runner.mjs)는 `claude --restricted --tools "" --strict-mcp-config --no-session-persistence` 및 `codex shell_tool=false -s read-only`, 최소 환경변수, 프로세스 그룹 `SIGKILL`로 `/broker/mcp` 단일 경로를 강제합니다. **실제 외부 영향 작업(`/broker/mcp` 호출 및 L2 결재 생성)은 봉인된 `native` 어댑터가 기본 실행 정본**입니다.
2. **허용 트리거 화이트리스트 & 오염 차단**: [registry.mjs](../src/adapters/registry.mjs)의 `selectAdapter()`는 **감독형 인간 실행 화이트리스트(`manual`, `command`)이면서 비오염 세션(`!hasUntrustedContext`)인 경우에만** 비-native 어댑터 선택을 허용합니다. 무인 `cron` · 외부 메신저 `gateway:*` · 승인 후 자동 이어받기 `continuation` · `mcp` · `cli` 트리거뿐 아니라 Stage-1 외부 필터 오염(`stage1_filter`)·공유 다이제스트(`sharedDigests`, 현지 자정 UTC ISO 비교 `localDayStartIso`)·원격 `gma-hub` 기억·오염된 최근 실행 이력(`recentRuns` `hasTaintedSource`) 등 직간접 외부 맥락이 포함된 실행은 봇 YAML의 `runtime.adapter`나 `MYBEE_RUNTIME_DEFAULT`와 무관하게 **무조건 봉인된 `native`로 고정**됩니다([scheduler.mjs](../src/scheduler.mjs)).
3. **Paseo 대화형 읽기·분석·계획 전용 경계**: Paseo CLI에는 실행별 `--mcp-config` 주입 플래그가 없고 `--mode plan`은 `claude` 공급자만 지원합니다(`codex`/`pi` 미지원). 따라서 [paseo-adapter.mjs](../src/adapters/paseo-adapter.mjs)는:
   - `PASEO_READONLY_MODES = { claude: "plan" }` 허용표로 `claude` 외 공급자를 fail-closed 거부합니다.
   - 별도 `workspace` 지정이 없으면 빈 `0700` 임시 작업 디렉터리를 생성해 `--cwd`로 격리한 뒤 종료 시 삭제합니다.
   - `/broker/mcp` 실행 토큰이나 관리자 토큰을 `--env` CLI 인자에 절대 넘기지 않습니다(`ps` 노출 차단).
   - 실제 Paseo 0.20.3 CLI 동작에 맞춰 `paseo run --no-wait --json --mode plan --label kernel-run=<id>` → `paseo wait <agentId> --timeout <sec> --json` 2단계로 실행합니다.
     - `wait` 출력 JSON이 계획 승인 대기(`status === "permission"`, `message` 끝이 `: plan` — Claude `ExitPlanMode`)인 경우 `paseo logs <agentId> --tail 20 --filter tools --json`에서 `detail.type === "plan"` 본문을 추출(미존재 시 `--filter text` 폴백)한 뒤 **반드시 `paseo stop <agentId>`로 에이전트를 정지**(계획 자동 승인 없음)합니다. 본문을 추출했으면 결과를 반환하고, 두 로그 모두 비어 본문을 얻지 못하면 오류를 반환합니다.
     - `wait`가 `idle`이면 `paseo logs <agentId> --tail 20 --filter text --json`에서 `assistant_message` 텍스트를 추출합니다.
     - 그 외 비-`idle` 상태(`timeout`, 비-plan `permission`, `error`, `running` 또는 파싱 실패 — Paseo `wait`는 이 상태들도 종료 코드 0으로 반환)는 **즉시 `paseo stop <agentId>`**(ID 미수신 시 `paseo ls --global --label kernel-run=<id> --json` 폴백)를 호출한 뒤 오류를 반환합니다.
4. **Hermes 어댑터 실험적 계약 안내**: `hermes` CLI는 현재 검증 대상 기기에 미설치 상태이므로, [hermes-adapter.mjs](../src/adapters/hermes-adapter.mjs)의 실행 플래그(`chat --oneshot --quiet --format stream-json`)와 `buildHermesGatewayConfig()`의 `gateway.mode: relay_only` / `webhook` 키는 **실바이너리 설치 후 `hermes --help`·스키마 대조가 필요한 실험적 계약**으로 다룹니다.
5. **단독 자립성 및 비차단 상태 점검**: `package.json` `dependencies: {}` 제로 의존성을 유지하며, CLI `runDoctor`는 동기, HTTP `GET /api/doctor`는 이벤트 루프 블로킹을 피하기 위해 [doctor.mjs](../src/doctor.mjs)의 `runDoctorAsync`를 사용합니다.

---

## 3. 보안·운영 불변식 (Split-Brain 차단 6원칙)

| 위험 | 구현된 방어 기제 | 근거 코드 |
|---|---|---|
| **자기 승인 (L2 우회)** | Paseo `--mode plan` 읽기 전용(토큰 인자 미주입)·Hermes `HERMES_HOME/config.yaml`·`buildHermesGatewayConfig()` 모두 관리자 `/mcp`(`MYBEE_MCP_TOKEN`)를 절대 노출하지 않음 | [paseo-adapter.mjs](../src/adapters/paseo-adapter.mjs), [hermes-adapter.mjs](../src/adapters/hermes-adapter.mjs) |
| **진단 프로브 비밀 유출** | `native`·`hermes`·`gws`·`himalaya` 모든 `--version` / Keychain 감지 프로브에 `buildSanitizedCliEnv(cfg)`만 전달 | [cli-runner.mjs](../src/cli-runner.mjs), [mail-drivers.mjs](../src/capabilities/mail-drivers.mjs) |
| **3중 기억/스케줄 분산** | Hermes 게이트웨이·격리 설정에서 `memory.enabled: false`, `cron.enabled: false` 강제 → GMA와 `BotScheduler`만 정본 | [hermes-adapter.mjs](../src/adapters/hermes-adapter.mjs), [scheduler.mjs](../src/scheduler.mjs) |
| **유료 API 비용 폭주** | `MYBEE_HERMES_ALLOW_API=1` 없이는 비루프백 엔드포인트 설정·실행 거부 (`ollama` 또는 루프백만 허용) | [config.mjs](../src/config.mjs), [hermes-adapter.mjs](../src/adapters/hermes-adapter.mjs) |
| **토큰 권한 혼선 · 입력 오염** | `gatewayToken`은 UI/API/MCP 토큰과 분리 강제, 미설정 시 `503`, `gateway:*` 및 Stage-1 필터 오염 시 세션에 `taintedSources` 기록 후 `native` 고정 | [config.mjs](../src/config.mjs), [server.mjs](../src/server.mjs), [scheduler.mjs](../src/scheduler.mjs) |
| **전역 킬 스위치 일관성** | Control Plane 상단 Kill Bar·사이드바 비상 정지 버튼·설정 화면 2단계 해제 · `POST /api/kill-all` · `POST /api/revive-all` · MCP `kernel_kill_all`이 전 봇 잠금 + 활성 컨트롤러 abort + `paseo stop` + L2 카운트다운 `pending` 복귀를 일괄 수행 | [app.js](../ui/app.js), [scheduler.mjs](../src/scheduler.mjs), [broker.mjs](../src/broker.mjs) |

---

## 4. 메일·캘린더 듀얼 드라이버 (`gws` + `himalaya`) & 선언형 정책 관문

### 메일·캘린더 드라이버 ([mail-drivers.mjs](../src/capabilities/mail-drivers.mjs))
- **`gws` (Google Workspace Gmail / Calendar)**:
  - 메일 조회: `gws gmail +triage --max=... --format=json --labels` (`--flag=value` 형식으로 옵션 인젝션 차단)
  - 메일 발송(`mail.send`, L2 승인 후 결정론 실행): `0700` 임시 디렉터리에 `0600` RFC 5322 UTF-8 `.eml`을 생성해 `gws gmail users messages send --params={"userId":"me"} --json={} --upload=<eml> --upload-content-type=message/rfc822 --format=json`으로 전달(`ps` argv에 수신자·제목·본문 비노출)
  - 캘린더 조회/생성: `gws calendar +agenda` / `gws calendar +insert` (`--calendar=...`, `--summary=...`, `--attendee=...` `=` 형식 + 단일 이메일 정규식 `-` 선두 거부)
- **`himalaya` (표준 IMAP / SMTP)**:
  - 메일 조회: `himalaya envelope list --folder=... --page=1 --page-size=... --output=json [--account=...]`
  - 메일 발송: `template send` 대신 원본 RFC 5322를 전송하는 **`himalaya message send`**를 사용하고, MML 첨부 지시문(`<#part` / `<#multipart`)을 `assertNoMmlDirective()`로 차단하며 [risk.mjs](../src/risk.mjs)가 L2 결재 카드에 `suspicious_mml_attachment` 경고를 표시합니다(기기 미설치로 계약/단위 테스트 검증).
- **`auto` 선택 우선순위**: 메일은 `gws` → `himalaya` → `local`, 캘린더는 `gws` → `local`.

### 선언형 정책 관문 & 공유 브라우저 ([upstream-proxy.mjs](../src/capabilities/upstream-proxy.mjs), [paseo-browser.mjs](../src/capabilities/paseo-browser.mjs))

1. **Restricted CLI Driver (`createRestrictedCliCapability`)**: `execFile`(`shell: false`) 고정 인자 호출 + 실행 순간 Blind Vault 비밀 주입 + 출력 마스킹·`taintExcerpt` 생성.
2. **Policy-Gated Upstream MCP Proxy (`createUpstreamMcpCapabilities`)**: 명시 선언된 도구만 허용(미선언 L3 차단), 기본 L2 + `untrustedOutput: true`, **기본 활성(`true`) `allowPublicSsrfCheck`**로 내부망(`127.0.0.1` 등) SSRF 차단(로컬 의도 대상만 명시적 `false` 해제), `rpc.error` 포함 모든 출력 Blind Vault 마스킹.
3. **공유 브라우저 인계 (`browser.paseo_*`)**: `browser.paseo_list_tabs`(L0), `browser.paseo_snapshot`(L0 + `untrustedOutput: true`), `browser.paseo_handoff`(L2 — 보안문자·결제 앞 사람 인계, 자동 우회 없음).
