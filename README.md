# MyBee

> **내 PC·홈서버에 이미 설치·로그인해 둔 AI CLI(`claude`, `codex`, `gemini`, `ollama`)와 이미 사용 중인 빅테크 봇(Claude Duet·Gemini·ChatGPT·Grok 등)·폐쇄형 생활 앱(Meta Muse·Pickle)을 단일 기억(GMA)·결재함·브리핑 허브로 통합하는 오픈소스 Sovereign Operating Hub**

모델의 능력이 커져도 사용자의 실제 맥락과 기준·반례를 저절로 알아차리지는 못합니다.  
**MyBee**는 **외부 npm 의존성 0개(`dependencies: {}`)**, **내장 `node:sqlite` WAL**, **L0–L3 권한 사다리**, **Blind Vault**, **상황 맥락 조립(`ContextAssembler`)**, **근거 기반 기억(`GMA`)**을 하나로 통합한 오픈소스 로컬 에이전트 컨트롤 플레인 및 Capability Broker입니다.

---

## 핵심 아키텍처 및 기능

1. **봉인된 기본 실행 정본 + 선택적 어댑터 (`Native` / `Paseo` / `Hermes`)**  
   무인 `cron`·메신저 `gateway:*`·자동 후속 실행 `continuation`·`mcp` 및 외부 오염 입력(`hasUntrustedContext`)이 포함된 실행은 `runtime.adapter` 설정과 무관하게 **항상 `cli-runner.mjs` 봉인 실행(셸 차단 `claude --tools "" --strict-mcp-config`, `codex shell_tool=false -s read-only`, `/broker/mcp` 단일 경로)**으로 고정됩니다. 사람이 감시하며 오염되지 않은 대화형 실행(`manual`, `command`)에 한해 읽기·분석·계획은 `Paseo`(`claude --mode plan`, 빈 `0700` `--cwd` 격리, `run --no-wait`→`wait` status 검사→`stop`/`logs`, 토큰 argv 비노출), 멀티 메신저 입출력 및 로컬 루프백 모델은 `Hermes`(실험적 계약)로 선택 연결할 수 있습니다([상세 아키텍처](./docs/architecture-paseo-hermes.md), [Control Plane 매트릭스](./docs/control-plane-matrix.md)).
   - *CLI 지원 범위*: Native는 `claude`·`codex`·`gemini`(격리 `GEMINI_CLI_HOME` + `--admin-policy` + `-o json` 도구 사용 감사)에서 `/broker/mcp` 전체 도구를 지원하고, `ollama`는 텍스트 프롬프트/로컬 티어(`allowCloud: false` 격리 지원), `cli.primary: auto`는 도구 필요 여부·`allowCloud` 경계에 따라 자동 라우팅합니다. Paseo는 현재 `claude` `--mode plan`만 허용합니다.
2. **External Cloud Bot Hub (`/ext/mcp` 분리 포트) + 폐쇄형 앱 Handoff (`handoff.app_action`)**  
   - **완전 분리 리스너 (`MYBEE_EXT_HUB_PORT`)**: 메인 운영자 `/mcp` 포트와 완전히 분리된 별도 포트에서 `/ext/mcp`(MCP `2025-03-26` / `2025-06-18` Streamable HTTP)를 제공합니다. 메인 포트가 비인증 로컬 모드여도 외부 허브는 항상 봇별 `mb_ext_*` Bearer 토큰과 범위 제한을 fail-closed 강제합니다.
   - **허용 5대 허브 도구**: `hub_status`, `hub_recall_principles`(엄격 스코프 격리 + 최근 24시간 결재 환류), `hub_propose_action`(L2 결재함 등록 전용, L1 승격·L3·파일삭제·재시작 영구 차단), `hub_add_briefing`(`ext_bot` 오염 격리 브리핑), `hub_propose_memory`(`candidate` 격리 저장).
   - **폐쇄형 앱 Handoff (`handoff.app_action`)**: Meta Muse·Pickle 등 외부 MCP가 없는 앱은 인바운드 브리핑 수집과 아웃바운드 1탭 지시문(+GMA 기준 포함) 복사·HTTPS 열기·완료 확인 결재로 통합합니다.
2. **단일 Control Plane 웹 콘솔 (`Zero-XSS` · `strict CSP`)**  
   - **Editorial Daylight / 다크 모드 + 접이식 사이드바 레일 + `⌘K` 빠른 이동**
   - **홈 결재 대기함 & 인라인 요청 입력기**: 봇 선택, Dry-Run, 바로 실행(`POST /api/command`)
   - **분할 워크스페이스**: 왼쪽 실행 과정(`steps`)·회상 기억 근거(`recalledMemories`)·비신뢰 출처(`taintedSources`), 오른쪽 작업 캔버스(메일 `Edit-in-Place`·비밀 마스킹 확인·`browser.paseo_handoff`·일정 제안·일반 L2 카드·거절 반례 기록)
   - **브리핑 모달 + ₩0 필터 깔때기 + 1클릭 Undo**: 실제 DB 집계 기반 절감 지표와 1클릭 되돌리기
   - **루틴 · 기억(GMA) · 4탭 설정 모달**: 최근 7회 결과 점, 정책 단방향 잠금, 기억 4탭(`전체`/`사용 중`/`새로 확인`/`충돌`) 양자 해소·외부 봇 제안 출처 배지·직전 자동 학습 되돌리기, **외부 봇 허브**(토큰 1회 발급·SSE 점등·폐기)·메신저/푸시/커넥터 승격 임대·실시간 `doctor`
   - **전역 비상 정지 Top Bar + 2단계 해제 & 전역 5초 유예 바 + `Esc` 취소**: 기존 비활성/개별 정지 봇 상태를 보존한 채 일괄 정지 및 재가동
   - **Calm PWA + 정확한 `/?ticket=<id>` 딥링크**: 상단 접이식 **오늘의 브리핑 바**(1탭 후속 지시), `ntfy` 딥링크(`MYBEE_PUBLIC_URL`), 14일 `HttpOnly` 기기 기억 쿠키, 정적 셸 `sw.js`를 제공합니다.
3. **메일·캘린더 듀얼 드라이버 (`gws` + `himalaya`) · 선언형 정책 관문 · 공유 브라우저**  
   - **메일/캘린더**: `gws`(Google Workspace Gmail/Calendar — 메일 발송은 `0600` RFC 5322 `--upload`, 기타 인자 `--flag=value`)와 `himalaya`(IMAP/SMTP — 원본 RFC 5322 `message send` + `<#part` MML 첨부 차단, L2 결재 카드 경고) 및 로컬 outbox/calendar 폴백을 지원합니다.
   - **선언형 커넥터 (`connectors.json`) · 정책 관문 · 브라우저**: Playwright MCP·Notion·GitHub·Apple Shortcuts 등을 `connectors.json`으로 선언하면 소유자/권한(`chmod 600`)·절대경로·`-` 인자주입 차단·BlindVault 키 치환·SHA-256 변경 재승인 잠금 검증 후 Broker에 자동 등록합니다([예시 레시피](./docs/connectors.example.json)). Paseo 공유 브라우저 인계(`browser.paseo_handoff`)도 동일 L2 Inbox를 사용합니다.
4. **0원 1차 필터 + 예산 가드**  
   상태 변화가 없으면 Stage-1 필터(`filter.mjs`)가 `NO_REPLY`를 반환해 LLM 호출·토큰 비용 `0원`으로 끝냅니다. 일일 호출 상한(`daily_run_cap`)과 연속 오류 서킷 브레이커(`max_consecutive_errors`)로 폭주를 막습니다.
5. **Blind Credential Vault (`age` 암호화 + macOS Keychain)**  
   메일·API 비밀 키는 CLI 프로세스 환경에 단 1바이트도 들어가지 않습니다. 실제 실행 순간에만 Broker가 복호화해 주입하고, 출력·DB 저장 요약·HTTP/MCP 오류 메시지에서 원문/URL인코딩/Base64를 자동 마스킹합니다.
6. **L0–L3 권한 사다리 + 1초 결재함**
   - `L0` (조회·기억 회상): 자동 실행
   - `L1` (가역 쓰기·노트·브리핑): 자동 실행 + `undo_log` 기반 **1클릭 Undo**
   - `L2` (메일 발송·파일 삭제·서비스 재시작·일정 제안·브라우저 인계): 실행 즉시 멈추고 결재 카드 생성 → 카드 안에서 직접 수정(`Edit-in-Place`) + **5초 취소 유예** + 승인 시 **LLM 재호출 없는 결정론 실행**
   - `L3` (메일 영구 삭제 등): 영구 하드락(재설정·규칙 승격 불가)
7. **상황 맥락 인지 + 근거 기반 기억 (Context + GMA)**
   - **실행 전 맥락 조립(`ContextAssembler`)**: 현지 날짜·시각, 상황별 GMA 회상, 최근 실행, 최근 결재 사유, 브리핑, 다단계 이어받기(`continue_on_approve`)를 통합 조립합니다.
   - **FTS5 Trigram + 다중 홉 그래프 회상**: 3자 이상 트라이그램과 2자 한국어 폴백, `gma_links` 그래프 확산 및 상충 규칙 감지를 지원합니다.
   - **수정/거절 즉시 학습 & 후보 격리(Anti-Poisoning)**: 수정 차분(`summarizePayloadDiff`) 및 거절 반례를 기록하고, 봇이 제안한 기억은 사람이 `[채택]`하기 전까지 격리합니다.

---

## 요구 사항

- POSIX 운영체제 (macOS 또는 Linux)
- Node.js `>= 22.13.0` (내장 `node:sqlite` + FTS5 trigram 사용, npm 런타임 의존성 0개)
- 시스템 Python 3 (`python3 -I` — 작업폴더 `dirfd` / `O_NOFOLLOW` / `flock` 기반 TOCTOU·심볼릭 링크·원자적 파일 이동/잠금 격리용)
- 선택 사항:
  - AI CLI: `claude`, `codex`, `gemini`, `ollama` 중 1개 이상 (`claude`·`codex`·`gemini`·`ollama` 모두 Native 실행 및 설치 감지 지원)
  - 암호화 Vault: `age` / `age-keygen` (`brew install age`)

---

## 3분 빠른 시작

```bash
git clone https://github.com/replex-me/mybee.git
cd mybee

# 1. ~/.mybee 초기화 및 스타터 봇 5종 복사
node ./bin/mybee.mjs init

# 2. 필수 인증 환경 변수 설정 (최소 8자 이상 필수, 두 토큰은 서로 다른 값 사용)
export MYBEE_PASSWORD='change-this-strong-password'
export MYBEE_MCP_TOKEN='change-this-distinct-mcp-token'

# 3. 설치된 AI CLI 감지 및 보안·권한·SQLite·필터 자가 진단
node ./bin/mybee.mjs detect
node ./bin/mybee.mjs doctor

# 4. 운영 콘솔 & 스케줄러 시작
node ./bin/mybee.mjs start
```

브라우저에서 `http://127.0.0.1:4380/` 을 열면 MyBee Control Plane(홈·분할 워크스페이스·브리핑·루틴·기억·설정)을 바로 사용할 수 있습니다.  
원격 접근이 필요할 때는 **루프백 바인드를 유지한 채** Tailscale Serve HTTPS 뒤에 연결하세요:

```bash
tailscale serve --bg --https=4380 4380
```

---

## 내 Claude Code / Codex CLI 연결하기 (`Operator MCP`)

내 터미널에서 쓰는 Claude Code나 Codex CLI에 MyBee `/mcp` 엔드포인트를 붙이면 대화 중에 바로 미결재 티켓 확인, 승인/거절, 봇 실행, GMA 검색·정정, 정책 회수, 비상 정지가 가능합니다.

```bash
node ./bin/mybee.mjs mcp-config
```

제공되는 Operator MCP 도구 (14종):
- `kernel_status`, `kernel_inbox`, `kernel_approve`, `kernel_reject`, `kernel_run_bot`, `kernel_undo`
- `kernel_memory_list`, `kernel_memory_search`, `kernel_memory_record`, `kernel_memory_correct`
- `kernel_policy_rules`, `kernel_policy_revoke`
- `kernel_adapters`, `kernel_kill_all`

> **보안 원칙:** `MYBEE_MCP_TOKEN`(`/mcp`)은 운영자 CLI 전용입니다. Paseo CLI 인자·Hermes 게이트웨이·외부 메신저 LLM에는 절대 노출하지 않으며, 메신저 유입에는 `/api/gateway/inbound`와 전용 `MYBEE_GATEWAY_WEBHOOK_TOKEN`만 사용합니다. 또한 모든 CLI `--version` 감지 프로브도 `buildSanitizedCliEnv` 최소 환경으로 실행됩니다.

---

## CLI 명령어 요약

| 명령어 | 설명 |
|---|---|
| `init` | `~/.mybee` 생성 및 스타터 봇(`bots/`) 배치 |
| `detect` | 설치된 로컬 CLI 감지 (`claude`, `codex`, `gemini`, `ollama`) |
| `adapters` | `native` · `paseo` · `hermes` 런타임 어댑터 및 드라이버 상태 JSON 조회 |
| `doctor` | 루프백 바인드, 권한(`0700`/`0600`), 심볼릭링크 탈출, WAL, 필터, `age` 볼트, 어댑터 검사 JSON 출력 |
| `mcp-config` | Claude/Codex `/mcp`, Hermes 게이트웨이 YAML, Paseo 연동 스니펫 생성 |
| `start` | HTTP UI/API + `/mcp` + `/broker/mcp` + 크론 스케줄러 시작 |
| `run <botId> [지시]` | 특정 봇 1회 실행 |
| `dry-run <botId> [지시]` | 외부 변경 없이 예상 L0/L1/L2 동작 시뮬레이션 |
| `inbox` / `approve <id>` / `reject <id> [사유]` | L2 결재함 조회·승인·거절(GMA 반례 저장) |
| `undo <undoId>` | L1 자동 실행 작업 1클릭 되돌리기 |
| `memory <list\|search\|record\|correct\|withdraw>` | GMA 기억 조회·검색·기록·정정·철회 |
| `policy <list\|revoke <id>>` | 승격된 L1 신뢰 규칙 조회·회수 |
| `vault <list\|set <key>>` | Blind Vault 키 목록 조회 및 stdin/env 기반 `age` 암호화 저장 |

---

## `bot.yaml` 선언 구조

```yaml
id: mail-triage
name: 메일 감시 및 초안 비서
role: "미열람 메일 분류·초안 작성, 외부 발송은 L2 결재 요청"
enabled: false
cli:
  primary: claude
  fallback: codex
trigger:
  cron: "*/10 * * * *"
  # filter: ./filter.mjs      # (선택) server-watch/file-janitor/rss-grants-watch처럼 'NO_REPLY' 반환 시 CLI 호출 0회
budget:
  max_cli_runs_per_day: 24
  max_tool_calls_per_run: 8
  max_consecutive_errors: 3
memory:
  scope: bot:mail-triage
  inject_top_k: 8
capabilities:
  - name: mail.list_unread
    level: L0
  - name: memory.recall
    level: L0
  - name: context.recent_activity
    level: L0
  - name: mail.save_draft
    level: L1
  - name: mail.send
    level: L2
  - name: mail.delete_forever
    level: L3
output:
  digest_slot: morning
```

봇에 선언되지 않은 capability는 Broker가 **fail-closed (`L3`)** 로 거부합니다. 또한 `bot.yaml`이나 UI 정책 조정으로도 capability의 `defaultLevel`보다 낮은 수준(예: `mail.send`를 `L1`으로)이나 `L3` 해제는 불가능합니다.

---

## 스타터 봇 및 0원 필터

- `bots/server-watch`: 호스트 `/` 여유 용량 및 1분 loadavg 점검 (`filter.mjs` 내장, 이상 없으면 `NO_REPLY`)
- `bots/file-janitor`: `workspace/inbox` 정규 파일 목록 해시 변화 감시 (`filter.mjs` 내장) → 분류/노트(`L1+Undo`) 및 삭제(`L2`)
- `bots/rss-grants-watch`: 허용된 도메인·피드 URL의 신규 공고 해시 비교(`filter.mjs` 내장) → 브리핑 정리
- `bots/mail-triage`: 미열람 메일 분류·라벨·초안(`L1`) 및 외부 발송(`L2`)
- `bots/daily-brief`: 일정·메일·최근 활동을 모아 정시 브리핑 작성

---

## 주요 환경 변수

모든 환경 변수는 `MYBEE_*`를 기본으로 사용하며, 기존 환경과의 호환을 위해 `AGENT_KERNEL_*` 접두사 폴백도 자동 지원합니다.

| 변수 | 기본값 | 설명 |
|---|---|---|
| `MYBEE_HOST` | `127.0.0.1` | 바인드 호스트 (원격 plain HTTP 차단) |
| `MYBEE_PORT` | `4380` | HTTP 서버 포트 |
| `MYBEE_USER` | `admin` | UI 로그인 기본 사용자명 |
| `MYBEE_PASSWORD` | — | UI 로그인 비밀번호 (`API_TOKEN`과 둘 중 하나 필수) |
| `MYBEE_API_TOKEN` | — | REST API Bearer 토큰 |
| `MYBEE_MCP_TOKEN` | — | `/mcp` 전용 토큰 (UI/API 토큰과 반드시 분리) |
| `MYBEE_ALLOWED_ORIGINS` | `""` | Tailscale/Caddy 등 추가 허용 HTTPS Origin (쉼표 구분, `*` 금지) |
| `MYBEE_ALLOWED_HOSTS` | `""` | DNS 리바인딩 방어용 추가 허용 `Host` 헤더 |
| `MYBEE_GMA_MCP_URL` | `""` | 외부 `gma-hub` `/mcp` URL (선택) |
| `MYBEE_GMA_MCP_TOKEN` | `""` | 외부 `gma-hub` Bearer 토큰 (원격 호스트 시 `https://` 필수) |
| `MYBEE_NTFY_URL` | `""` | L2 결재 알림용 `ntfy` URL (민감 내용 없이 딥링크만 푸시) |
| `MYBEE_PUBLIC_URL` | `""` | 모바일 PWA 및 `ntfy` 딥링크(`/?ticket=...`)용 공개 HTTPS URL |
| `MYBEE_EXT_HUB_PORT` | `0` | 외부 봇 허브(`/ext/mcp`) 전용 분리 포트 (`0`이면 비활성, 메인 포트와 달라야 함) |
| `MYBEE_EXT_HUB_PUBLIC_URL` | `""` | 외부 봇에 안내할 터널 HTTPS URL |
| `MYBEE_EXT_HUB_ALLOWED_HOSTS` | `""` | 외부 봇 허브 전용 허용 `Host` 목록 |
| `MYBEE_CLI_PRIORITY` | `claude,codex,gemini,ollama` | `cli.primary: auto` 라우팅 우선순위 |
| `MYBEE_CONNECTORS_FILE` | `<dataDir>/connectors.json` | 선언형 외부 커넥터 정의 JSON 경로 |
| `MYBEE_SESSION_COOKIE_DAYS` | `14` | 로그인 유지 `HttpOnly` 쿠키 최대 일수 (`1..30`) |
| `MYBEE_RUNTIME_DEFAULT` | `native` | 기본 런타임 어댑터 (`native` \| `paseo` \| `hermes` \| `auto`) |
| `MYBEE_GATEWAY_WEBHOOK_TOKEN` | `""` | `/api/gateway/inbound` 전용 Bearer 토큰 (UI/API/MCP 토큰과 분리 필수) |
| `MYBEE_PASEO_BIN` / `_HOST` / `_HOME` | `""` | Paseo CLI 경로 · 원격 호스트 · 홈 override (선택) |
| `MYBEE_HERMES_ALLOW_API` | `false` | Hermes 유료 API 호출 허용 여부 (`false`면 루프백/ollama만 허용) |
| `MYBEE_HERMES_LOCAL_ENDPOINT` | `""` | Hermes 로컬 OpenAI 호환 루프백 URL (선택) |
| `MYBEE_MAIL_DRIVER` | `local` | 메일 드라이버 (`local` \| `gws` \| `himalaya` \| `auto`: `gws`→`himalaya`→`local`) |
| `MYBEE_CALENDAR_DRIVER` | `local` | 캘린더 드라이버 (`local` \| `gws` \| `auto`: `gws`→`local`) |
| `MYBEE_GWS_CALENDAR_ID` | `primary` | `gws calendar` 대상 캘린더 ID |
| `MYBEE_HIMALAYA_ACCOUNT` | `""` | `himalaya` IMAP/SMTP 계정 이름 override |
| `MYBEE_HIMALAYA_FOLDER` | `INBOX` | `himalaya envelope list` 조회 폴더 |
| `MYBEE_GWS_BIN` / `_HIMALAYA_BIN` | `""` | `gws` / `himalaya` 실행 바이너리 경로 override |

---

## 테스트 및 보안 검증

```bash
npm test
node ./bin/mybee.mjs doctor
```

- Zero-XSS: UI는 `Content-Security-Policy` (`script-src 'self'; style-src 'self'`, `unsafe-inline` 없음) 아래 순수 DOM API만 사용(`innerHTML` 미사용).
- SSRF 방어: `web.fetch_feed`와 `upstream-proxy`는 사설/루프백/CGNAT(`100.64/10`)/메타데이터/NAT64/매핑 IPv6·DNS 리바인딩·리다이렉트를 차단.
- Taint 격리: 비신뢰 외부 입력에서 나온 수신자·URL로 외부 발송 시 기존 신뢰 규칙이 있어도 무조건 `L2`로 승격.

## 라이선스

[Apache-2.0](./LICENSE)
