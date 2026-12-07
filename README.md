# local-agent-kernel

> **내 PC·홈서버에 이미 설치·로그인해 둔 CLI(`claude`, `codex`, `gemini`, `ollama`)를 그대로 연결해 안전하게 굴리는 자립형 로컬 봇 운영 커널**

모델의 능력이 커져도 사용자의 실제 맥락과 기준·반례를 저절로 알아차리지는 못합니다.  
`local-agent-kernel`은 **외부 의존성 0개(`dependencies: {}`)**, **내장 `node:sqlite` WAL**, **L0–L3 권한 사다리**, **Blind Vault**, **상황 맥락 조립(`ContextAssembler`)**, **근거 기반 기억(`GMA`)**을 하나로 묶은 오픈소스 로컬 에이전트 커널입니다.

---

## 왜 만들었나 (핵심 설계 원칙)

1. **기존 CLI 구독/로컬 모델 그대로 재사용**  
   별도 API 과금 래퍼를 강제하지 않고, 내 PC·서버의 `claude`, `codex`, `gemini`, `ollama`를 감지해 격리된 샌드박스 환경(셸/무관 MCP 차단, `/broker/mcp` 단일 경로)으로 실행합니다.
2. **0원 1차 필터 + 예산 가드**  
   상태 변화가 없으면 Stage-1 필터(`filter.mjs`)가 `NO_REPLY`를 반환해 LLM 호출·토큰 비용 `0원`으로 끝냅니다. 일일 호출 상한(`daily_run_cap`)과 연속 오류 서킷 브레이커(`max_consecutive_errors`)로 폭주를 막습니다.
3. **Blind Credential Vault (`age` 암호화 + Keychain)**  
   메일·API 비밀 키는 CLI 프로세스 환경에 단 1바이트도 들어가지 않습니다. 실제 실행 순간에만 Broker가 복호화해 주입하고, 출력에서 원문/URL인코딩/Base64를 자동 마스킹합니다.
4. **L0–L3 권한 사다리 + 1초 결재함**
   - `L0` (조회·기억 회상): 자동 실행
   - `L1` (가역 쓰기·노트·브리핑): 자동 실행 + `undo_log` 기반 **1클릭 Undo**
   - `L2` (메일 발송·파일 삭제·서비스 재시작·일정 제안): 실행 즉시 멈추고 **결재함(Inbox) 2계층 카드** 생성 → 카드 안에서 직접 수정(`Edit-in-Place`) + **5초 취소 유예** + 승인 시 **LLM 재호출 없는 결정론 실행**
   - `L3` (메일 영구 삭제 등): 영구 하드락(재설정·규칙 승격 불가)
5. **상황 맥락 인지 + 근거 기반 기억 (Context + GMA)**
   - **실행 전 맥락 조립(`ContextAssembler`)**: 현재 로컬 날짜·시각, 상황별 GMA 회상, 최근 실행 5건(중복 방지), 최근 결재 결정(승인/거절 사유), 오늘의 봇 간 브리핑(`digest_items`), 다단계 이어받기(`continue_on_approve`)를 한 장의 브리프로 조립합니다.
   - **FTS5 Trigram + 다중 홉 그래프 회상**: 3자 이상 트라이그램과 2자 한국어 키워드 폴백, `gma_links`(`supports`/`contradicts`/`refines`/`requires`/`opposes`) 그래프 확산 및 상충 규칙 감지를 지원합니다.
   - **수정/거절 즉시 학습**: 인라인 수정 승인 시 변경된 필드·제거된 금액/수치/표현의 의미 차분(`summarizePayloadDiff`)을 자동 추출해 GMA에 기록하고, 거절 시 반례(`counterexample`)를 남깁니다.
   - **에이전트 후보 격리(Anti-Poisoning)**: 봇이 `memory.propose_candidate`로 제안한 기억은 `candidate`(`provenance='agent'`)에 격리되며, 사람이 UI에서 `[채택(승격)]`하기 전까지 활성 판단 기준으로 주입되지 않습니다.
   - **선택적 `gma-hub` 양방향 연동**: `AGENT_KERNEL_GMA_MCP_URL` 연결 시 활성 규칙·정정·철회·검색을 외부 GMA 허브와 양방향으로 공유합니다.

---

## 요구 사항

- Node.js `>= 22.13.0` (내장 `node:sqlite` + FTS5 trigram 사용)
- 선택 사항:
  - AI CLI: `claude`, `codex`, `gemini`, `ollama` 중 1개 이상
  - 암호화 Vault: `age` / `age-keygen` (`brew install age`)

---

## 3분 빠른 시작

```bash
git clone https://github.com/replexme/local-agent-kernel.git
cd local-agent-kernel

# 1. ~/.local-agent-kernel 초기화 및 스타터 봇 5종 복사
node ./bin/agent-kernel.mjs init

# 2. 설치된 AI CLI 및 로그인 상태 감지
node ./bin/agent-kernel.mjs detect

# 3. 보안·권한·SQLite·필터 자가 진단
node ./bin/agent-kernel.mjs doctor

# 4. 운영 콘솔 & 스케줄러 시작 (반드시 강한 비밀번호 또는 토큰 설정)
export AGENT_KERNEL_PASSWORD='change-this-strong-password'
export AGENT_KERNEL_MCP_TOKEN='change-this-distinct-mcp-token'
node ./bin/agent-kernel.mjs start
```

브라우저에서 `http://127.0.0.1:4380/` 을 열면 결재함(Inbox), 정시 브리핑 및 1클릭 되돌리기(Digest & Activity), 봇 권한 매트릭스(Bots & Trust), GMA 기억 인스펙터(Memory)를 바로 사용할 수 있습니다.  
원격 접근이 필요할 때는 **루프백 바인드를 유지한 채** Tailscale Serve HTTPS 뒤에 연결하세요:

```bash
tailscale serve --bg --https=4380 4380
```

---

## 내 Claude Code / Codex CLI 연결하기 (`Operator MCP`)

내 터미널에서 쓰는 Claude Code나 Codex CLI에 커널의 `/mcp` 엔드포인트를 붙이면 대화 중에 바로 미결재 티켓 확인, 승인/거절, 봇 실행, GMA 검색·정정, 정책 회수가 가능합니다.

```bash
node ./bin/agent-kernel.mjs mcp-config
```

제공되는 Operator MCP 도구 (12종):
- `kernel_status`, `kernel_inbox`, `kernel_approve`, `kernel_reject`, `kernel_run_bot`, `kernel_undo`
- `kernel_memory_list`, `kernel_memory_search`, `kernel_memory_record`, `kernel_memory_correct`
- `kernel_policy_rules`, `kernel_policy_revoke`

---

## CLI 명령어 요약

| 명령어 | 설명 |
|---|---|
| `init` | `~/.local-agent-kernel` 생성 및 스타터 봇(`bots/`) 배치 |
| `detect` | 설치된 로컬 CLI 감지 (`claude`, `codex`, `gemini`, `ollama`) |
| `doctor` | 루프백 바인드, 권한(`0700`/`0600`), 심볼릭링크 탈출, WAL, 필터 검사 |
| `mcp-config` | Claude Code & Codex CLI `/mcp` 연결 스니펫 생성 |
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
  filter: ./filter.mjs        # stdout이 'NO_REPLY'면 CLI 호출 0회로 즉시 종료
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

| 변수 | 기본값 | 설명 |
|---|---|---|
| `AGENT_KERNEL_HOST` | `127.0.0.1` | 바인드 호스트 (원격 plain HTTP 차단) |
| `AGENT_KERNEL_PORT` | `4380` | HTTP 서버 포트 |
| `AGENT_KERNEL_PASSWORD` | — | UI 로그인 비밀번호 (`API_TOKEN`과 둘 중 하나 필수) |
| `AGENT_KERNEL_API_TOKEN` | — | REST API Bearer 토큰 |
| `AGENT_KERNEL_MCP_TOKEN` | — | `/mcp` 전용 토큰 (UI/API 토큰과 반드시 분리) |
| `AGENT_KERNEL_ALLOWED_ORIGINS` | `""` | Tailscale/Caddy 등 추가 허용 HTTPS Origin (쉼표 구분, `*` 금지) |
| `AGENT_KERNEL_ALLOWED_HOSTS` | `""` | DNS 리바인딩 방어용 추가 허용 `Host` 헤더 |
| `AGENT_KERNEL_GMA_MCP_URL` | `""` | 외부 `gma-hub` `/mcp` URL (선택) |
| `AGENT_KERNEL_GMA_MCP_TOKEN` | `""` | 외부 `gma-hub` Bearer 토큰 (원격 호스트 시 `https://` 필수) |
| `AGENT_KERNEL_NTFY_URL` | `""` | L2 결재 알림용 `ntfy` URL (선택) |

---

## 테스트 및 보안 검증

```bash
npm test
node ./bin/agent-kernel.mjs doctor
```

- Zero-XSS: UI는 `Content-Security-Policy` (`script-src 'self'`, `unsafe-inline` 없음) 아래 순수 DOM API만 사용(`innerHTML` 미사용).
- SSRF 방어: `web.fetch_feed`는 사설/루프백/CGNAT(`100.64/10`)/메타데이터/NAT64/매핑 IPv6·DNS 리바인딩·리다이렉트를 차단.
- Taint 격리: 비신뢰 외부 입력에서 나온 수신자·URL로 외부 발송 시 기존 신뢰 규칙이 있어도 무조건 `L2`로 승격.

## 라이선스

[Apache-2.0](./LICENSE)
