# MyBee — Control Plane Capability & Security Matrix

MyBee connects a zero-XSS single Control Plane UI (`ui/`) directly to a hardened SQLite + Broker + Context + GMA runtime (`src/`) with zero external npm dependencies (`dependencies: {}`) and zero browser-only mocks.

## 1. End-to-End Capability Matrix

| # | Area | Backend Modules & Endpoints (`src/*`) | UI Module (`ui/*`) | Core Security & Runtime Invariants |
|---|---|---|---|---|
| 1 | Editorial Daylight · Dark Theme & Collapsible Rail | CSP asset routes (`/tokens.css`, `/icons.js`, `/styles.css`, `/app.js`, `/manifest.webmanifest`) | `tokens.css`, `styles.css`, `renderSidebar` | Strict `CSP` (`script-src 'self'; style-src 'self'`), 0 `innerHTML`, 0 inline `style=` |
| 2 | Global Emergency Kill Bar & 2-Step Safe Release | `POST /api/kill-all`, `POST /api/revive-all`, `was_enabled_before_kill` & `killed_by` columns | `renderKillTopBar` (`정지 해제` → `재가동 확인`), `renderSidebar` | Aborts active runs, calls `paseo stop`, keeps previously disabled & individually killed bots inactive |
| 3 | Global 5s Grace Bar & `Esc` Cancellation | `POST /api/tickets/:id/approve` (`delayMs: 5000`), `POST /api/tickets/:id/cancel-countdown` | `renderGlobalGraceBar`, SVG progress bar, `Escape` key handler | CAS transition guard, crash recovery re-arms unfinished countdowns |
| 4 | Home Approval Queue & Inline Prompt Composer | `GET /api/overview`, `GET /api/inbox`, `POST /api/command` | `renderHomeView` (bot selector, Dry-Run toggle, task composer) | Fail-closed auth (`401` login modal on unauthenticated sessions) |
| 5 | Briefing Modal & ₩0 Filter Funnel | `GET /api/digest` (`filteredSummary`, `undoStats`, `digests`, `activity`) | `renderBriefingModal` (SVG proportion bars, 7-day bot table) | Computed strictly from real SQLite `filtered_noop` & run telemetry |
| 6 | L1 One-Click Undo | `POST /api/undo/:id` (`Broker.revertUndo`) | Briefing modal & Workspace execution summary `되돌리기` | CAS guard returns `409` on duplicate/concurrent undo attempts |
| 7 | Split Workspace · Execution Trace & GMA Evidence | `GET /api/runs/:id` (`steps`, `recalledMemories`, `taintedSources`, `tickets`) | `renderWorkspaceView` (`처리 과정 보기` · `왜 이렇게 골랐나요?`) | `BlindVault.redactOutput` scrubs secrets from logs, steps, and tickets |
| 8 | Mail Approval · Secret Redaction & Inline Edit | `mail.send` (`L2`), `gws` / `himalaya` / local outbox, `approveTicket` (`editedPayload`, `expectedVersion`) | `renderMailTicketBody` (`가려질 항목 확인` / `실제 발송 본문 편집`) | Rejects CRLF header injection & MML `<#part` directives; auto-learns edits to GMA |
| 9 | Shared Browser Human Handoff | `browser.paseo_list_tabs`, `browser.paseo_snapshot` (`taint`), `browser.paseo_handoff` (`L2`) | `renderBrowserHandoffBody` (`http(s)` URL link + handoff confirm) | Never automates CAPTCHA, identity verification, or checkout steps |
| 10 | Calendar · File · Service Approval | `calendar.propose_event`, `files.*`, `system.restart_service` | `renderCalendarTicketBody`, `renderGenericTicketBody` | `files.delete` cannot promote to L1; L3 actions remain permanently hard-locked |
| 11 | Rejection & Instant Counterexample Learning | `POST /api/tickets/:id/reject` (`recordTicketFeedback`) | `renderTicketCanvasCard` rejection reason input | Immediately stores structured `counterexample` rules in GMA |
| 12 | Routines · Storyboard & 7-Run Outcome Dots | `GET /api/bots` (`recentRuns`, `stepsSummary`), `run`, `dry-run`, `toggle`, `capability-level` | `renderRoutinesView` (storyboard, 7-run dots, Dry-Run modal) | Monotonic permission lock: policy levels may only be tightened (`403` on downgrade) |
| 13 | GMA 4-Tab Memory · Candidates · Conflicts | `GET /api/memory` (`conflicts`, `lastAutoLearned`, `counts`), `adopt`, `correct`, `withdraw` | `renderMemoryView` (`전체`/`사용 중`/`새로 확인`/`충돌`, conflict diff grid) | Agent-proposed `candidate` memories remain quarantined until human adoption |
| 14 | Undo Last Auto-Learned Rule | `GmaBridge.getLastAutoLearned()`, `POST /api/memory/withdraw` | `renderUndoLearnedModal` | Safely withdraws mistaken edit/reject auto-learned rules with full audit history |
| 15 | Runtime Adapters, Drivers & Async Health Check | `GET /api/overview`, `GET /api/adapters`, `GET /api/doctor` | `renderSettingsConnectionsTab` + live `doctor` checklist | Sanitized env probes across Native, Paseo, Hermes, `gws`, and `himalaya` |
| 16 | Messenger Ingress & Bulk L1 Lease Revocation | `GET /api/gateway/status`, `POST /api/gateway/inbound`, `POST /api/policy/revoke-all` | `renderSettingsMessengersTab`, `renderSettingsSafetyTab` | Dedicated `MYBEE_GATEWAY_WEBHOOK_TOKEN`, auto-taint, 1-click trust lease revocation |

## 2. Explicit Scope Boundaries

1. **No Unattended Interactive Bypass:** Browser logins, CAPTCHAs, and checkouts always stop at `browser.paseo_handoff` (`L2`) for explicit human handoff.
2. **No Voice Telephony / Unofficial Messenger Scraping:** External chat ingress uses Hermes webhook relay (`/api/gateway/inbound` for Telegram/Slack/Discord/WhatsApp) rather than brittle local GUI automation or voice gateways.
3. **Hermes Paid API Guardrail:** Paid non-loopback model endpoints are blocked by default unless explicitly opted in (`MYBEE_HERMES_ALLOW_API=1`).
