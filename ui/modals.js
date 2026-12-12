// Modal Dialogs & Login Overlay for MyBee (Zero-XSS DOM only).
import { channelMark, el, icon, progressSvg } from "/icons.js";
import {
  api,
  closeModal,
  DEFAULT_EXT_CAPABILITIES,
  EXT_HUB_TOOL_NAMES,
  fmtIsoShort,
  fmtRelTime,
  goHome,
  handleKillAll,
  handleLogout,
  handleReviveAll,
  handleSubmitCommand,
  isImeEvent,
  KEYS,
  LEASE_OPTIONS,
  loadSettingsExtras,
  makeDirectAuthHeader,
  navigateTo,
  openConfirmModal,
  openModal,
  openSettingsModal,
  openWorkspaceForRun,
  openWorkspaceForTicket,
  refreshAll,
  renderModalShell,
  runSafe,
  showToast,
  startSseHook,
  state,
  triggerRender,
  withBusy,
} from "/state.js";

export function renderBriefingModal() {
  const fs = state.digest.filteredSummary || { today: {}, byBot: [] };
  const todayTotal = fs.today?.totalChecks || 0;
  const todayFiltered = fs.today?.filteredNoop || 0;
  const todayLlm = fs.today?.llmRuns || 0;
  const filteredPct = todayTotal > 0 ? Math.round((todayFiltered / todayTotal) * 100) : 0;

  return renderModalShell({
    ariaLabel: "브리핑 및 AI 비용 0원 필터 보고",
    sizeClass: "modal-1col",
    children: [
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", { className: "bold", textContent: "정시 브리핑 · ₩0 필터 효율 · 1클릭 되돌리기" }),
          el("button", { type: "button", className: "btn btn-sm", textContent: "닫기", onClick: closeModal }),
        ]),

        el("div", { className: "funnel-wrap" }, [
          el("div", { className: "between" }, [
            el("span", { className: "bold", textContent: "오늘 0원 1차 필터 깔때기 (실제 실행 DB)" }),
            el("span", { className: "tag tag-ok tabular", textContent: `절감률 ${filteredPct}%` }),
          ]),
          el("div", { className: "funnel-bar" }, [
            el("div", { className: "funnel-step" }, [el("span", { className: "muted", textContent: "전체 점검" }), el("span", { className: "funnel-num tabular", textContent: `${todayTotal}회` })]),
            el("div", { className: "funnel-step is-zero" }, [el("span", { className: "muted", textContent: "AI 비용 ₩0 차단" }), el("span", { className: "funnel-num tabular", textContent: `${todayFiltered}회` })]),
            el("div", { className: "funnel-step" }, [el("span", { className: "muted", textContent: "실제 AI 호출" }), el("span", { className: "funnel-num tabular", textContent: `${todayLlm}회` })]),
          ]),
          progressSvg(filteredPct, "lease-track", "prop-filtered", 10, "proportion-svg"),
          fs.byBot?.length
            ? el("div", { className: "table-scroll" }, [
                el("table", { className: "funnel-table" }, [
                  el("thead", {}, el("tr", {}, [el("th", { textContent: "봇" }), el("th", { textContent: "전체(7일)" }), el("th", { textContent: "₩0 차단" }), el("th", { textContent: "AI 호출" })])),
                  el(
                    "tbody",
                    {},
                    fs.byBot.map((b) =>
                      el("tr", {}, [
                        el("td", { textContent: b.botId }),
                        el("td", { className: "num tabular", textContent: String(b.totalChecks) }),
                        el("td", { className: "num tabular", textContent: String(b.filteredNoop) }),
                        el("td", { className: "num tabular", textContent: String(b.llmRuns) }),
                      ]),
                    ),
                  ),
                ]),
              ])
            : null,
        ]),

        el("div", { className: "section-label", textContent: `정시 브리핑 (${(state.digest.digests || []).length}건)` }),
        ...(state.digest.digests?.length
          ? state.digest.digests.map((d) =>
              el("div", { className: "step-trace-row" }, [
                el("div", { className: "between" }, [
                  el("span", { className: "bold", textContent: d.title }),
                  el("span", { className: "muted", textContent: `${d.bot_id} · ${fmtIsoShort(d.created_at)}` }),
                ]),
                el("div", { className: "msg-body", textContent: d.summary_md }),
              ]),
            )
          : [el("div", { className: "muted", textContent: "아직 등록된 브리핑이 없습니다." })]),

        el("div", { className: "section-label", textContent: `L1 자동 실행 활동 · 1클릭 되돌리기 (${state.digest.undoStats?.available || 0}건 가능)` }),
        ...(state.digest.activity?.length
          ? state.digest.activity.slice(0, 12).map((a) =>
              el("div", { className: "between step-trace-row" }, [
                el("div", { className: "col-tight flex-1" }, [
                  el("span", { className: "bold", textContent: a.summary }),
                  el("span", { className: "muted", textContent: `${a.bot_id} · ${a.capability} · ${a.reverted_at === "revert_unknown" ? `확인 필요: ${a.revert_result || ""}` : a.reverted_at ? `복원됨: ${a.revert_result || ""}` : fmtIsoShort(a.created_at)}` }),
                ]),
                a.reverted_at
                  ? el("span", { className: `tag ${a.reverted_at === "revert_unknown" ? "tag-warn" : ""}`, textContent: a.reverted_at === "revert_unknown" ? "확인 필요" : "복원됨" })
                  : el("button", {
                      type: "button",
                      className: "btn btn-sm",
                      disabled: state.busyActions.has(`undo:${a.id}`),
                      textContent: state.busyActions.has(`undo:${a.id}`) ? "복원 중..." : "되돌리기",
                      onClick: () =>
                        withBusy(`undo:${a.id}`, () =>
                          runSafe(async () => {
                            await api(`/api/undo/${encodeURIComponent(a.id)}`, { method: "POST", body: {} });
                            showToast("L1 작업을 되돌렸습니다.");
                            await refreshAll(true);
                          }),
                        ),
                    }),
              ]),
            )
          : [el("div", { className: "muted", textContent: "자동 실행 내역이 없습니다." })]),
      ]),
    ],
  });
}

export function renderSettingsModal() {
  const navTab = (id, label, ic) =>
    el(
      "button",
      {
        id: `settingsTab-${id}`,
        type: "button",
        role: "tab",
        "aria-selected": String(state.settingsTab === id),
        className: `sb-item ${state.settingsTab === id ? "is-active" : ""}`,
        onClick: () => {
          state.settingsTab = id;
          triggerRender();
        },
      },
      [el("span", { className: "sb-item-left" }, [icon(ic, 15), el("span", { textContent: label })])],
    );

  let body;
  if (state.settingsTab === "hub") body = renderSettingsExternalHubTab();
  else if (state.settingsTab === "messengers") body = renderSettingsMessengersTab();
  else if (state.settingsTab === "safety") body = renderSettingsSafetyTab();
  else body = renderSettingsConnectionsTab();

  return renderModalShell({
    ariaLabel: "연결 및 안전 설정",
    sizeClass: "modal-2col",
    children: [
      el("nav", { className: "modal-nav", role: "tablist", "aria-label": "설정 메뉴" }, [
        el("div", { className: "modal-nav-title", textContent: "연결 · 안전" }),
        navTab("connections", "내 PC · AI 연결", "terminal"),
        navTab("hub", "외부 봇 허브", "spark"),
        navTab("messengers", "메신저 · 푸시", "wifi"),
        navTab("safety", "권한 · 비상 정지", "shield"),
      ]),
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", {
            className: "bold",
            textContent:
              state.settingsTab === "hub"
                ? "외부 봇 허브 (/ext/mcp 분리 포트 · 빅테크/폐쇄형 앱 통합)"
                : state.settingsTab === "messengers"
                  ? "메신저 인바운드 (Hermes) · 모바일 푸시 (ntfy)"
                  : state.settingsTab === "safety"
                    ? "권한 임대 · 비상 정지 · 상시 보호"
                    : "내 PC · CLI · 선언형 커넥터 · 메일/캘린더",
          }),
          el("button", { type: "button", className: "btn btn-sm", textContent: "닫기", onClick: closeModal }),
        ]),
        ...body,
      ]),
    ],
  });
}

function renderStatusCard(sectionLabel, items, mapItem) {
  return [
    el("div", { className: "section-label", textContent: sectionLabel }),
    el(
      "div",
      { className: "lib-card" },
      items.map((raw) => {
        const { title, hint, tagCls, tagText } = mapItem(raw);
        return el("div", { className: "lib-row" }, [
          el("div", { className: "between" }, [
            el("div", { className: "col-tight" }, [
              el("span", { className: "bold", textContent: title }),
              el("span", { className: "muted", textContent: hint }),
            ]),
            el("span", { className: `tag ${tagCls}`, textContent: tagText }),
          ]),
        ]);
      }),
    ),
  ];
}

function renderSettingsConnectionsTab() {
  const clis = state.overview?.clis || [];
  const adapters = state.overview?.adapters?.adapters || [];
  const drivers = state.overview?.adapters?.drivers || {};
  const nodeAddr = state.overview?.node ? `${state.overview.node.host}:${state.overview.node.port}` : "127.0.0.1";
  const docChecks = state.doctor?.checks || [];
  const docBusy = state.busyActions.has("doctor-refresh");
  const docPass = docChecks.filter((c) => c.status === "pass").length;
  const docWarn = docChecks.filter((c) => c.status === "warn").length;
  const docFail = docChecks.filter((c) => c.status === "fail").length;

  return [
    el("div", { className: "between step-trace-row" }, [
      el("div", { className: "col-tight" }, [
        el("span", { className: "bold", textContent: `내 호스트 노드 (${nodeAddr})` }),
        el("span", {
          className: "muted",
          textContent: docChecks.length
            ? `로컬 루프백 + BlindVault · Doctor 점검: 통과 ${docPass} / 경고 ${docWarn} / 실패 ${docFail}`
            : "로컬 루프백 바인딩 + BlindVault 비밀 격리 활성",
        }),
      ]),
      el(
        "button",
        {
          id: "connDoctorRefreshBtn",
          type: "button",
          className: "btn btn-sm",
          disabled: docBusy,
          onClick: () => withBusy("doctor-refresh", () => loadSettingsExtras(true)),
        },
        [icon("refresh", 13), el("span", { textContent: docBusy ? "진단 중..." : "실시간 Doctor 진단" })],
      ),
    ]),
    ...renderStatusCard("로컬 AI CLI 엔진 (구독형 OAuth / 로컬)", clis, (c) => ({
      title: `${c.id} ${c.version || ""}`.trim(),
      hint: c.authHint || c.hint || (c.available ? "설치됨" : "미설치"),
      tagCls: c.available && c.authReady ? "tag-ok" : c.available ? "tag-warn" : "",
      tagText: c.available ? (c.authReady ? "인증·준비 완료" : "인증 확인 필요") : "미설치",
    })),
    ...renderStatusCard("런타임 어댑터 (Native 기본 / Paseo / Hermes)", adapters, (a) => ({
      title: a.id,
      hint: a.hint || "",
      tagCls: a.available ? "tag-ok" : "",
      tagText: a.available ? "연결 가능" : "미설치",
    })),
    ...renderStatusCard(
      `메일·캘린더 드라이버 (메일: ${drivers.mailDriver || "auto"} · 캘린더: ${drivers.calendarDriver || "auto"})`,
      drivers.drivers || [],
      (d) => ({
        title: `${d.id} ${d.version || ""}`.trim(),
        hint: d.hint || "",
        tagCls: d.available ? "tag-ok" : "",
        tagText: d.available ? "준비 완료" : "미설치",
      }),
    ),
    renderConnectorsStatusSection(),
  ];
}

function renderConnectorsStatusSection() {
  const conn = state.connectorsData;
  if (!conn) return null;
  const statuses = conn.statuses || [];
  return el("div", { className: "col" }, [
    el("div", { className: "between" }, [
      el("span", { className: "section-label", textContent: `선언형 커넥터 (${conn.filePath || "connectors.json"})` }),
      conn.pendingReapproval && conn.fileSha256
        ? el("button", {
            id: "approveConnectorsBtn",
            type: "button",
            className: "btn btn-sm btn-primary",
            disabled: state.busyActions.has("connectors-approve"),
            textContent: state.busyActions.has("connectors-approve") ? "승인 중..." : "변경된 커넥터 승인",
            onClick: () =>
              withBusy("connectors-approve", () =>
                runSafe(async () => {
                  await api("/api/connectors/approve", {
                    method: "POST",
                    body: { expectedSha256: conn.fileSha256 },
                  });
                  showToast("선언형 커넥터 변경을 승인했습니다.");
                  await refreshAll(true);
                }),
              ),
          })
        : null,
    ]),
    conn.error ? el("div", { className: "error-text", textContent: `커넥터 차단됨: ${conn.error}` }) : null,
    el(
      "div",
      { className: "lib-card" },
      statuses.length > 0
        ? statuses.map((s) =>
            el("div", { className: "lib-row" }, [
              el("div", { className: "between" }, [
                el("div", { className: "col-tight" }, [
                  el("span", { className: "bold", textContent: `${s.id} (${s.type})` }),
                  el("span", {
                    className: "muted",
                    textContent: s.error || (s.capabilityNames || []).join(", ") || "등록된 도구 없음",
                  }),
                ]),
                el("span", {
                  className: `tag ${s.error ? "tag-danger" : s.pendingReapproval ? "tag-warn" : s.active ? "tag-ok" : ""}`,
                  textContent: s.error ? "차단됨" : s.pendingReapproval ? "재승인 대기" : s.active ? "활성" : "비활성",
                }),
              ]),
            ]),
          )
        : [el("div", { className: "lib-row muted", textContent: "connectors.json 미설정 (docs/connectors.example.json 참고)" })],
    ),
  ]);
}

function toggleCheckboxItem(arr, item) {
  const cur = Array.isArray(arr) ? [...arr] : [];
  const idx = cur.indexOf(item);
  if (idx === -1) cur.push(item);
  else cur.splice(idx, 1);
  return cur;
}

function renderSettingsExternalHubTab() {
  const data = state.externalBotsData || { bots: [], extHub: {}, permittedCapabilities: [] };
  const extHub = data.extHub || {};
  const bots = data.bots || [];
  const permittedCaps = data.permittedCapabilities?.length ? data.permittedCapabilities : DEFAULT_EXT_CAPABILITIES;
  const draftCaps = Array.isArray(state.newExtBotDraft.allowedCapabilities)
    ? state.newExtBotDraft.allowedCapabilities
    : [...permittedCaps];
  const draftTools = Array.isArray(state.newExtBotDraft.allowedTools)
    ? state.newExtBotDraft.allowedTools
    : [...EXT_HUB_TOOL_NAMES];
  const minted = state.lastMintedExtToken;
  const endpointUrl = extHub.publicUrl
    ? `${extHub.publicUrl}/ext/mcp`
    : extHub.port > 0
      ? `http://${extHub.host || "127.0.0.1"}:${extHub.port}/ext/mcp`
      : "https://<your-tunnel-domain>/ext/mcp";
  const mintedLive = minted ? bots.find((b) => b.id === minted.id) : null;
  const gmaPool =
    state.activeGmaRules?.length > 0
      ? state.activeGmaRules
      : (state.memories || []).filter((m) => m.state === "active");
  const gmaTopText = gmaPool
    .slice(0, 5)
    .map((m) => `- (${m.scope}) ${m.text}`)
    .join("\n");

  return [
    el("div", { className: "inline-edit-box" }, [
      el("div", { className: "between" }, [
        el("span", { className: "bold", textContent: "외부 봇 전용 허브 리스너 (/ext/mcp)" }),
        el("span", {
          className: `tag ${extHub.enabled ? "tag-ok" : "tag-warn"}`,
          textContent: extHub.enabled ? `활성 (${extHub.host}:${extHub.port})` : "비활성 (MYBEE_EXT_HUB_PORT 설정 필요)",
        }),
      ]),
      el("div", {
        className: "muted",
        textContent: "관리자 /mcp 포트와 완전히 분리된 포트에서 동작하며, 외부 봇은 제안(L2)·브리핑·후보 기억만 기록할 수 있습니다.",
      }),
      el("div", { className: "kv-row" }, [
        el("div", { className: "kv-key", textContent: "MCP 엔드포인트" }),
        el("div", { className: "kv-val", textContent: endpointUrl }),
      ]),
    ]),

    minted
      ? el("div", { id: "extTokenMintedBox", className: "funnel-wrap" }, [
          el("div", { className: "between" }, [
            el("span", { className: "bold", textContent: `발급 완료 (1회만 표시됨): ${minted.name}` }),
            el("span", {
              className: `tag ${mintedLive?.connectedOnce ? "tag-ok" : "tag-warn"}`,
              textContent: mintedLive?.connectedOnce
                ? `연결 확인됨 (${fmtRelTime(mintedLive.lastSeenAt)})`
                : "연결 대기 중 (외부 봇 호출 시 자동 점등)",
            }),
          ]),
          el("div", { className: "between" }, [
            el("code", { id: "mintedExtTokenValue", className: "mono-inline", textContent: minted.rawToken }),
            el("button", {
              id: "copyMintedExtTokenBtn",
              type: "button",
              className: "btn btn-sm btn-primary",
              textContent: "토큰 복사",
              onClick: async () => {
                try {
                  await navigator.clipboard.writeText(minted.rawToken);
                  showToast("외부 봇 전용 Bearer 토큰을 복사했습니다.");
                } catch {
                  showToast("클립보드 복사를 사용할 수 없습니다.");
                }
              },
            }),
          ]),
          el("div", { className: "muted", textContent: "① Claude 커넥터 / Claude CLI 연결:" }),
          el("pre", {
            className: "mono-pre",
            textContent: `claude mcp add mybee-hub --transport http ${endpointUrl} -H "Authorization: Bearer ${minted.rawToken}"`,
          }),
        ])
      : null,

    el("div", { className: "step-trace-row between" }, [
      el("div", { className: "col-tight" }, [
        el("span", { className: "bold", textContent: "Meta Muse · Pickle 등 폐쇄형 앱용 맥락 팩" }),
        el("span", { className: "muted", textContent: "상위 활성 GMA 판단 기준을 1탭으로 복사해 폐쇄형 AI 앱에 붙여넣을 수 있습니다." }),
      ]),
      el("button", {
        id: "copyGmaContextPackBtn",
        type: "button",
        className: "btn btn-sm",
        textContent: "GMA 맥락 팩 복사",
        onClick: async () => {
          const pack = `[내 MyBee 판단 기준]\n${gmaTopText || "- (등록된 기준 없음)"}\n\n중요 발송/실행이 필요하면 직접 실행하지 말고 결론·초안만 정리해 주세요.`;
          try {
            await navigator.clipboard.writeText(pack);
            showToast("폐쇄형 앱용 GMA 맥락 팩을 복사했습니다.");
          } catch {
            showToast("클립보드 복사를 사용할 수 없습니다.");
          }
        },
      }),
    ]),

    el("form", {
      id: "newExtBotForm",
      className: "prompt-card",
      onSubmit: (e) => {
        e.preventDefault();
        const d = state.newExtBotDraft;
        const cleanId = String(d.id || "").trim().toLowerCase();
        const cleanName = String(d.name || "").trim() || cleanId;
        const scopes = String(d.allowedScopes || "")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        withBusy("ext-bot-create", () =>
          runSafe(async () => {
            const res = await api("/api/external-bots", {
              method: "POST",
              body: {
                id: cleanId,
                name: cleanName,
                label: String(d.label || "").trim(),
                allowedScopes: scopes,
                includeGlobal: Boolean(d.includeGlobal),
                allowedCapabilities: draftCaps,
                allowedTools: draftTools,
                dailyProposalCap: Number(d.dailyProposalCap || 10),
              },
            });
            state.lastMintedExtToken = {
              id: res.bot.id,
              name: res.bot.name,
              label: res.bot.label,
              rawToken: res.rawToken,
            };
            state.newExtBotDraft = {
              id: "",
              name: "",
              label: "",
              allowedScopes: "",
              includeGlobal: false,
              dailyProposalCap: 10,
              allowedCapabilities: null,
              allowedTools: null,
            };
            showToast(`외부 봇 '${res.bot.name}' 토큰을 발급했습니다.`);
            await refreshAll(true);
          }),
        );
      },
    }, [
      el("div", { className: "section-label", textContent: "+ 새 외부 봇 연결 등록" }),
      el("div", { className: "conflict-grid" }, [
        el("input", {
          id: "extBotIdInput",
          type: "text",
          className: "input",
          "aria-label": "외부 봇 ID",
          required: true,
          placeholder: "봇 ID (예: claude-duet)",
          value: state.newExtBotDraft.id,
          onKeydown: (e) => {
            if (isImeEvent(e) && e.key === "Enter") e.preventDefault();
          },
          onInput: (e) => {
            state.newExtBotDraft.id = e.target.value;
          },
        }),
        el("input", {
          id: "extBotNameInput",
          type: "text",
          className: "input",
          "aria-label": "외부 봇 표시 이름",
          required: true,
          placeholder: "표시 이름 (예: Claude Duet)",
          value: state.newExtBotDraft.name,
          onKeydown: (e) => {
            if (isImeEvent(e) && e.key === "Enter") e.preventDefault();
          },
          onInput: (e) => {
            state.newExtBotDraft.name = e.target.value;
          },
        }),
      ]),
      el("div", { className: "conflict-grid" }, [
        el("input", {
          id: "extBotLabelInput",
          type: "text",
          className: "input",
          "aria-label": "외부 봇 배지 라벨",
          placeholder: "표시 배지 (선택, 예: Claude Duet)",
          value: state.newExtBotDraft.label || "",
          onInput: (e) => {
            state.newExtBotDraft.label = e.target.value;
          },
        }),
        el("input", {
          id: "extBotScopesInput",
          type: "text",
          className: "input",
          "aria-label": "허용 기억 범위",
          placeholder: "허용 기억 범위 (예: ext:claude-duet, bot:mail-triage)",
          value: state.newExtBotDraft.allowedScopes,
          onKeydown: (e) => {
            if (isImeEvent(e) && e.key === "Enter") e.preventDefault();
          },
          onInput: (e) => {
            state.newExtBotDraft.allowedScopes = e.target.value;
          },
        }),
      ]),
      el("div", { className: "conflict-grid" }, [
        el("input", {
          id: "extBotCapInput",
          type: "number",
          min: 1,
          max: 100,
          className: "input",
          "aria-label": "일일 제안 한도",
          placeholder: "일일 제안 한도 (기본 10)",
          value: String(state.newExtBotDraft.dailyProposalCap),
          onInput: (e) => {
            state.newExtBotDraft.dailyProposalCap = Number(e.target.value || 10);
          },
        }),
        el("label", { className: "checkbox-inline" }, [
          el("input", {
            type: "checkbox",
            checked: Boolean(state.newExtBotDraft.includeGlobal),
            onChange: (e) => {
              state.newExtBotDraft.includeGlobal = e.target.checked;
            },
          }),
          el("span", { textContent: "전역(global) GMA 규칙 공유 허용" }),
        ]),
      ]),
      el("div", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "제안 허용 기능 (L2 결재함 등록)" }),
        el(
          "div",
          { className: "checkbox-grid" },
          permittedCaps.map((capName) =>
            el("label", { className: "checkbox-inline" }, [
              el("input", {
                type: "checkbox",
                checked: draftCaps.includes(capName),
                onChange: () => {
                  state.newExtBotDraft.allowedCapabilities = toggleCheckboxItem(draftCaps, capName);
                  triggerRender();
                },
              }),
              el("span", { textContent: capName }),
            ]),
          ),
        ),
      ]),
      el("div", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "허용 허브 도구 (/ext/mcp)" }),
        el(
          "div",
          { className: "checkbox-grid" },
          EXT_HUB_TOOL_NAMES.map((toolName) =>
            el("label", { className: "checkbox-inline" }, [
              el("input", {
                type: "checkbox",
                checked: draftTools.includes(toolName),
                onChange: () => {
                  state.newExtBotDraft.allowedTools = toggleCheckboxItem(draftTools, toolName);
                  triggerRender();
                },
              }),
              el("span", { textContent: toolName }),
            ]),
          ),
        ),
      ]),
      el("div", { className: "between" }, [
        el("span", { className: "muted", textContent: `기능 ${draftCaps.length}개 · 도구 ${draftTools.length}개 선택됨` }),
        el("button", {
          id: "createExtBotBtn",
          type: "submit",
          className: "btn btn-sm btn-primary",
          disabled: state.busyActions.has("ext-bot-create"),
          textContent: state.busyActions.has("ext-bot-create") ? "발급 중..." : "토큰 발급",
        }),
      ]),
    ]),

    el("div", { className: "section-label", textContent: `등록된 외부 봇 (${bots.length}개)` }),
    el(
      "div",
      { className: "lib-card" },
      bots.length > 0
        ? bots.map((b) => {
            const isEditing = state.editingExtBotId === b.id && state.editingExtBotDraft;
            const extBusy = state.busyActions.has(`ext:${b.id}`);
            const editDraft = isEditing ? state.editingExtBotDraft : null;
            return el("div", { className: "lib-row" }, [
              el("div", { className: "between" }, [
                el("div", { className: "col-tight flex-1" }, [
                  el("div", { className: "row" }, [
                    el("span", { className: "bold", textContent: b.name }),
                    b.label ? el("span", { className: "tag", textContent: b.label }) : null,
                    el("span", {
                      className: `tag ${b.revokedAt ? "tag-danger" : !b.enabled ? "" : b.connectedOnce ? "tag-ok" : "tag-warn"}`,
                      textContent: b.revokedAt ? "폐기됨" : !b.enabled ? "일시중지" : b.connectedOnce ? `연결됨 · ${fmtRelTime(b.lastSeenAt)}` : "연결 대기",
                    }),
                  ]),
                  el("span", {
                    className: "muted",
                    textContent: `ID: ${b.id} · 토큰: ${b.tokenPrefix} · 오늘 제안 ${b.todayProposals}/${b.dailyProposalCap} · 범위: ${(b.allowedScopes || []).join(", ")} · 기능: ${(b.allowedCapabilities || []).join(", ") || "없음"}`,
                  }),
                ]),
                !b.revokedAt
                  ? el("div", { className: "row" }, [
                      el("button", {
                        id: `extEditBtn-${b.id}`,
                        type: "button",
                        className: "btn btn-sm",
                        disabled: extBusy,
                        textContent: isEditing ? "편집 닫기" : "권한 편집",
                        onClick: () => {
                          if (isEditing) {
                            state.editingExtBotId = null;
                            state.editingExtBotDraft = null;
                          } else {
                            state.editingExtBotId = b.id;
                            state.editingExtBotDraft = {
                              name: b.name,
                              label: b.label || "",
                              allowedScopes: (b.allowedScopes || []).join(", "),
                              includeGlobal: Boolean(b.includeGlobal),
                              dailyProposalCap: b.dailyProposalCap || 10,
                              allowedCapabilities: [...(b.allowedCapabilities || [])],
                              allowedTools: [...(b.allowedTools || [])],
                            };
                          }
                          triggerRender();
                        },
                      }),
                      el("button", {
                        type: "button",
                        className: "btn btn-sm",
                        disabled: extBusy,
                        textContent: b.enabled ? "중지" : "재개",
                        onClick: () =>
                          withBusy(`ext:${b.id}`, () =>
                            runSafe(async () => {
                              await api(`/api/external-bots/${encodeURIComponent(b.id)}`, {
                                method: "PATCH",
                                body: { enabled: !b.enabled },
                              });
                              showToast(b.enabled ? "외부 봇을 일시 중지했습니다." : "외부 봇을 재개했습니다.");
                              await refreshAll(true);
                            }),
                          ),
                      }),
                      el("button", {
                        type: "button",
                        className: "btn btn-sm",
                        disabled: extBusy,
                        textContent: "재발급",
                        onClick: () =>
                          openConfirmModal({
                            title: `토큰 재발급 (${b.name})`,
                            message: "기존 Bearer 토큰이 즉시 무효화되고 새 토큰이 1회 표시됩니다. 계속할까요?",
                            confirmLabel: "토큰 재발급",
                            danger: true,
                            onConfirm: () =>
                              withBusy(`ext:${b.id}`, () =>
                                runSafe(async () => {
                                  const res = await api(`/api/external-bots/${encodeURIComponent(b.id)}/rotate`, { method: "POST", body: {} });
                                  state.lastMintedExtToken = { id: res.bot.id, name: res.bot.name, label: res.bot.label, rawToken: res.rawToken };
                                  showToast("새 토큰을 발급했습니다.");
                                  await refreshAll(true);
                                }),
                              ),
                          }),
                      }),
                      el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        disabled: extBusy,
                        textContent: "폐기",
                        onClick: () =>
                          openConfirmModal({
                            title: `외부 봇 영구 폐기 (${b.name})`,
                            message: `외부 봇 '${b.id}' 토큰과 프록시를 영구 폐기할까요? 폐기 후 되돌릴 수 없습니다.`,
                            confirmLabel: "영구 폐기",
                            danger: true,
                            onConfirm: () =>
                              withBusy(`ext:${b.id}`, () =>
                                runSafe(async () => {
                                  await api(`/api/external-bots/${encodeURIComponent(b.id)}/revoke`, { method: "POST", body: {} });
                                  showToast("외부 봇 토큰을 즉시 폐기했습니다.");
                                  await refreshAll(true);
                                }),
                              ),
                          }),
                      }),
                    ])
                  : null,
              ]),
              isEditing && editDraft
                ? el(
                    "form",
                    {
                      id: `editExtBotForm-${b.id}`,
                      className: "inline-edit-box",
                      onSubmit: (ev) => {
                        ev.preventDefault();
                        const scopes = String(editDraft.allowedScopes || "")
                          .split(",")
                          .map((s) => s.trim())
                          .filter(Boolean);
                        withBusy(`ext:${b.id}`, () =>
                          runSafe(async () => {
                            await api(`/api/external-bots/${encodeURIComponent(b.id)}`, {
                              method: "PATCH",
                              body: {
                                name: String(editDraft.name || "").trim(),
                                label: String(editDraft.label || "").trim(),
                                allowedScopes: scopes,
                                includeGlobal: Boolean(editDraft.includeGlobal),
                                dailyProposalCap: Number(editDraft.dailyProposalCap || 10),
                                allowedCapabilities: editDraft.allowedCapabilities,
                                allowedTools: editDraft.allowedTools,
                              },
                            });
                            state.editingExtBotId = null;
                            state.editingExtBotDraft = null;
                            showToast(`외부 봇 '${b.id}' 권한을 저장했습니다.`);
                            await refreshAll(true);
                          }),
                        );
                      },
                    },
                    [
                      el("div", { className: "conflict-grid" }, [
                        el("input", {
                          type: "text",
                          className: "input",
                          "aria-label": `${b.id} 이름`,
                          value: editDraft.name,
                          onInput: (ev) => {
                            editDraft.name = ev.target.value;
                          },
                        }),
                        el("input", {
                          type: "text",
                          className: "input",
                          "aria-label": `${b.id} 배지`,
                          placeholder: "표시 배지",
                          value: editDraft.label,
                          onInput: (ev) => {
                            editDraft.label = ev.target.value;
                          },
                        }),
                      ]),
                      el("div", { className: "conflict-grid" }, [
                        el("input", {
                          type: "text",
                          className: "input",
                          "aria-label": `${b.id} 허용 범위`,
                          value: editDraft.allowedScopes,
                          onInput: (ev) => {
                            editDraft.allowedScopes = ev.target.value;
                          },
                        }),
                        el("input", {
                          type: "number",
                          min: 1,
                          max: 100,
                          className: "input",
                          "aria-label": `${b.id} 일일 제안 한도`,
                          value: String(editDraft.dailyProposalCap),
                          onInput: (ev) => {
                            editDraft.dailyProposalCap = Number(ev.target.value || 10);
                          },
                        }),
                      ]),
                      el("label", { className: "checkbox-inline" }, [
                        el("input", {
                          type: "checkbox",
                          checked: Boolean(editDraft.includeGlobal),
                          onChange: (ev) => {
                            editDraft.includeGlobal = ev.target.checked;
                          },
                        }),
                        el("span", { textContent: "전역(global) GMA 규칙 공유 허용" }),
                      ]),
                      el(
                        "div",
                        { className: "checkbox-grid" },
                        permittedCaps.map((capName) =>
                          el("label", { className: "checkbox-inline" }, [
                            el("input", {
                              type: "checkbox",
                              checked: editDraft.allowedCapabilities.includes(capName),
                              onChange: () => {
                                editDraft.allowedCapabilities = toggleCheckboxItem(editDraft.allowedCapabilities, capName);
                                triggerRender();
                              },
                            }),
                            el("span", { textContent: capName }),
                          ]),
                        ),
                      ),
                      el(
                        "div",
                        { className: "checkbox-grid" },
                        EXT_HUB_TOOL_NAMES.map((toolName) =>
                          el("label", { className: "checkbox-inline" }, [
                            el("input", {
                              type: "checkbox",
                              checked: editDraft.allowedTools.includes(toolName),
                              onChange: () => {
                                editDraft.allowedTools = toggleCheckboxItem(editDraft.allowedTools, toolName);
                                triggerRender();
                              },
                            }),
                            el("span", { textContent: toolName }),
                          ]),
                        ),
                      ),
                      el("div", { className: "row" }, [
                        el("button", { type: "submit", className: "btn btn-sm btn-primary", disabled: extBusy, textContent: "변경 저장" }),
                        el("button", {
                          type: "button",
                          className: "btn btn-sm",
                          textContent: "취소",
                          onClick: () => {
                            state.editingExtBotId = null;
                            state.editingExtBotDraft = null;
                            triggerRender();
                          },
                        }),
                      ]),
                    ],
                  )
                : null,
            ]);
          })
        : [el("div", { className: "lib-row muted", textContent: "아직 등록된 외부 봇이 없습니다." })],
    ),
  ];
}

function renderSettingsMessengersTab() {
  const gw = state.gatewayStatus;
  if (!gw) return [el("div", { className: "muted", textContent: "게이트웨이 상태를 불러오는 중..." })];

  return [
    el("div", { className: "inline-edit-box" }, [
      el("div", { className: "between" }, [
        el("span", { className: "bold", textContent: "Hermes 메신저 게이트웨이 (단일 인바운드 웹훅)" }),
        el("span", { className: `tag ${gw.configured || !gw.requireAuth ? "tag-ok" : "tag-warn"}`, textContent: gw.configured ? "웹훅 토큰 설정됨" : gw.requireAuth ? "토큰 미설정 (차단)" : "로컬 무인증 모드" }),
      ]),
      el("div", { className: "muted", textContent: "모든 메신저 입력은 자동 비신뢰(tainted) 태깅되며, /mcp 관리자 권한이나 L2 자가 승인 권한을 절대 가지지 않습니다." }),
      el("div", { className: "row" }, (gw.channels || []).map((ch) => el("span", { className: "tag" }, [channelMark(ch, 14), el("span", { textContent: ch })]))),
    ]),

    el("div", { className: "kv-list" }, [
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "수신 URL" }), el("div", { className: "kv-val", textContent: gw.inboundUrl })]),
      el("div", { className: "kv-row" }, [
        el("div", { className: "kv-key", textContent: "ntfy 모바일 푸시" }),
        el("div", { className: "between flex-1" }, [
          el("span", { className: "kv-val", textContent: gw.ntfyConfigured ? "연결됨 (L2 결재 시 앱 딥링크 푸시)" : "미설정 (선택: MYBEE_NTFY_URL)" }),
          gw.ntfyConfigured
            ? el("button", {
                type: "button",
                className: "btn btn-sm",
                disabled: state.busyActions.has("notify-test"),
                textContent: state.busyActions.has("notify-test") ? "발송 중..." : "테스트 알림 보내기",
                onClick: () =>
                  withBusy("notify-test", () =>
                    runSafe(async () => {
                      await api("/api/notify/test", { method: "POST", body: {} });
                      showToast("테스트 푸시 알림을 발송했습니다.");
                    }),
                  ),
              })
            : null,
        ]),
      ]),
    ]),

    el("div", { className: "between" }, [
      el("span", { className: "section-label", textContent: "안전 Hermes config.yaml 스니펫 (관리자 토큰 제외됨)" }),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        onClick: async () => {
          try {
            await navigator.clipboard.writeText(gw.hermesSnippet || "");
            showToast("Hermes 게이트웨이 설정 스니펫을 복사했습니다.");
          } catch {
            showToast("클립보드 복사를 사용할 수 없습니다.");
          }
        },
      }, [icon("copy", 13), el("span", { textContent: "YAML 복사" })]),
    ]),
    el("pre", { className: "mono-pre", textContent: gw.hermesSnippet || "" }),

    el("div", { className: "section-label", textContent: `최근 메신저 인입 실행 (${(gw.recentRuns || []).length}건)` }),
    ...(gw.recentRuns?.length
      ? gw.recentRuns.slice(0, 5).map((r) =>
          el("div", { className: "between step-trace-row" }, [
            el("span", { textContent: `${r.trigger_type} → ${r.bot_id} · ${r.summary || r.status}` }),
            el("button", { type: "button", className: "btn btn-sm", textContent: "보기", onClick: () => { closeModal(); openWorkspaceForRun(r.id); } }),
          ]),
        )
      : [el("div", { className: "muted", textContent: "아직 수신된 메신저 웹훅 실행이 없습니다." })]),
  ];
}

function renderSettingsSafetyTab() {
  const rules = state.botsData.policyRules || [];
  const docChecks = state.doctor?.checks || [];
  const globalKilled = Boolean(state.overview?.globalKilled);

  return [
    el("div", { className: "section-label", textContent: "새 L1 신뢰 승격 기본 임대 기간 (체크박스 승격 시 적용)" }),
    el(
      "div",
      { className: "scope-grid" },
      LEASE_OPTIONS.map((opt) =>
        el("button", {
          type: "button",
          className: `scope-card ${state.leaseHours === opt.hours ? "is-selected" : ""}`,
          onClick: () => {
            state.leaseHours = opt.hours;
            try {
              sessionStorage.setItem(KEYS.LEASE, String(opt.hours));
            } catch {
              // ignore
            }
            showToast(`승격 기본 임대 기간을 ${opt.label}로 설정했습니다.`);
            triggerRender();
          },
        }, [el("div", { className: "bold", textContent: opt.label }), el("div", { className: "muted", textContent: `${opt.hours}시간 만료` })]),
      ),
    ),

    el("div", { className: "lease-gauge-wrap" }, [
      el("div", { className: "between" }, [
        el("span", { className: "bold", textContent: `활성 L1 승격 규칙 ${rules.length}건` }),
        el("button", {
          type: "button",
          className: "btn btn-danger btn-sm",
          disabled: rules.length === 0 || state.busyActions.has("policy:revoke-all"),
          textContent: "승격 권한 전체 즉시 회수",
          onClick: () =>
            openConfirmModal({
              title: "승격 권한 전체 회수",
              message: `활성화된 L1 신뢰 승격 규칙 ${rules.length}건을 모두 회수할까요?`,
              confirmLabel: "전체 회수",
              danger: true,
              onConfirm: () =>
                withBusy("policy:revoke-all", () =>
                  runSafe(async () => {
                    const res = await api("/api/policy/revoke-all", { method: "POST", body: {} });
                    showToast(`승격 규칙 ${res.revokedCount || 0}건을 즉시 회수했습니다.`);
                    await refreshAll(true);
                  }),
                ),
            }),
        }),
      ]),
      progressSvg(Math.min(100, rules.length * 20), "lease-track", "lease-fill", 8, "lease-gauge-svg"),
      ...rules.slice(0, 6).map((r) =>
        el("div", { className: "between step-trace-row" }, [
          el("span", { textContent: `${r.botId} · ${r.capability} · ${JSON.stringify(r.condition)}` }),
          el("button", {
            type: "button",
            className: "btn btn-sm",
            disabled: state.busyActions.has(`policy:${r.id}`),
            textContent: "회수",
            onClick: () =>
              withBusy(`policy:${r.id}`, () =>
                runSafe(async () => {
                  await api(`/api/policy/rules/${encodeURIComponent(r.id)}`, { method: "DELETE" });
                  showToast("규칙 회수 완료");
                  await refreshAll(true);
                }),
              ),
          }),
        ]),
      ),
    ]),

    el("div", { className: "between step-trace-row" }, [
      el("div", { className: "col-tight" }, [
        el("span", { className: "bold", textContent: globalKilled ? "전역 비상 정지 활성 상태" : "전역 비상 정지 스위치" }),
        el("span", { className: "muted", textContent: "클릭 즉시 모든 봇·런타임 어댑터(Native/Paseo/Hermes)·대기 타이머를 중단합니다." }),
      ]),
      globalKilled
        ? state.killReleaseConfirm
          ? el("div", { className: "row" }, [
              el("button", { type: "button", className: "btn btn-sm btn-primary", textContent: "재가동 확인", onClick: handleReviveAll }),
              el("button", {
                type: "button",
                className: "btn btn-sm",
                textContent: "취소",
                onClick: () => {
                  state.killReleaseConfirm = false;
                  triggerRender();
                },
              }),
            ])
          : el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              textContent: "정지 해제",
              onClick: () => {
                state.killReleaseConfirm = true;
                triggerRender();
              },
            })
        : el("button", {
            type: "button",
            className: "btn btn-sm btn-danger",
            disabled: state.busyActions.has("kill-all"),
            textContent: "지금 비상 정지",
            onClick: () =>
              openConfirmModal({
                title: "전역 비상 정지 확인",
                message: "모든 봇, 런타임 어댑터 및 대기 중인 카운트다운을 즉시 중단할까요?",
                confirmLabel: "비상 정지",
                danger: true,
                onConfirm: handleKillAll,
              }),
          }),
    ]),

    el("div", { className: "between step-trace-row" }, [
      el("div", { className: "col-tight" }, [
        el("span", { className: "bold", textContent: "현재 브라우저 세션 종료" }),
        el("span", { className: "muted", textContent: "로그인 유지 쿠키와 세션 토큰을 모두 만료합니다." }),
      ]),
      el("button", {
        type: "button",
        className: "btn btn-sm",
        textContent: "로그아웃",
        onClick: () => {
          closeModal();
          handleLogout();
        },
      }),
    ]),

    el("div", { className: "section-label", textContent: `상시 안전 보호 자가점검 (실시간 Doctor ${docChecks.length}개 항목)` }),
    el(
      "div",
      { className: "lib-card" },
      docChecks.length > 0
        ? docChecks.map((chk) =>
            el("div", { className: "lib-row" }, [
              el("div", { className: "between" }, [
                el("div", { className: "col-tight flex-1" }, [
                  el("span", { className: "bold", textContent: chk.id }),
                  el("span", { className: "muted", textContent: chk.detail }),
                ]),
                el("span", {
                  className: `tag ${chk.status === "pass" ? "tag-ok" : chk.status === "warn" ? "tag-warn" : "tag-danger"}`,
                  textContent: chk.status.toUpperCase(),
                }),
              ]),
            ]),
          )
        : [el("div", { className: "lib-row muted", textContent: "점검 결과를 불러오는 중..." })],
    ),
  ];
}

export function renderCmdkModal() {
  const allActions = () => [
    { label: "홈 · 결재 대기 목록", run: () => { goHome(); closeModal(); } },
    { label: "루틴 · 봇 실행 관리", run: () => { navigateTo("routines"); closeModal(); } },
    { label: "기억 · GMA 판단 기준", run: () => { navigateTo("memory"); closeModal(); } },
    { label: "정시 브리핑 · ₩0 필터 보기", run: () => { openModal("briefing"); } },
    { label: "연결 · 안전 설정", run: () => openSettingsModal("connections") },
    {
      label: "즉시 비상 정지 (Kill All)",
      run: () =>
        openConfirmModal({
          title: "전역 비상 정지 확인",
          message: "실행 중인 모든 봇, 런타임 어댑터 및 대기 타이머를 즉시 중단할까요?",
          confirmLabel: "즉시 비상 정지",
          danger: true,
          restoreParent: false,
          onConfirm: handleKillAll,
        }),
    },
    ...state.inbox.map((t) => ({ label: `[결재] ${t.title || t.summary} (${t.botId})`, run: () => { closeModal(); openWorkspaceForTicket(t); } })),
    ...(state.botsData.bots || []).map((b) => ({ label: `[봇] ${b.name} (${b.id}) — 실행`, run: () => { closeModal(); handleSubmitCommand({ instruction: `${b.name} 정기 점검 실행`, botId: b.id, dryRun: false }); } })),
  ];

  const getFiltered = () => {
    const q = state.cmdkQuery.trim().toLowerCase();
    const base = allActions();
    return q ? base.filter((a) => a.label.toLowerCase().includes(q)) : base;
  };

  const listEl = el("div", { id: "cmdkList", className: "cmdk-list", role: "listbox", "aria-label": "빠른 이동 결과" });

  let initialActiveOptId = "";
  const renderRows = () => {
    const filtered = getFiltered();
    const visible = filtered.slice(0, 14);
    const searchInp = document.getElementById("cmdkSearchInput");
    if (visible.length === 0) {
      state.cmdkActiveIdx = 0;
      initialActiveOptId = "";
      if (searchInp) searchInp.removeAttribute("aria-activedescendant");
      listEl.replaceChildren(el("div", { className: "muted", textContent: "일치하는 항목이 없습니다." }));
      return;
    }
    state.cmdkActiveIdx = Math.max(0, Math.min(state.cmdkActiveIdx, visible.length - 1));
    const activeOptId = `cmdkOpt-${state.cmdkActiveIdx}`;
    initialActiveOptId = activeOptId;
    if (searchInp) searchInp.setAttribute("aria-activedescendant", activeOptId);
    const nodes = visible.map((item, idx) =>
      el(
        "button",
        {
          id: `cmdkOpt-${idx}`,
          type: "button",
          role: "option",
          "aria-selected": String(idx === state.cmdkActiveIdx),
          className: `cmdk-row ${idx === state.cmdkActiveIdx ? "is-active" : ""}`,
          onMouseenter: () => {
            if (state.cmdkActiveIdx !== idx) {
              state.cmdkActiveIdx = idx;
              renderRows();
            }
          },
          onClick: item.run,
        },
        [el("span", { textContent: item.label }), icon("arrowRight", 14)],
      ),
    );
    if (filtered.length > 14) {
      nodes.push(el("div", { className: "cmdk-more muted", textContent: `+${filtered.length - 14}건 더 있음 — 검색어를 좁혀 주세요` }));
    }
    listEl.replaceChildren(...nodes);
  };

  renderRows();

  return renderModalShell({
    ariaLabel: "빠른 이동",
    sizeClass: "cmdk-box",
    children: [
      el("div", { className: "ws-header" }, [
        icon("search", 16),
        el("input", {
          id: "cmdkSearchInput",
          type: "search",
          role: "combobox",
          "aria-expanded": "true",
          "aria-autocomplete": "list",
          "aria-controls": "cmdkList",
          "aria-activedescendant": initialActiveOptId || null,
          className: "ws-composer-input",
          "aria-label": "빠른 이동 검색",
          placeholder: "화면, 결재 티켓, 봇, 비상 정지 검색...",
          value: state.cmdkQuery,
          onInput: (e) => {
            state.cmdkQuery = e.target.value;
            state.cmdkActiveIdx = 0;
            renderRows();
          },
          onKeydown: (e) => {
            if (isImeEvent(e)) return;
            const visibleCount = Math.min(14, getFiltered().length);
            if (e.key === "ArrowDown" && visibleCount > 0) {
              e.preventDefault();
              state.cmdkActiveIdx = (state.cmdkActiveIdx + 1) % visibleCount;
              renderRows();
            } else if (e.key === "ArrowUp" && visibleCount > 0) {
              e.preventDefault();
              state.cmdkActiveIdx = (state.cmdkActiveIdx - 1 + visibleCount) % visibleCount;
              renderRows();
            } else if (e.key === "Enter" && visibleCount > 0) {
              e.preventDefault();
              const target = getFiltered()[state.cmdkActiveIdx];
              if (target) target.run();
            }
          },
        }),
        el("button", { type: "button", className: "btn btn-sm btn-ghost", textContent: "Esc", onClick: closeModal }),
      ]),
      listEl,
    ],
  });
}

export function renderDryRunModal() {
  const res = state.lastDryRunResult;
  const actions = res?.run?.previewActions || [];
  return renderModalShell({
    ariaLabel: "Dry-Run 시뮬레이션 결과",
    sizeClass: "modal-1col",
    children: [
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", { className: "bold", textContent: `Dry-Run 미리보기 (${res?.botId || ""})` }),
          el("button", { type: "button", className: "btn btn-sm", textContent: "닫기", onClick: closeModal }),
        ]),
        el("div", { className: "safe-attach" }, [icon("shield", 15), el("span", { textContent: res?.run?.summary || "외부 부작용 없이 예상 동작만 기록되었습니다." })]),
        actions.length > 0
          ? actions.map((a, i) =>
              el("div", { className: "step-trace-row" }, [
                el("div", { className: "between" }, [
                  el("span", { className: "bold", textContent: `#${i + 1} ${a.capability}` }),
                  el("span", { className: `tag ${a.level === "L2" ? "tag-warn" : ""}`, textContent: a.level }),
                ]),
                el("pre", { className: "mono-pre", textContent: JSON.stringify(a.rawPayload ?? a.payload ?? {}, null, 2) }),
              ]),
            )
          : [el("div", { className: "muted", textContent: "이번 Dry-Run에서 실행 예정인 도구 호출이 없습니다." })],
      ]),
    ],
  });
}

export function renderUndoLearnedModal() {
  const mem = state.lastAutoLearned;
  return renderModalShell({
    ariaLabel: "직전 자동 학습 되돌리기",
    sizeClass: "modal-1col",
    children: [
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", { className: "bold", textContent: "직전 자동 학습 되돌리기 확인" }),
          el("button", { type: "button", className: "btn btn-sm", textContent: "닫기", onClick: closeModal }),
        ]),
        mem
          ? el("div", { className: "col" }, [
              el("div", { className: "step-trace-row" }, [
                el("div", { className: "row" }, [
                  el("span", { className: "tag tag-info", textContent: mem.learnedSource }),
                  el("span", { className: "tag", textContent: mem.scope }),
                  el("span", { className: "muted", textContent: fmtIsoShort(mem.learnedAt) }),
                ]),
                el("div", { className: "bold", textContent: mem.text }),
              ]),
              el("div", { className: "row" }, [
                el("button", {
                  type: "button",
                  className: "btn btn-danger btn-sm",
                  disabled: state.busyActions.has(`undo-learned:${mem.id}`),
                  textContent: state.busyActions.has(`undo-learned:${mem.id}`) ? "철회 중..." : "이 학습 철회하기",
                  onClick: () =>
                    withBusy(`undo-learned:${mem.id}`, () =>
                      runSafe(async () => {
                        await api("/api/memory/withdraw", { method: "POST", body: { id: mem.id, reason: "직전 자동 학습 되돌리기" } });
                        closeModal();
                        showToast("직전 자동 학습 규칙을 철회했습니다.");
                        await refreshAll(true);
                      }),
                    ),
                }),
                el("button", { type: "button", className: "btn btn-sm", textContent: "유지", onClick: closeModal }),
              ]),
            ])
          : el("div", { className: "muted", textContent: "철회할 자동 학습 기억이 없습니다." }),
      ]),
    ],
  });
}

export function renderConfirmModal() {
  const cfg = state.confirmAction;
  if (!cfg) return null;
  const busy = state.busyActions.has("confirm-modal");
  return renderModalShell({
    ariaLabel: cfg.title || "확인",
    sizeClass: "modal-1col",
    children: [
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", { className: "bold", textContent: cfg.title || "작업 확인" }),
          el("button", { type: "button", className: "btn btn-sm", disabled: busy, textContent: "취소", onClick: closeModal }),
        ]),
        el("p", { className: "muted", textContent: cfg.message || "" }),
        el("div", { className: "row" }, [
          el("button", {
            id: "confirmModalOkBtn",
            type: "button",
            className: `btn btn-sm ${cfg.danger ? "btn-danger" : "btn-primary"}`,
            disabled: busy,
            textContent: busy ? "처리 중..." : cfg.confirmLabel || "확인",
            onClick: () =>
              withBusy("confirm-modal", async () => {
                const fn = cfg.onConfirm;
                try {
                  if (typeof fn === "function") await fn();
                } finally {
                  if (state.activeModal === "confirm" && state.confirmAction === cfg) {
                    closeModal({ force: true });
                  }
                }
              }),
          }),
          el("button", { type: "button", className: "btn btn-sm", disabled: busy, textContent: "닫기", onClick: closeModal }),
        ]),
      ]),
    ],
  });
}

export function renderLoginScreen() {
  let pass = "";
  const errNode = el("p", { className: "error-text", hidden: true });
  const isTokenMode = state.loginMode === "token";
  const submitBtn = el("button", { type: "submit", className: "btn btn-primary", textContent: "접속하기" });

  return el("div", { className: "backdrop" }, [
    el("form", {
      className: "login-card",
      onSubmit: async (e) => {
        e.preventDefault();
        if (state.activeLoginToken || state.busyActions.has("auth:login")) return;
        const loginToken = Symbol("auth:login");
        state.activeLoginToken = loginToken;
        state.busyActions.add("auth:login");
        submitBtn.disabled = true;
        submitBtn.textContent = "접속 중...";
        errNode.hidden = true;
        const submitGen = state.authGen;
        const ctrl = new AbortController();
        state.authAbortControllers.add(ctrl);
        try {
          const directAuth = makeDirectAuthHeader(state.loginUser, pass, state.loginMode);
          const loginResp = await fetch("/api/auth/login", {
            method: "POST",
            credentials: "same-origin",
            signal: ctrl.signal,
            headers: { Authorization: directAuth, "Content-Type": "application/json" },
            body: JSON.stringify({ remember: Boolean(state.rememberLogin) }),
          });
          if (submitGen !== state.authGen || ctrl.signal.aborted) return;
          if (!loginResp.ok) {
            const errJson = await loginResp.json().catch(() => ({}));
            if (submitGen !== state.authGen || ctrl.signal.aborted) return;
            throw new Error(errJson.error || "아이디 또는 비밀번호/토큰이 올바르지 않습니다.");
          }
          const data = await loginResp.json();
          if (submitGen !== state.authGen || ctrl.signal.aborted) return;
          const sessionToken = data?.sessionToken;
          if (sessionToken) {
            try {
              sessionStorage.setItem(KEYS.SESSION, sessionToken);
            } catch {
              // ignore
            }
            state.authHeader = `Bearer ${sessionToken}`;
          } else {
            try {
              sessionStorage.removeItem(KEYS.SESSION);
              sessionStorage.removeItem("ak_session");
            } catch {
              // ignore
            }
            state.authHeader = "";
          }
          state.authGen += 1;
          const loginEpoch = state.authGen;
          state.logoutWarning = null;
          state.pendingLogoutRetryAuth = "";
          state.pendingLogoutRetryToken = "";
          state.authRequired = false;
          await refreshAll(true);
          if (state.authRequired || loginEpoch !== state.authGen) return;
          startSseHook();
        } catch (err) {
          if (submitGen !== state.authGen || ctrl.signal.aborted || err?.name === "AbortError") return;
          errNode.textContent = err.message;
          errNode.hidden = false;
        } finally {
          state.authAbortControllers.delete(ctrl);
          if (state.activeLoginToken === loginToken) {
            state.activeLoginToken = null;
            state.busyActions.delete("auth:login");
          }
          if (!state.activeLoginToken) {
            submitBtn.disabled = false;
            submitBtn.textContent = "접속하기";
          }
        }
      },
    }, [
      el("h2", { className: "page-title", textContent: "MyBee 로그인" }),
      el("p", { className: "muted", textContent: "실행 권한과 결재함을 보호하기 위해 인증이 필요합니다." }),
      state.logoutWarning
        ? el("div", { id: "logoutWarningBanner", className: "boot-error-banner", role: "alert" }, [
            el("span", { textContent: state.logoutWarning }),
            el("button", {
              id: "retryLogoutBtn",
              type: "button",
              className: "btn btn-sm",
              textContent: "로그아웃 재시도",
              onClick: () => handleLogout(state.pendingLogoutRetryAuth, state.pendingLogoutRetryToken),
            }),
          ])
        : null,
      el("div", { className: "seg", role: "tablist", "aria-label": "로그인 인증 방식" }, [
        el("button", {
          id: "loginModePasswordBtn",
          type: "button",
          role: "tab",
          "aria-selected": String(!isTokenMode),
          className: `seg-btn ${!isTokenMode ? "is-active" : ""}`,
          textContent: "비밀번호",
          onClick: () => {
            state.loginMode = "password";
            triggerRender();
          },
        }),
        el("button", {
          id: "loginModeTokenBtn",
          type: "button",
          role: "tab",
          "aria-selected": String(isTokenMode),
          className: `seg-btn ${isTokenMode ? "is-active" : ""}`,
          textContent: "API 토큰",
          onClick: () => {
            state.loginMode = "token";
            triggerRender();
          },
        }),
      ]),
      !isTokenMode
        ? el("label", { className: "col-tight" }, [
            el("span", { className: "section-label", textContent: "사용자 (기본: admin)" }),
            el("input", {
              type: "text",
              className: "input",
              value: state.loginUser,
              autocomplete: "username",
              onKeydown: (e) => {
                if (isImeEvent(e) && e.key === "Enter") e.preventDefault();
              },
              onInput: (e) => {
                state.loginUser = e.target.value;
              },
            }),
          ])
        : null,
      el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: isTokenMode ? "MYBEE_API_TOKEN (Bearer 토큰)" : "비밀번호" }),
        el("input", {
          type: "password",
          className: "input",
          required: true,
          autocomplete: "current-password",
          placeholder: isTokenMode ? "API 토큰을 입력하세요" : "비밀번호를 입력하세요",
          onInput: (e) => {
            pass = e.target.value;
          },
        }),
      ]),
      el("label", { className: "checkbox-inline" }, [
        el("input", {
          id: "loginRememberCheckbox",
          type: "checkbox",
          checked: Boolean(state.rememberLogin),
          onChange: (e) => {
            state.rememberLogin = e.target.checked;
          },
        }),
        el("span", { textContent: "이 기기 로그인 유지 (14일 HttpOnly 쿠키)" }),
      ]),
      errNode,
      submitBtn,
    ]),
  ]);
}
