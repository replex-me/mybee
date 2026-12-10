// Modal Dialogs & Login Overlay for MyBee (Zero-XSS DOM only).
import { channelMark, el, icon, progressSvg } from "/icons.js";
import {
  api,
  closeModal,
  fmtIsoShort,
  handleKillAll,
  handleReviveAll,
  handleSubmitCommand,
  isImeEvent,
  KEYS,
  LEASE_OPTIONS,
  loadSettingsExtras,
  makeDirectAuthHeader,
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
                      textContent: "되돌리기",
                      onClick: () => runSafe(async () => {
                        await api(`/api/undo/${encodeURIComponent(a.id)}`, { method: "POST", body: {} });
                        showToast("L1 작업을 되돌렸습니다.");
                        await refreshAll(true);
                      }),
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
        className: `sb-item ${state.settingsTab === id ? "is-active" : ""}`,
        onClick: () => {
          state.settingsTab = id;
          triggerRender();
        },
      },
      [el("span", { className: "sb-item-left" }, [icon(ic, 15), el("span", { textContent: label })])],
    );

  let body;
  if (state.settingsTab === "messengers") body = renderSettingsMessengersTab();
  else if (state.settingsTab === "safety") body = renderSettingsSafetyTab();
  else body = renderSettingsConnectionsTab();

  return renderModalShell({
    ariaLabel: "연결 및 안전 설정",
    sizeClass: "modal-2col",
    children: [
      el("nav", { className: "modal-nav", "aria-label": "설정 메뉴" }, [
        el("div", { className: "modal-nav-title", textContent: "연결 · 안전" }),
        navTab("connections", "내 PC · AI 연결", "terminal"),
        navTab("messengers", "메신저 연동", "wifi"),
        navTab("safety", "권한 · 비상 정지", "shield"),
      ]),
      el("div", { className: "modal-body" }, [
        el("div", { className: "modal-head" }, [
          el("span", {
            className: "bold",
            textContent:
              state.settingsTab === "messengers"
                ? "메신저 연동 (Hermes 인바운드)"
                : state.settingsTab === "safety"
                  ? "권한 임대 · 비상 정지 · 상시 보호"
                  : "내 PC · CLI · 어댑터 · 메일/캘린더 드라이버",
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

  return [
    el("div", { className: "between step-trace-row" }, [
      el("div", { className: "col-tight" }, [
        el("span", { className: "bold", textContent: `내 호스트 노드 (${nodeAddr})` }),
        el("span", { className: "muted", textContent: "로컬 루프백 바인딩 + BlindVault 비밀 격리 활성" }),
      ]),
      el("button", { type: "button", className: "btn btn-sm", onClick: () => loadSettingsExtras(true) }, [
        icon("refresh", 13),
        el("span", { textContent: "실시간 Doctor 진단" }),
      ]),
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
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "ntfy 모바일 푸시" }), el("div", { className: "kv-val", textContent: gw.ntfyConfigured ? "연결됨 (L2 결재 즉시 푸시)" : "미설정 (선택: MYBEE_NTFY_URL)" })]),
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
          disabled: rules.length === 0,
          textContent: "승격 권한 전체 즉시 회수",
          onClick: () => runSafe(async () => {
            const res = await api("/api/policy/revoke-all", { method: "POST", body: {} });
            showToast(`승격 규칙 ${res.revokedCount || 0}건을 즉시 회수했습니다.`);
            await refreshAll(true);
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
            textContent: "회수",
            onClick: () => runSafe(async () => {
              await api(`/api/policy/rules/${encodeURIComponent(r.id)}`, { method: "DELETE" });
              showToast("규칙 회수 완료");
              await refreshAll(true);
            }),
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
        : el("button", { type: "button", className: "btn btn-sm btn-danger", textContent: "지금 비상 정지", onClick: handleKillAll }),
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
    { label: "홈 · 결재 대기 목록", run: () => { state.view = "home"; closeModal(); } },
    { label: "루틴 · 봇 실행 관리", run: () => { state.view = "routines"; closeModal(); } },
    { label: "기억 · GMA 판단 기준", run: () => { state.view = "memory"; closeModal(); } },
    { label: "정시 브리핑 · ₩0 필터 보기", run: () => { openModal("briefing"); } },
    { label: "연결 · 안전 설정", run: () => openSettingsModal("connections") },
    { label: "즉시 비상 정지 (Kill All)", run: () => { closeModal(); handleKillAll(); } },
    ...state.inbox.map((t) => ({ label: `[결재] ${t.title || t.summary} (${t.botId})`, run: () => { closeModal(); openWorkspaceForTicket(t); } })),
    ...(state.botsData.bots || []).map((b) => ({ label: `[봇] ${b.name} (${b.id}) — 실행`, run: () => { closeModal(); handleSubmitCommand({ instruction: `${b.name} 정기 점검 실행`, botId: b.id, dryRun: false }); } })),
  ];

  const getFiltered = () => {
    const q = state.cmdkQuery.trim().toLowerCase();
    const base = allActions();
    return q ? base.filter((a) => a.label.toLowerCase().includes(q)) : base;
  };

  const listEl = el("div", { className: "cmdk-list", role: "listbox", "aria-label": "빠른 이동 결과" });

  const renderRows = () => {
    const filtered = getFiltered();
    const visible = filtered.slice(0, 14);
    if (visible.length === 0) {
      state.cmdkActiveIdx = 0;
      listEl.replaceChildren(el("div", { className: "muted", textContent: "일치하는 항목이 없습니다." }));
      return;
    }
    state.cmdkActiveIdx = Math.max(0, Math.min(state.cmdkActiveIdx, visible.length - 1));
    const nodes = visible.map((item, idx) =>
      el(
        "button",
        {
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
        ...actions.map((a, i) =>
          el("div", { className: "step-trace-row" }, [
            el("div", { className: "between" }, [
              el("span", { className: "bold", textContent: `#${i + 1} ${a.capability}` }),
              el("span", { className: `tag ${a.level === "L2" ? "tag-warn" : ""}`, textContent: a.level }),
            ]),
            el("pre", { className: "mono-pre", textContent: JSON.stringify(a.payload || {}, null, 2) }),
          ]),
        ),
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
                  textContent: "이 학습 철회하기",
                  onClick: () => runSafe(async () => {
                    await api("/api/memory/withdraw", { method: "POST", body: { id: mem.id, reason: "직전 자동 학습 되돌리기" } });
                    closeModal();
                    showToast("직전 자동 학습 규칙을 철회했습니다.");
                    await refreshAll(true);
                  }),
                }),
                el("button", { type: "button", className: "btn btn-sm", textContent: "유지", onClick: closeModal }),
              ]),
            ])
          : el("div", { className: "muted", textContent: "철회할 자동 학습 기억이 없습니다." }),
      ]),
    ],
  });
}

export function renderLoginScreen() {
  let pass = "";
  const errNode = el("p", { className: "error-text", hidden: true });

  return el("div", { className: "backdrop" }, [
    el("form", {
      className: "login-card",
      onSubmit: async (e) => {
        e.preventDefault();
        try {
          const directAuth = makeDirectAuthHeader(state.loginUser, pass);
          const loginResp = await fetch("/api/auth/login", {
            method: "POST",
            headers: { Authorization: directAuth, "Content-Type": "application/json" },
            body: "{}",
          });
          if (!loginResp.ok) throw new Error("아이디 또는 비밀번호/토큰이 올바르지 않습니다.");
          const { sessionToken } = await loginResp.json();
          try {
            sessionStorage.setItem(KEYS.SESSION, sessionToken);
          } catch {
            // ignore
          }
          state.authHeader = `Bearer ${sessionToken}`;
          state.authRequired = false;
          await refreshAll(true);
          startSseHook();
        } catch (err) {
          errNode.textContent = err.message;
          errNode.hidden = false;
        }
      },
    }, [
      el("h2", { className: "page-title", textContent: "MyBee 로그인" }),
      el("p", { className: "muted", textContent: "실행 권한과 결재함을 보호하기 위해 인증이 필요합니다." }),
      el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "사용자 (기본: admin)" }),
        el("input", {
          type: "text",
          className: "input",
          value: state.loginUser,
          autocomplete: "username",
          onInput: (e) => {
            state.loginUser = e.target.value;
          },
        }),
      ]),
      el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "비밀번호 또는 API 토큰" }),
        el("input", {
          type: "password",
          className: "input",
          required: true,
          autocomplete: "current-password",
          onInput: (e) => {
            pass = e.target.value;
          },
        }),
      ]),
      errNode,
      el("button", { type: "submit", className: "btn btn-primary", textContent: "접속하기" }),
    ]),
  ]);
}
