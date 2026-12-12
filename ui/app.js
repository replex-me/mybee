// Entrypoint shell, SSE real-time sync, countdown timer, and keyboard navigation for MyBee.
import { el, icon, progressSvg } from "/icons.js";
import {
  renderBriefingModal,
  renderCmdkModal,
  renderConfirmModal,
  renderDryRunModal,
  renderLoginScreen,
  renderSettingsModal,
  renderUndoLearnedModal,
} from "/modals.js";
import {
  appEl,
  clearSessionAuth,
  closeModal,
  findCountdownTicketForEscape,
  fmtRelTime,
  getActiveCountdownTickets,
  goHome,
  handleCancelCountdown,
  handleKillAll,
  handleReviveAll,
  isImeEvent,
  isUserEditingInApp,
  KEYS,
  navigateTo,
  openCmdkModal,
  openConfirmModal,
  openModal,
  openSettingsModal,
  openWorkspaceForRun,
  openWorkspaceForTicket,
  patchTicketInCaches,
  refreshAll,
  runSafe,
  setHooks,
  state,
  toggleTheme,
} from "/state.js";
import { renderMemoryView, renderRoutinesView } from "/views-manage.js";
import { renderHomeView, renderWorkspaceView } from "/views-workspace.js";

const SCROLL_SELECTORS = [
  ".page-scroll",
  ".ws-chat-scroll",
  ".canvas-body",
  ".sb-threads",
  ".modal-body",
];

let hasConnectedSseOnce = false;
const expiredCountdownNotified = new Map();

function updateSseStatus() {
  const dot = document.getElementById("sseDot");
  const label = document.getElementById("sseLabel");
  if (dot) {
    dot.className = `dot ${state.sseOnline ? "dot-ok" : "dot-warn"}`;
  }
  if (label) {
    label.textContent = state.sseOnline ? "실시간 동기화 중" : "실시간 재연결 대기";
  }
}

function stopSse() {
  clearTimeout(state.sseReconnectTimer);
  clearTimeout(state.sseDebounceTimer);
  state.sseReconnectTimer = null;
  state.sseDebounceTimer = null;
  if (state.sseAbort) {
    try {
      state.sseAbort.abort();
    } catch {
      // ignore abort errors during teardown
    }
    state.sseAbort = null;
  }
  state.sseOnline = false;
  updateSseStatus();
}

function scheduleSseRefresh() {
  clearTimeout(state.sseDebounceTimer);
  state.sseDebounceTimer = setTimeout(() => {
    state.sseDebounceTimer = null;
    refreshAll(false).catch(() => {});
  }, 200);
}

async function startSse() {
  stopSse();
  if (state.authRequired) return;

  const abort = new AbortController();
  state.sseAbort = abort;

  const scheduleReconnect = () => {
    if (abort.signal.aborted || state.authRequired) return;
    state.sseOnline = false;
    updateSseStatus();
    clearTimeout(state.sseReconnectTimer);
    const delay = state.sseRetryMs;
    state.sseRetryMs = Math.min(15000, Math.round(state.sseRetryMs * 1.6));
    state.sseReconnectTimer = setTimeout(() => {
      startSse().catch(() => {});
    }, delay);
  };

  try {
    const headers = state.authHeader ? { Authorization: state.authHeader } : {};
    const resp = await fetch("/events", { headers, credentials: "same-origin", signal: abort.signal });
    if (resp.status === 401) {
      hasConnectedSseOnce = false;
      clearSessionAuth();
      stopSse();
      render();
      return;
    }
    if (!resp.ok || !resp.body) {
      throw new Error(`SSE HTTP ${resp.status}`);
    }

    state.sseOnline = true;
    state.sseRetryMs = 1000;
    updateSseStatus();

    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    while (!abort.signal.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const frames = buffer.split(/\r?\n\r?\n/);
      buffer = frames.pop() || "";

      for (const frame of frames) {
        let eventName = "message";
        let hasData = false;
        const dataLines = [];
        for (const rawLine of frame.split(/\r?\n/)) {
          if (!rawLine || rawLine.startsWith(":")) continue;
          if (rawLine.startsWith("event:")) {
            eventName = rawLine.slice(6).trim() || "message";
          } else if (rawLine.startsWith("data:")) {
            hasData = true;
            dataLines.push(rawLine.startsWith("data: ") ? rawLine.slice(6) : rawLine.slice(5));
          }
        }
        if (!hasData && eventName === "message") continue;
        state.sseOnline = true;
        updateSseStatus();
        if (eventName === "ping") {
          continue;
        }
        if (eventName === "connected") {
          if (hasConnectedSseOnce) {
            scheduleSseRefresh();
          } else {
            hasConnectedSseOnce = true;
          }
          continue;
        }
        if (eventName.startsWith("ticket.") && dataLines.length > 0) {
          try {
            const payload = JSON.parse(dataLines.join("\n"));
            const ticketObj = payload?.ticket?.id ? payload.ticket : payload?.id ? payload : null;
            if (ticketObj) patchTicketInCaches(ticketObj);
          } catch {
            // ignore malformed ticket event payload and fall back to refresh
          }
        }
        scheduleSseRefresh();
      }
    }
    scheduleReconnect();
  } catch (err) {
    if (err?.name === "AbortError" || abort.signal.aborted) return;
    scheduleReconnect();
  }
}

function tickCountdowns() {
  if (!state.liveCountdownNodes.length) {
    expiredCountdownNotified.clear();
    return;
  }
  const now = Date.now();
  let expiredAny = false;
  const activeIds = new Set();

  for (const node of state.liveCountdownNodes) {
    if (!node.textNode.isConnected) continue;
    const tid = node.ticketId || "__default__";
    const ver = node.version || 1;
    activeIds.add(tid);
    const remMs = Math.max(0, node.untilMs - now);
    const denom = Math.max(1, node.durationMs || state.overview?.countdownMs || 5000);
    const pct = Math.max(0, Math.min(100, (remMs / denom) * 100));
    node.textNode.textContent = remMs > 0 ? `${(remMs / 1000).toFixed(1)}초 후 실행` : "실행 반영 중...";
    node.svgHolder.replaceChildren(progressSvg(pct, "grace-svg-track", "grace-svg-fill", 6));
    if (remMs <= 0) {
      const prev = expiredCountdownNotified.get(tid);
      const prevSameVer = prev && prev.version === ver ? prev : { version: ver, lastAt: 0, tries: 0 };
      if (prevSameVer.tries < 3 && now - prevSameVer.lastAt >= 2000) {
        expiredCountdownNotified.set(tid, { version: ver, lastAt: now, tries: prevSameVer.tries + 1 });
        expiredAny = true;
      }
    }
  }
  for (const k of expiredCountdownNotified.keys()) {
    if (!activeIds.has(k)) expiredCountdownNotified.delete(k);
  }

  if (expiredAny) {
    refreshAll(false).catch(() => {});
  }
}

function renderKillTopBar() {
  if (!state.overview?.globalKilled) return null;
  return el("div", { className: "kill-top-bar", role: "alert" }, [
    el("div", { className: "kill-top-left" }, [
      icon("stop", 16),
      el("span", { textContent: "전역 비상 정지 활성 상태 — 모든 봇, 런타임 어댑터 및 대기 타이머가 중단되었습니다." }),
    ]),
    el("div", { className: "row" }, [
      state.killReleaseConfirm
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            textContent: "재가동 확인",
            onClick: handleReviveAll,
          })
        : el("button", {
            type: "button",
            className: "btn btn-sm",
            textContent: "정지 해제",
            onClick: () => {
              state.killReleaseConfirm = true;
              render();
            },
          }),
      state.killReleaseConfirm
        ? el("button", {
            type: "button",
            className: "btn btn-sm btn-ghost-light",
            textContent: "취소",
            onClick: () => {
              state.killReleaseConfirm = false;
              render();
            },
          })
        : el("button", {
            id: "killSafetyBtn",
            type: "button",
            className: "btn btn-sm btn-ghost-light",
            textContent: "안전 설정",
            onClick: () => openSettingsModal("safety"),
          }),
    ]),
  ]);
}

function renderBootErrorBanner() {
  if (!state.bootError) return null;
  return el("div", { className: "boot-error-banner", role: "alert" }, [
    el("span", { textContent: `데이터 동기화 오류: ${state.bootError}` }),
    el("button", {
      type: "button",
      className: "btn btn-sm",
      textContent: "다시 시도",
      onClick: () => runSafe(async () => {
        await refreshAll(true);
        if (!state.sseAbort && !state.authRequired) startSse();
      }),
    }),
  ]);
}

function syncGraceBarDom() {
  if (state.authRequired) return;
  const shellMain = appEl.querySelector(".shell-main");
  if (!shellMain) return;
  const oldBar = shellMain.querySelector("#shellGraceBar");
  if (oldBar) {
    state.liveCountdownNodes = state.liveCountdownNodes.filter((n) => !oldBar.contains(n.textNode));
  }
  const nextBar = renderGraceBar();
  if (oldBar && nextBar) {
    oldBar.replaceWith(nextBar);
  } else if (oldBar && !nextBar) {
    oldBar.remove();
  } else if (!oldBar && nextBar) {
    const mainEl = shellMain.querySelector(".main-area");
    if (mainEl) shellMain.insertBefore(nextBar, mainEl);
    else shellMain.appendChild(nextBar);
  }
  if (nextBar) tickCountdowns();
}

function renderGraceBar() {
  const countdowns = getActiveCountdownTickets();
  if (countdowns.length === 0) return null;

  const first = countdowns[0];
  const untilMs = new Date(first.countdownUntil || Date.now()).getTime();
  const textNode = el("strong", { className: "tabular", textContent: "" });
  const svgHolder = el("div", { className: "grace-bar-track-wrap" });
  state.liveCountdownNodes.push({
    ticketId: first.id,
    version: first.version || 1,
    textNode,
    svgHolder,
    untilMs,
    durationMs: state.overview?.countdownMs || 5000,
    summary: first.summary,
  });

  const labelText =
    countdowns.length > 1
      ? `유예 중 (${countdowns.length}건): ${first.summary || first.title}`
      : `유예 중: ${first.summary || first.title}`;

  return el(
    "div",
    {
      className: "global-grace-bar",
      id: "shellGraceBar",
      "data-ticket-id": first.id,
      "data-ticket-version": String(first.version || 1),
    },
    [
    el("span", { className: "bold", textContent: labelText }),
    textNode,
    svgHolder,
    el("div", { className: "row" }, [
      el("button", {
        type: "button",
        className: "btn btn-sm",
        textContent: "열기",
        onClick: () => openWorkspaceForTicket(first),
      }),
      el("button", {
        type: "button",
        className: "btn btn-danger btn-sm",
        disabled: state.busyActions.has(`ticket-cancel:${first.id}`),
        textContent: "지금 취소 (Esc)",
        onClick: () => handleCancelCountdown(first.id, first.version),
      }),
    ]),
  ]);
}

function ticketRiskBadge(ticket) {
  if (ticket.status === "executing") return "실행중";
  if (ticket.status === "countdown") return "유예";
  const sigs = ticket.riskSignals || [];
  if (sigs.some((s) => s.severity === "high")) return "위험";
  if (sigs.some((s) => s.severity === "medium")) return "주의";
  return "";
}

function renderSidebar() {
  const bots = state.botsData.bots || [];
  const activeBotsCount = bots.filter((b) => b.enabled && !b.killed).length;
  const inboxTotal = Math.max(state.inboxTotal || 0, state.inbox.length);
  const activeMemCount = state.memoryCounts?.active ?? 0;
  const conflictCount = state.memoryCounts?.conflict ?? 0;
  const rail = state.sidebarRail && !state.mobSidebarOpen;

  const navBtn = (id, label, ic, count = 0, warnCount = 0) =>
    el(
      "button",
      {
        type: "button",
        className: `sb-item ${state.view === id ? "is-active" : ""}`,
        "aria-label": label,
        "aria-current": state.view === id ? "page" : undefined,
        title: rail ? label : "",
        onClick: () => {
          if (id === "home") return goHome();
          navigateTo(id);
        },
      },
      [
        el("span", { className: "sb-item-left" }, [
          icon(ic, 16),
          rail ? null : el("span", { className: "sb-item-title", textContent: label }),
        ]),
        !rail && (count > 0 || warnCount > 0)
          ? el("span", {
              className: `sb-count tabular ${warnCount > 0 ? "is-warn" : ""}`,
              textContent: warnCount > 0 ? `${count} · !${warnCount}` : String(count),
            })
          : null,
      ],
    );

  const shownTickets = state.inbox.slice(0, 8);
  const extraPending = Math.max(0, inboxTotal - shownTickets.length);
  const recentRuns = (state.digest.runs || []).slice(0, 5);
  const globalKilled = Boolean(state.overview?.globalKilled);

  const threadItems =
    shownTickets.length > 0
      ? [
          ...shownTickets.map((t) =>
            el(
              "button",
              {
                type: "button",
                className: `sb-item ${state.view === "workspace" && state.selectedTicketId === t.id ? "is-active" : ""}`,
                "aria-label": `결재 대기: ${t.title || t.summary}`,
                title: t.title,
                onClick: () => {
                  state.mobSidebarOpen = false;
                  openWorkspaceForTicket(t);
                },
              },
              [
                el("span", { className: "sb-item-left" }, [
                  el("span", {
                    className: `dot ${t.status === "countdown" || t.status === "executing" ? "dot-warn" : (t.riskSignals || []).some((s) => s.severity === "high") ? "dot-danger" : "dot-ok"}`,
                  }),
                  rail ? null : el("span", { className: "sb-item-title", textContent: t.title || t.summary }),
                ]),
                !rail
                  ? el("span", {
                      className: "sb-count tabular",
                      textContent: ticketRiskBadge(t),
                    })
                  : null,
              ],
            ),
          ),
          !rail && extraPending > 0
            ? el("button", {
                type: "button",
                className: "sb-more-note",
                textContent: `+${extraPending}건 더 대기 중`,
                onClick: () => goHome(),
              })
            : null,
        ]
      : recentRuns.map((r) => {
          const runBotLabel = r.bot_id || r.botId || "";
          const runTimeIso = r.started_at || r.startedAt || r.created_at || r.createdAt;
          return el(
            "button",
            {
              type: "button",
              className: `sb-item ${state.view === "workspace" && state.selectedRunId === r.id ? "is-active" : ""}`,
              "aria-label": `최근 실행: ${r.summary || runBotLabel}`,
              title: r.summary || runBotLabel,
              onClick: () => {
                state.mobSidebarOpen = false;
                openWorkspaceForRun(r.id);
              },
            },
            [
              el("span", { className: "sb-item-left" }, [
                el("span", {
                  className: `dot ${
                    r.status === "failed" || r.status === "budget_halted"
                      ? "dot-danger"
                      : r.status === "deferred"
                        ? "dot-warn"
                        : "dot-ok"
                  }`,
                }),
                rail ? null : el("span", { className: "sb-item-title", textContent: r.summary || runBotLabel }),
              ]),
              !rail
                ? el("span", { className: "sb-count", textContent: fmtRelTime(runTimeIso) })
                : null,
            ],
          );
        });

  return el("aside", { className: `sidebar ${rail ? "is-rail" : ""} ${state.mobSidebarOpen ? "is-mob-open" : ""}` }, [
    el("div", { className: "sb-brand-row" }, [
      el(
        "button",
        {
          type: "button",
          className: "sb-brand-btn",
          title: "MyBee 홈으로 이동",
          onClick: goHome,
        },
        [
          el("span", { className: "brand-square", textContent: "M" }),
          rail ? null : el("span", { textContent: "MyBee" }),
        ],
      ),
      el(
        "button",
        {
          type: "button",
          className: "btn btn-ghost btn-sm",
          "aria-label": rail ? "사이드바 펼치기" : "사이드바 접기",
          title: rail ? "사이드바 펼치기" : "사이드바 접기",
          onClick: () => {
            state.sidebarRail = !state.sidebarRail;
            try {
              localStorage.setItem(KEYS.RAIL, state.sidebarRail ? "1" : "0");
            } catch {
              // ignore storage errors
            }
            render();
          },
        },
        [icon(rail ? "menu" : "arrowLeft", 15)],
      ),
    ]),

    el(
      "button",
      {
        type: "button",
        className: "sb-new-btn",
        "aria-label": "새 작업 시키기",
        title: "새 작업 시키기",
        onClick: () => {
          goHome();
          setTimeout(() => document.getElementById("homePromptInput")?.focus(), 10);
        },
      },
      [icon("plus", 15), rail ? null : el("span", { textContent: "새 작업 시키기" })],
    ),

    el("nav", { className: "sb-nav", "aria-label": "주요 화면" }, [
      navBtn("home", "홈 · 결재함", "home", inboxTotal),
      navBtn("routines", "봇 · 자동화", "repeat", activeBotsCount),
      navBtn("memory", "기억 · 규칙", "memory", activeMemCount, conflictCount),
    ]),

    rail ? null : el("div", { className: "sb-section-label", textContent: shownTickets.length > 0 ? "결재 대기 항목" : "최근 실행" }),
    el("div", { className: "sb-threads" }, threadItems),

    el("div", { className: "sb-footer" }, [
      el(
        "button",
        {
          id: "sbCmdkBtn",
          type: "button",
          className: "sb-item",
          "aria-label": "빠른 이동",
          title: "⌘K 빠른 이동",
          onClick: () => {
            state.mobSidebarOpen = false;
            openCmdkModal();
          },
        },
        [el("span", { className: "sb-item-left" }, [icon("search", 15), rail ? null : el("span", { textContent: "⌘K 빠른 이동" })])],
      ),
      el(
        "button",
        {
          id: "sbBriefingBtn",
          type: "button",
          className: "sb-item",
          "aria-label": "정시 브리핑 및 0원 필터 보고",
          title: "브리핑 · ₩0 필터 보고",
          onClick: () => {
            state.mobSidebarOpen = false;
            openModal("briefing");
          },
        },
        [el("span", { className: "sb-item-left" }, [icon("filter", 15), rail ? null : el("span", { textContent: "정시 브리핑" })])],
      ),
      el(
        "button",
        {
          id: "sbSettingsBtn",
          type: "button",
          className: "sb-item",
          "aria-label": "연결 및 안전 설정",
          title: "연결 및 안전 설정",
          onClick: () => openSettingsModal("connections"),
        },
        [el("span", { className: "sb-item-left" }, [icon("settings", 15), rail ? null : el("span", { textContent: "연결 · 안전 설정" })])],
      ),
      el(
        "button",
        {
          id: "sbKillBtn",
          type: "button",
          disabled: state.busyActions.has("kill-all"),
          className: `sb-item ${globalKilled ? "is-kill-on" : "is-kill-ready"}`,
          "aria-label": globalKilled ? "전역 비상 정지 해제" : "전역 비상 정지",
          title: globalKilled ? "전역 비상 정지 활성 상태" : "지금 전역 비상 정지",
          onClick: () => {
            state.mobSidebarOpen = false;
            if (globalKilled) openSettingsModal("safety");
            else {
              openConfirmModal({
                title: "전역 비상 정지 확인",
                message: "실행 중인 모든 봇, 런타임 어댑터(Native/Paseo/Hermes), 대기 타이머 및 외부 허브를 즉시 중단할까요?",
                confirmLabel: "즉시 비상 정지",
                danger: true,
                onConfirm: handleKillAll,
              });
            }
          },
        },
        [
          el("span", { className: "sb-item-left" }, [
            icon("stop", 15),
            rail ? null : el("span", { textContent: globalKilled ? "비상 정지 활성 (해제)" : "전역 비상 정지" }),
          ]),
        ],
      ),
      el(
        "button",
        {
          type: "button",
          className: "sb-item",
          "aria-label": state.theme === "dark" ? "라이트 모드 전환" : "다크 모드 전환",
          title: state.theme === "dark" ? "라이트 모드 전환" : "다크 모드 전환",
          onClick: toggleTheme,
        },
        [
          el("span", { className: "sb-item-left" }, [
            icon(state.theme === "dark" ? "sun" : "moon", 15),
            rail ? null : el("span", { textContent: state.theme === "dark" ? "라이트 모드" : "다크 모드" }),
          ]),
        ],
      ),
      el("div", { className: "sb-node-note", title: state.sseOnline ? "실시간 동기화 중" : "실시간 재연결 대기" }, [
        el("span", { id: "sseDot", className: `dot ${state.sseOnline ? "dot-ok" : "dot-warn"}` }),
        rail
          ? el("span", { className: "sr-only", textContent: state.sseOnline ? "실시간 동기화 중" : "실시간 재연결 대기" })
          : el("span", { id: "sseLabel", textContent: state.sseOnline ? "실시간 동기화 중" : "실시간 재연결 대기" }),
      ]),
    ]),
  ]);
}

function renderMobileTopbar() {
  return el("div", { className: "mob-topbar" }, [
    el(
      "button",
      {
        id: "mobMenuBtn",
        type: "button",
        className: "btn btn-ghost btn-sm",
        "aria-label": state.mobSidebarOpen ? "내비게이션 메뉴 닫기" : "내비게이션 메뉴 열기",
        "aria-expanded": state.mobSidebarOpen ? "true" : "false",
        onClick: () => {
          state.mobSidebarOpen = !state.mobSidebarOpen;
          render();
          if (state.mobSidebarOpen) {
            appEl.querySelector(".sidebar.is-mob-open button:not(:disabled)")?.focus();
          } else {
            document.getElementById("mobMenuBtn")?.focus();
          }
        },
      },
      [icon(state.mobSidebarOpen ? "close" : "menu", 16)],
    ),
    el("button", {
      type: "button",
      className: "sb-brand-btn",
      textContent: "MyBee",
      onClick: goHome,
    }),
    el("div", { className: "row" }, [
      el("button", {
        id: "mobCmdkBtn",
        type: "button",
        className: "btn btn-ghost btn-sm",
        "aria-label": "빠른 이동",
        textContent: "⌘K",
        onClick: openCmdkModal,
      }),
      el(
        "button",
        {
          id: "mobSettingsBtn",
          type: "button",
          className: "btn btn-ghost btn-sm",
          "aria-label": "설정",
          onClick: () => openSettingsModal("connections"),
        },
        [icon("settings", 16)],
      ),
    ]),
  ]);
}

function renderActiveModal() {
  if (state.activeModal === "briefing") return renderBriefingModal();
  if (state.activeModal === "settings") return renderSettingsModal();
  if (state.activeModal === "cmdk") return renderCmdkModal();
  if (state.activeModal === "dryrun") return renderDryRunModal();
  if (state.activeModal === "undo-learned") return renderUndoLearnedModal();
  if (state.activeModal === "confirm") return renderConfirmModal();
  return null;
}

function captureScrollPositions() {
  const saved = [];
  for (const sel of SCROLL_SELECTORS) {
    const node = appEl.querySelector(sel);
    if (node) {
      saved.push({ sel, top: node.scrollTop, left: node.scrollLeft });
    }
  }
  return saved;
}

function restoreScrollPositions(saved) {
  for (const { sel, top, left } of saved) {
    const node = appEl.querySelector(sel);
    if (node) {
      node.scrollTop = top;
      node.scrollLeft = left;
    }
  }
}

export function render() {
  const prevActiveId = document.activeElement?.id || "";
  const scrollSaved = captureScrollPositions();
  state.liveCountdownNodes = [];

  if (state.authRequired) {
    state.isComposing = false;
    appEl.replaceChildren(renderLoginScreen());
    return;
  }

  let mainView;
  if (state.view === "workspace") mainView = renderWorkspaceView();
  else if (state.view === "routines") mainView = renderRoutinesView();
  else if (state.view === "memory") mainView = renderMemoryView();
  else mainView = renderHomeView();

  const modalNode = renderActiveModal();
  const backdrop = state.mobSidebarOpen
    ? el("button", {
        type: "button",
        className: "mob-sidebar-backdrop",
        "aria-label": "메뉴 닫기",
        onClick: () => {
          state.mobSidebarOpen = false;
          render();
          document.getElementById("mobMenuBtn")?.focus();
        },
      })
    : null;

  appEl.replaceChildren(
    ...[
      renderKillTopBar(),
      el("div", { className: "app-frame" }, [
        backdrop,
        renderSidebar(),
        el("div", { className: "shell-main" }, [
          renderMobileTopbar(),
          renderBootErrorBanner(),
          renderGraceBar(),
          el("main", { className: "main-area" }, [mainView]),
        ]),
      ]),
      modalNode,
    ].filter(Boolean),
  );

  if (state.isComposing) {
    const curActive = document.activeElement;
    if (!curActive || !appEl.contains(curActive) || curActive === document.body) {
      state.isComposing = false;
    }
  }

  if (state.activeModal) {
    const dlg = appEl.querySelector("[role='dialog']");
    if (dlg && !dlg.contains(document.activeElement)) {
      const target =
        (prevActiveId && dlg.querySelector(`#${CSS.escape(prevActiveId)}`)) ||
        dlg.querySelector("input:not(:disabled), button:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex='0']");
      target?.focus();
    }
  }

  restoreScrollPositions(scrollSaved);
  tickCountdowns();
}

setHooks({
  render,
  startSse,
  stopSse,
  updateSseStatus,
  syncGraceBar: syncGraceBarDom,
});

window.addEventListener("compositionstart", () => {
  state.isComposing = true;
});

window.addEventListener("compositionend", () => {
  state.isComposing = false;
});

window.addEventListener("focusout", () => {
  setTimeout(() => {
    if (state.pendingRender && !isUserEditingInApp()) {
      state.pendingRender = false;
      render();
    }
  }, 0);
});

window.addEventListener("keydown", (e) => {
  if (e.key === "Tab" && state.activeModal) {
    const dlg = document.querySelector("[role='dialog']");
    if (dlg) {
      const focusables = [
        ...dlg.querySelectorAll(
          'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
        ),
      ].filter((node) => !node.hidden && node.offsetParent !== null);
      if (focusables.length > 0 && !dlg.contains(document.activeElement)) {
        e.preventDefault();
        (e.shiftKey ? focusables[focusables.length - 1] : focusables[0]).focus();
        return;
      }
    }
  }

  if (isImeEvent(e)) return;

  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    if (state.authRequired) return;
    e.preventDefault();
    if (state.activeModal === "cmdk") closeModal();
    else openCmdkModal();
    return;
  }

  if (e.key === "Escape") {
    if (state.activeModal) {
      e.preventDefault();
      closeModal();
      return;
    }
    if (state.mobSidebarOpen) {
      e.preventDefault();
      state.mobSidebarOpen = false;
      render();
      document.getElementById("mobMenuBtn")?.focus();
      return;
    }
    const graceBarEl = document.getElementById("shellGraceBar");
    const shownId = graceBarEl?.getAttribute("data-ticket-id") || "";
    const shownVerRaw = graceBarEl?.getAttribute("data-ticket-version");
    const shownVer = shownVerRaw !== null && shownVerRaw !== "" ? Number(shownVerRaw) : null;
    const activeCountdowns = getActiveCountdownTickets();
    let cd = null;
    let cancelExpectedVersion;
    if (shownId) {
      cd = activeCountdowns.find((t) => t.id === shownId) || null;
      if (!cd || (Number.isInteger(shownVer) && Number(cd.version || 1) !== shownVer)) {
        syncGraceBarDom();
        cd = null;
      } else {
        cancelExpectedVersion = Number.isInteger(shownVer) ? shownVer : cd.version;
      }
    } else {
      cd = findCountdownTicketForEscape();
      cancelExpectedVersion = cd?.version;
    }
    if (cd) {
      e.preventDefault();
      handleCancelCountdown(cd.id, cancelExpectedVersion);
    }
  }
});

state.countdownTicker = setInterval(tickCountdowns, 200);

async function boot() {
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }
  try {
    await refreshAll(true);
    startSse();
  } catch (err) {
    if (!state.authRequired) {
      state.bootError = err?.message || "초기 데이터를 불러오지 못했습니다.";
      render();
    }
  }
}

boot();
