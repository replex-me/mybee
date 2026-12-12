// Home Inbox & Split Workspace Views for MyBee (Zero-XSS DOM only).
import { el, icon } from "/icons.js";
import {
  api,
  computeSuggestedPromotion,
  createSyncDirty,
  fmtIsoShort,
  fmtRelTime,
  formatLeaseLabel,
  getDraftForTicket,
  goHome,
  handleApproveTicket,
  handleCancelCountdown,
  handleRejectTicket,
  handleSubmitCommand,
  isDraftModified,
  isImeEvent,
  loadMoreInbox,
  navigateTo,
  openCmdkModal,
  openConfirmModal,
  openModal,
  openSettingsModal,
  openWorkspaceForTicket,
  refreshAll,
  reloadMemories,
  restoreTicketDraft,
  runSafe,
  showToast,
  state,
  triggerRender,
  validateSafeExternalUrl,
  validateSafeHttpsUrl,
  withBusy,
} from "/state.js";

function renderFoldDetails(foldKey, defaultOpen, summaryText, children) {
  const isOpen = state.foldOpen.has(foldKey) ? state.foldOpen.get(foldKey) : Boolean(defaultOpen);
  if (!state.foldOpen.has(foldKey)) {
    state.foldOpen.set(foldKey, isOpen);
  }
  return el(
    "details",
    {
      className: "ws-fold",
      open: isOpen,
      onToggle: (e) => {
        if (e.currentTarget.isConnected) {
          state.foldOpen.set(foldKey, e.currentTarget.open);
        }
      },
    },
    [el("summary", { textContent: summaryText }), ...children],
  );
}

export function capabilityVisual(capName) {
  if (capName === "mail.send") return { iconName: "mail", cls: "is-mail", label: "이메일 발송" };
  if (capName === "browser.paseo_handoff") return { iconName: "globe", cls: "is-browser", label: "공유 브라우저 인계" };
  if (capName === "handoff.app_action") return { iconName: "external", cls: "is-browser", label: "외부 앱 인계" };
  if (capName === "calendar.propose_event") return { iconName: "calendar", cls: "", label: "일정 등록" };
  if (capName === "files.delete") return { iconName: "trash", cls: "is-danger", label: "파일 삭제" };
  if (capName === "system.restart_service") return { iconName: "server", cls: "is-danger", label: "서비스 재시작" };
  return { iconName: "shield", cls: "", label: capName };
}

function renderTodayBriefingBar() {
  const todayDigests = state.digest?.todayDigests || [];
  if (todayDigests.length === 0) return null;
  const latest = todayDigests[0];

  return el("div", { className: "home-briefing-bar" }, [
    el("div", { className: "between" }, [
      el("div", { className: "home-briefing-head" }, [
        el("span", { className: "tag tag-info", textContent: `오늘의 브리핑 ${todayDigests.length}건` }),
        el("span", {
          className: "home-briefing-preview",
          textContent: `${latest.sourceLabel || latest.bot_id}: ${latest.title}`,
        }),
      ]),
      el("button", {
        id: "homeBriefingToggleBtn",
        type: "button",
        className: "btn btn-ghost btn-sm",
        "aria-expanded": String(Boolean(state.briefingExpanded)),
        textContent: state.briefingExpanded ? "접기" : "펼쳐 보기",
        onClick: () => {
          state.briefingExpanded = !state.briefingExpanded;
          triggerRender();
        },
      }),
    ]),
    state.briefingExpanded
      ? el(
          "div",
          { className: "home-briefing-list" },
          todayDigests.slice(0, 5).map((d) => {
            const quickPrompt = d.suggestedAction?.prompt || `${d.title} 내용을 검토해 후속 조치를 준비해 줘`;
            return el("div", { className: "home-briefing-item" }, [
              el("div", { className: "col-tight flex-1" }, [
                el("div", { className: "row" }, [
                  el("span", { className: "tag", textContent: d.sourceLabel || d.bot_id }),
                  el("span", { className: "bold", textContent: d.title }),
                  el("span", { className: "muted", textContent: fmtRelTime(d.created_at) }),
                ]),
                el("div", { className: "muted", textContent: String(d.summary_md || "").slice(0, 220) }),
              ]),
              el("button", {
                type: "button",
                className: "btn btn-sm",
                textContent: d.suggestedAction?.label || "바로 시키기",
                onClick: () => {
                  state.homePrompt = quickPrompt;
                  state.homePromptDigestId = d.id;
                  state.briefingExpanded = false;
                  triggerRender();
                  setTimeout(() => document.getElementById("homePromptInput")?.focus(), 15);
                  showToast("브리핑 기반 작업을 입력창에 채웠습니다.");
                },
              }),
            ]);
          }),
        )
      : null,
  ]);
}

export function renderHomeView() {
  const counts = state.overview?.counts || {};
  const bots = state.botsData.bots || [];
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  const inboxTotal = Math.max(state.inboxTotal || 0, state.inbox.length);

  const listNode =
    state.inbox.length > 0
      ? el(
          "div",
          { className: "home-list" },
          state.inbox.map((ticket) => {
            const vis = capabilityVisual(ticket.capability);
            const highRisk = (ticket.riskSignals || []).some((s) => s.severity === "high");
            const sourceTag = ticket.externalBotId
              ? ticket.externalBotLabel || ticket.externalBotName || ticket.externalBotId
              : ticket.botId;
            const statusTag =
              ticket.status === "executing"
                ? el("span", { className: "tag tag-info", textContent: "실행 중…" })
                : highRisk
                  ? el("span", { className: "tag tag-danger", textContent: "위험 확인 필요" })
                  : ticket.status === "countdown"
                    ? el("span", { className: "tag tag-warn", textContent: "유예 중" })
                    : ticket.editedPayload
                      ? el("span", { className: "tag tag-info", textContent: "수정됨" })
                      : null;
            return el(
              "button",
              {
                type: "button",
                className: `home-row ${ticket.status === "countdown" ? "is-countdown" : ""}`,
                onClick: () => openWorkspaceForTicket(ticket),
              },
              [
                el("div", { className: "home-row-left" }, [
                  el("div", { className: `home-thumb-icon ${vis.cls}` }, icon(vis.iconName, 20)),
                  el("div", { className: "home-row-text" }, [
                    el("div", { className: "home-row-title-line" }, [
                      el("span", { className: "home-row-title", textContent: ticket.title || ticket.summary }),
                      el("span", { className: `tag ${ticket.externalBotId ? "tag-info" : ""}`, textContent: sourceTag }),
                      statusTag,
                    ]),
                    el("div", {
                      className: "home-row-sub",
                      textContent: `${ticket.summary} · ${fmtRelTime(ticket.createdAt)}`,
                    }),
                  ]),
                ]),
                el("div", { className: "home-row-right" }, [
                  el("span", { className: "home-row-cta" }, [
                    el("span", { textContent: ticket.capability === "handoff.app_action" ? "앱에서 처리" : "검토하기" }),
                    icon("arrowRight", 14),
                  ]),
                ]),
              ],
            );
          }),
        )
      : el("div", { className: "home-empty" }, [
          icon("check", 22),
          el("div", { className: "bold", textContent: "지금 결정할 L2 결재가 없습니다 — Inbox Zero" }),
          el("div", {
            className: "muted",
            textContent: "외부 이메일 발송, 외부 앱 작업 인계, 파일 삭제처럼 승인이 필요할 때만 멈춥니다.",
          }),
          (counts.memoriesCandidate || 0) > 0
            ? el("button", {
                type: "button",
                className: "btn btn-sm",
                textContent: `오늘 배운 기준 후보 ${counts.memoriesCandidate}건 확인하기 →`,
                onClick: () => {
                  navigateTo("memory");
                  state.memoryFilter.state = "candidate";
                  state.memoryFilter.offset = 0;
                  reloadMemories();
                },
              })
            : (counts.externalBotsActive || 0) === 0 && (counts.botsEnabled || 0) <= 1
              ? el("button", {
                  id: "homeQuickSetupBtn",
                  type: "button",
                  className: "btn btn-sm",
                  textContent: "3분 만에 외부 봇 · 모바일 푸시 연결하기 →",
                  onClick: () => openSettingsModal("hub"),
                })
              : null,
        ]);

  const botSelect = el(
    "select",
    {
      className: "select-inline",
      "aria-label": "담당 봇 선택",
      value: state.homeBotId,
      onChange: (e) => {
        state.homeBotId = e.target.value;
      },
    },
    bots.map((b) => el("option", { value: b.id, textContent: `${b.name} (${b.id})` })),
  );

  const micBtn = SpeechRec
    ? el(
        "button",
        {
          type: "button",
          className: "btn btn-sm btn-ghost",
          title: "음성으로 지시 입력",
          onClick: () => {
            try {
              const rec = new SpeechRec();
              rec.lang = "ko-KR";
              rec.onresult = (ev) => {
                const txt = ev.results?.[0]?.[0]?.transcript || "";
                if (txt) {
                  state.homePrompt = state.homePrompt ? `${state.homePrompt} ${txt}` : txt;
                  triggerRender();
                }
              };
              rec.start();
              showToast("음성 인식을 시작했습니다...");
            } catch {
              showToast("이 브라우저에서는 음성 인식을 사용할 수 없습니다.");
            }
          },
        },
        [icon("mic", 14), el("span", { textContent: "음성" })],
      )
    : null;

  const promptCard = el("form", {
    className: "prompt-card",
    onSubmit: (e) => {
      e.preventDefault();
      handleSubmitCommand({ instruction: state.homePrompt, botId: state.homeBotId, dryRun: state.homeDryRun, fromHome: true });
    },
  }, [
    el("textarea", {
      id: "homePromptInput",
      className: "prompt-input",
      rows: 2,
      "aria-label": "봇 작업 지시 입력",
      placeholder: "무엇을 봇에게 맡길까요? (예: 미열람 제휴 메일 확인하고 답장 초안 준비해 줘)",
      value: state.homePrompt,
      onInput: (e) => {
        state.homePrompt = e.target.value;
        if (!state.homePrompt.trim()) {
          state.homePromptDigestId = null;
        }
      },
    }),
    el("div", { className: "prompt-foot" }, [
      el("div", { className: "row" }, [
        botSelect,
        el("label", { className: "checkbox-inline" }, [
          el("input", {
            type: "checkbox",
            checked: state.homeDryRun,
            onChange: (e) => {
              state.homeDryRun = e.target.checked;
            },
          }),
          el("span", { textContent: "Dry-Run 미리보기" }),
        ]),
        micBtn,
      ]),
      el(
        "button",
        {
          type: "submit",
          className: "btn btn-primary btn-sm",
          disabled: state.submittingCommand,
        },
        [el("span", { textContent: state.submittingCommand ? "실행 중..." : "맡기기" }), icon("send", 14)],
      ),
    ]),
  ]);

  const footer = el("div", { className: "home-footer-link" }, [
    el("span", {
      className: "tabular",
      textContent: `오늘 자동 완료 ${counts.todayCompleted ?? 0}건 · AI 비용 ₩0 필터 차단 ${counts.todayFilteredNoop ?? 0}건 · 되돌리기 가능 ${counts.undoAvailable ?? 0}건`,
    }),
    el(
      "button",
      {
        id: "homeBriefingBtn",
        type: "button",
        className: "btn btn-sm",
        onClick: () => openModal("briefing"),
      },
      [icon("filter", 13), el("span", { textContent: "브리핑 · ₩0 필터 보기" })],
    ),
  ]);

  return el("div", { className: "page-scroll" }, [
    el("div", { className: "home-wrap" }, [
      el("div", { className: "home-header" }, [
        el("h1", { className: "home-greeting", textContent: "무엇을 대신 처리할까요?" }),
        el("p", { className: "home-sub", textContent: "실제 승인·개입이 필요한 일만 결재함에 올라옵니다." }),
      ]),
      renderTodayBriefingBar(),
      el("div", { className: "home-section-head" }, [
        el("span", {
          className: "section-label",
          textContent: inboxTotal > state.inbox.length ? `결재 대기 ${state.inbox.length} / ${inboxTotal}건` : `결재 대기 ${inboxTotal}건`,
        }),
        el("button", {
          id: "homeCmdkBtn",
          type: "button",
          className: "btn btn-ghost btn-sm",
          textContent: "⌘K 빠른 이동",
          onClick: openCmdkModal,
        }),
      ]),
      listNode,
      inboxTotal > state.inbox.length
        ? el("div", { className: "mem-more-bar" }, [
            el("span", {
              className: "muted tabular",
              textContent: `표시 중 ${state.inbox.length} / 전체 ${inboxTotal}건`,
            }),
            el("button", {
              id: "inboxLoadMoreBtn",
              type: "button",
              className: "btn btn-sm",
              disabled: state.busyActions.has("inbox-more"),
              textContent: state.busyActions.has("inbox-more") ? "불러오는 중..." : "결재 더 보기 (+50)",
              onClick: loadMoreInbox,
            }),
          ])
        : null,
      promptCard,
      footer,
    ]),
  ]);
}

export function renderWorkspaceView() {
  const activeTicket =
    (state.selectedTicketId && (state.inbox.find((t) => t.id === state.selectedTicketId) || null)) || null;
  const cachedRunObj = state.selectedRunId ? state.runCache.get(state.selectedRunId) : null;
  const run = cachedRunObj?.run || null;
  const runTickets = cachedRunObj?.tickets || [];
  const deepLinkedMatch =
    state.deepLinkTicket && state.deepLinkTicket.id === state.selectedTicketId ? state.deepLinkTicket : null;
  const displayTicket =
    activeTicket || deepLinkedMatch || (runTickets.find((t) => t.id === state.selectedTicketId) || runTickets[0]) || null;

  if (!displayTicket && !run && state.deepLinkError) {
    return el("div", { className: "page-scroll" }, [
      el("div", { className: "home-wrap" }, [
        el("div", { className: "canvas-card" }, [
          el("div", { className: "bold", textContent: "요청하신 결재 티켓을 찾을 수 없습니다" }),
          el("p", { className: "muted", textContent: state.deepLinkError }),
          el("button", { type: "button", className: "btn btn-primary btn-sm", textContent: "홈 · 결재함으로 이동", onClick: goHome }),
        ]),
      ]),
    ]);
  }

  const title = displayTicket?.title || run?.summary || run?.botId || "작업 상세";
  const localBots = state.botsData.bots || [];
  const rawBotId = String(displayTicket?.botId || run?.botId || "");
  const isKnownLocalBot = Boolean(rawBotId && localBots.some((b) => b.id === rawBotId));
  const isExtContext = Boolean(
    displayTicket?.externalBotId ||
      run?.sourceExternalBotId ||
      (!isKnownLocalBot && rawBotId.startsWith("ext-")),
  );
  const sourceTagLabel = displayTicket?.externalBotId
    ? displayTicket.externalBotLabel || displayTicket.externalBotName || displayTicket.externalBotId
    : rawBotId || state.homeBotId;
  const followUpBotId =
    !isExtContext && rawBotId
      ? rawBotId
      : state.homeBotId || localBots.find((b) => b.enabled && !b.killed)?.id || localBots[0]?.id || "";
  const taintedList = run?.taintedSources || displayTicket?.evidenceRefs || [];
  const recalledList = (run?.recalledMemories?.length ? run.recalledMemories : displayTicket?.recalledMemories) || [];
  const stepsList = run?.steps || [];
  const scopeKey = run?.id || displayTicket?.id || "cur";

  const mobContext = el("div", { className: "mob-ws-context" }, [
    el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      onClick: goHome,
    }, [icon("arrowLeft", 15), el("span", { textContent: "홈" })]),
    el("span", { className: "ws-title flex-1", textContent: title }),
    el("span", { className: "tag", textContent: sourceTagLabel || "-" }),
  ]);

  const mobTabs = el("div", { className: "mob-ws-tabs", role: "tablist", "aria-label": "작업 상세 보기 전환" }, [
    el("button", {
      type: "button",
      role: "tab",
      "aria-selected": String(state.mobWsTab === "chat"),
      className: `utab ${state.mobWsTab === "chat" ? "is-active" : ""}`,
      textContent: "대화 · 근거 과정",
      onClick: () => {
        state.mobWsTab = "chat";
        triggerRender();
      },
    }),
    el("button", {
      type: "button",
      role: "tab",
      "aria-selected": String(state.mobWsTab === "canvas"),
      className: `utab ${state.mobWsTab === "canvas" ? "is-active" : ""}`,
      textContent: displayTicket ? "결재 · 편집 화면" : "실행 결과",
      onClick: () => {
        state.mobWsTab = "canvas";
        triggerRender();
      },
    }),
  ]);

  const leftPane = el("section", { className: `ws-pane ws-pane-left ${state.mobWsTab === "canvas" ? "mob-hidden" : ""}` }, [
    el("div", { className: "ws-header" }, [
      el("div", { className: "ws-header-left" }, [
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          onClick: goHome,
        }, [icon("arrowLeft", 15), el("span", { textContent: "홈" })]),
        el("span", { className: "ws-title", textContent: title }),
      ]),
      el("div", { className: "row" }, [
        sourceTagLabel ? el("span", { className: `tag ${isExtContext ? "tag-info" : ""}`, textContent: sourceTagLabel }) : null,
        run?.cliUsed ? el("span", { className: "tag tag-info", textContent: run.cliUsed }) : null,
      ]),
    ]),

    taintedList.length > 0
      ? el("div", { className: "ws-shield-bar is-tainted" }, [
          el("span", { textContent: `비신뢰 외부 입력 ${taintedList.length}건 감지 — 무단 외부 발신 자동 차단 · L2 승격 보호 중` }),
          icon("shield", 15),
        ])
      : el("div", { className: "ws-shield-bar" }, [
          el("span", { textContent: "로컬 커널 격리 보호 · BlindVault 마스킹 활성" }),
          icon("shield", 15),
        ]),

    el("div", { className: "ws-chat-scroll" }, [
      run
        ? el("div", { className: "msg-item is-system-msg" }, [
            el("div", { className: "msg-meta" }, [
              el("span", { className: "msg-author", textContent: `트리거 (${run.triggerType})` }),
              el("span", { className: "msg-time", textContent: fmtIsoShort(run.startedAt) }),
              run.dryRun ? el("span", { className: "tag tag-info", textContent: "Dry-Run" }) : null,
            ]),
            el("div", {
              className: "msg-body",
              textContent: run.summary || `상태: ${run.status === "deferred" ? "보류됨(상태 저장 대기)" : run.status}`,
            }),
            run.error ? el("div", { className: "error-text", textContent: `오류: ${run.error}` }) : null,
          ])
        : null,

      displayTicket
        ? el("div", { className: "msg-item" }, [
            el("div", { className: "msg-meta" }, [
              el("span", { className: "msg-author", textContent: `${displayTicket.botId} · 결재 요청` }),
              el("span", { className: "tag tag-warn", textContent: displayTicket.capability }),
              el("span", { className: "msg-time", textContent: fmtIsoShort(displayTicket.createdAt) }),
            ]),
            el("div", { className: "msg-body", textContent: displayTicket.summary || displayTicket.title }),
          ])
        : null,

      renderFoldDetails(
        `ws-steps:${scopeKey}`,
        true,
        `처리 과정 보기 (${stepsList.length}단계)`,
        [
          el(
            "div",
            { className: "fold-box" },
            stepsList.length > 0
              ? stepsList.map((st) =>
                  el("div", { className: "step-trace-row" }, [
                    el("div", { className: "between" }, [
                      el("span", { className: "bold", textContent: `#${st.seq} ${st.capability}` }),
                      el("div", { className: "row" }, [
                        el("span", { className: `tag ${st.level === "L2" ? "tag-warn" : ""}`, textContent: st.level }),
                        el("span", { className: "tag", textContent: st.status }),
                        st.tainted ? el("span", { className: "tag tag-danger", textContent: "tainted" }) : null,
                      ]),
                    ]),
                    el("div", { className: "muted", textContent: JSON.stringify(st.output || {}).slice(0, 220) }),
                  ]),
                )
              : [el("span", { className: "muted", textContent: "기록된 도구 호출 단계가 없습니다." })],
          ),
        ],
      ),

      renderFoldDetails(
        `ws-why:${scopeKey}`,
        recalledList.length > 0 || taintedList.length > 0,
        `왜 이렇게 골랐나요? (기억 ${recalledList.length} · 원문 근거 ${taintedList.length})`,
        [
          el("div", { className: "fold-box" }, [
            ...(recalledList.length > 0
              ? recalledList.map((m) =>
                  el("div", { className: "step-trace-row" }, [
                    el("div", { className: "row" }, [
                      el("span", { className: "tag tag-info", textContent: m.kind || "rule" }),
                      el("span", { className: "tag", textContent: m.scope || "global" }),
                      m.matchReason ? el("span", { className: "muted", textContent: m.matchReason }) : null,
                    ]),
                    el("div", { textContent: m.text }),
                  ]),
                )
              : [el("span", { className: "muted", textContent: "주입된 GMA 규칙 없음" })]),
            ...taintedList.map((src, i) =>
              el("div", { className: "step-trace-row" }, [
                el("div", { className: "bold", textContent: `근거 #${i + 1}: ${src.capability || "source"} ${src.untrusted ? "(비신뢰)" : ""}` }),
                el("div", { className: "muted", textContent: String(src.excerpt || "").slice(0, 320) }),
              ]),
            ),
          ]),
        ],
      ),
    ]),

    el("form", {
      className: "ws-composer-wrap",
      onSubmit: (e) => {
        e.preventDefault();
        handleSubmitCommand({ instruction: state.followUpText, botId: followUpBotId, dryRun: false, fromHome: false });
      },
    }, [
      el("div", { className: "ws-composer-box" }, [
        el("div", { className: "ws-composer-row" }, [
          el("input", {
            type: "text",
            className: "ws-composer-input",
            "aria-label": "후속 지시 입력",
            placeholder: isExtContext
              ? `로컬 봇(${followUpBotId || "선택"})에게 후속 지시 보내기...`
              : `${followUpBotId || "봇"}에게 후속 지시 보내기...`,
            value: state.followUpText,
            onKeydown: (e) => {
              if (e.key === "Enter" && isImeEvent(e)) e.preventDefault();
            },
            onInput: (e) => {
              state.followUpText = e.target.value;
            },
          }),
          el("button", { type: "submit", className: "btn btn-primary btn-sm", disabled: state.submittingCommand }, [
            el("span", { textContent: "전송" }),
            icon("send", 13),
          ]),
        ]),
      ]),
    ]),
  ]);

  const rightPane = el("section", { className: `ws-pane ${state.mobWsTab === "chat" ? "mob-hidden" : ""}` }, [
    el("div", { className: "ws-header" }, [
      el("div", { className: "ws-header-left" }, [
        el("span", { className: "ws-title", textContent: displayTicket ? "실제 결재 · 편집 캔버스" : "실행 결과" }),
      ]),
      displayTicket
        ? el("span", {
            className: `tag ${displayTicket.status === "pending" ? "tag-warn" : displayTicket.status === "executed" ? "tag-ok" : "tag-danger"}`,
            textContent: `v${displayTicket.version || 1} · ${displayTicket.status}`,
          })
        : null,
    ]),
    el("div", { className: "canvas-body" }, [
      displayTicket ? renderTicketCanvasCard(displayTicket) : renderRunSummaryCanvas(run),
    ]),
  ]);

  return el("div", { className: "shell-main" }, [mobContext, mobTabs, el("div", { className: "ws-split" }, [leftPane, rightPane])]);
}

function renderTicketCanvasCard(ticket) {
  const parts = [];
  const signals = ticket.riskSignals || [];

  parts.push(
    el("div", { className: "between" }, [
      el("div", { className: "row" }, [
        el("span", { className: "tag tag-warn", textContent: ticket.capability }),
        ...signals.map((sig) =>
          el("span", {
            className: `tag ${sig.severity === "high" ? "tag-danger" : sig.severity === "medium" ? "tag-warn" : ""}`,
            textContent: sig.label || sig.message || sig.code || "위험 신호",
            title: sig.detail || sig.message || "",
          }),
        ),
      ]),
      el("span", { className: "muted", textContent: fmtIsoShort(ticket.createdAt) }),
    ]),
  );

  const dirtyBadge = el("span", { className: "tag tag-info", textContent: "수정됨 — 승인 시 교정 학습", hidden: !isDraftModified(ticket) });
  const promotionAllowed = ticket.allowPromotion !== false;
  let curPromoteCond = promotionAllowed ? computeSuggestedPromotion(ticket, getDraftForTicket(ticket)) : null;
  const promoteCheckbox = el("input", {
    type: "checkbox",
    checked: Boolean(state.promoteChecked.get(ticket.id) && curPromoteCond),
    onChange: (e) => {
      state.promoteChecked.set(ticket.id, e.target.checked);
    },
  });
  const promoteLabelSpan = el("span", {
    textContent: curPromoteCond
      ? `앞으로 '${Object.entries(curPromoteCond).map(([k, v]) => `${k}=${v}`).join(", ")}' 조건은 ${formatLeaseLabel(state.leaseHours)} 동안 L1 자동 처리로 신뢰 승격`
      : "",
  });
  const promoteWrap = el("label", { className: "checkbox-inline", hidden: !curPromoteCond }, [
    promoteCheckbox,
    promoteLabelSpan,
  ]);

  const onDraftChange = () => {
    dirtyBadge.hidden = !isDraftModified(ticket);
    if (!promotionAllowed) return;
    const nextCond = computeSuggestedPromotion(ticket, getDraftForTicket(ticket));
    if (JSON.stringify(nextCond) !== JSON.stringify(curPromoteCond)) {
      curPromoteCond = nextCond;
      state.promoteChecked.set(ticket.id, false);
      promoteCheckbox.checked = false;
      promoteWrap.hidden = !nextCond;
      if (nextCond) {
        promoteLabelSpan.textContent = `앞으로 '${Object.entries(nextCond).map(([k, v]) => `${k}=${v}`).join(", ")}' 조건은 ${formatLeaseLabel(state.leaseHours)} 동안 L1 자동 처리로 신뢰 승격`;
      }
    }
  };

  if (ticket.capability === "mail.send") {
    parts.push(renderMailTicketBody(ticket, dirtyBadge, onDraftChange));
  } else if (ticket.capability === "browser.paseo_handoff") {
    parts.push(renderBrowserHandoffBody(ticket));
  } else if (ticket.capability === "handoff.app_action") {
    parts.push(renderAppHandoffBody(ticket));
  } else if (ticket.capability === "calendar.propose_event") {
    parts.push(renderCalendarTicketBody(ticket, dirtyBadge, onDraftChange));
  } else {
    parts.push(renderGenericTicketBody(ticket, dirtyBadge, onDraftChange));
  }

  parts.push(dirtyBadge);

  const isApproving = state.busyActions.has(`ticket-approve:${ticket.id}`);
  const isRejecting = state.busyActions.has(`ticket-reject:${ticket.id}`);
  const isCancelling = state.busyActions.has(`ticket-cancel:${ticket.id}`);
  const isBusy = isApproving || isRejecting || isCancelling;
  const cdMs = state.overview?.countdownMs ?? 5000;
  const cdSecLabel = cdMs > 0 ? `${Math.round(cdMs / 1000)}초 유예 후 승인` : "즉시 승인";
  const isHandoffCap = ticket.capability === "browser.paseo_handoff" || ticket.capability === "handoff.app_action";

  if (ticket.status === "executing") {
    parts.push(
      el("div", { className: "safe-attach" }, [
        icon("refresh", 15),
        el("span", { textContent: "승인된 작업을 안전하게 실행 중입니다. 완료될 때까지 잠시만 기다려 주세요." }),
      ]),
    );
  } else if (ticket.status === "countdown") {
    const untilMs = new Date(ticket.countdownUntil || Date.now()).getTime();
    const textNode = el("strong", { textContent: "" });
    const svgHolder = el("div");
    state.liveCountdownNodes.push({ ticketId: ticket.id, version: ticket.version || 1, textNode, svgHolder, untilMs, durationMs: cdMs || 5000, summary: ticket.summary });
    parts.push(
      el("div", { className: "grace-bar" }, [
        el("div", { className: "between" }, [
          el("span", { className: "bold", textContent: `${cdMs > 0 ? `${Math.round(cdMs / 1000)}초 ` : ""}실행 유예 카운트다운 진행 중` }),
          textNode,
        ]),
        svgHolder,
        el("div", { className: "row" }, [
          el("button", {
            type: "button",
            className: "btn btn-danger btn-sm",
            disabled: isCancelling,
            textContent: isCancelling ? "취소 중..." : "지금 취소하고 수정으로 돌아가기 (Esc)",
            onClick: () => handleCancelCountdown(ticket.id, ticket.version),
          }),
        ]),
      ]),
    );
  } else if (ticket.status === "pending") {
    const rejectOpen = Boolean(state.rejectOpenMap.get(ticket.id));
    parts.push(
      el("div", { className: "col" }, [
        el("input", {
          type: "text",
          className: "input",
          disabled: isBusy,
          "aria-label": "승인 및 교정 메모",
          placeholder: "선택: 승인/교정 메모 (다음 판단 시 GMA 규칙에 함께 반영됩니다)",
          value: state.approveNoteMap.get(ticket.id) || "",
          onInput: (e) => {
            state.approveNoteMap.set(ticket.id, e.target.value);
          },
        }),
        !promotionAllowed
          ? el("div", { className: "muted", textContent: "외부 봇이 제안한 요청은 매번 대표자가 직접 확인 후 승인합니다." })
          : promoteWrap,
        el("div", { className: "between" }, [
          el("div", { className: "row" }, [
            el("button", {
              type: "button",
              className: "btn btn-primary btn-cta-main",
              disabled: isBusy,
              textContent: isBusy
                ? "처리 중..."
                : ticket.capability === "browser.paseo_handoff"
                  ? "직접 확인 완료 · 인계 승인"
                  : ticket.capability === "handoff.app_action"
                    ? "외부 앱 처리 완료 확인"
                    : cdSecLabel,
              onClick: () => {
                const targetDelay = isHandoffCap ? 0 : cdMs;
                if (ticket.capability === "files.delete") {
                  const targetPath = getDraftForTicket(ticket)?.path || ticket.rawPayload?.path || "";
                  openConfirmModal({
                    title: "파일 영구 삭제 승인",
                    message: `파일 '${targetPath}'을(를) 영구 삭제할까요? 삭제 후 L1 되돌리기가 불가능합니다.`,
                    confirmLabel: "영구 삭제 승인",
                    danger: true,
                    onConfirm: () => handleApproveTicket(ticket, targetDelay),
                  });
                  return;
                }
                handleApproveTicket(ticket, targetDelay);
              },
            }),
            el("button", {
              type: "button",
              className: "btn btn-danger",
              disabled: isBusy,
              textContent: rejectOpen ? "거절 입력 닫기" : "거절 (반례 저장)",
              onClick: () => {
                state.rejectOpenMap.set(ticket.id, !rejectOpen);
                triggerRender();
              },
            }),
          ]),
        ]),
        rejectOpen
          ? el("div", { className: "inline-edit-box" }, [
              el("label", { className: "section-label", textContent: "왜 이 요청을 거절하시나요? (GMA 반례 기억으로 저장됨)" }),
              el("input", {
                type: "text",
                className: "input",
                disabled: isBusy,
                "aria-label": "거절 사유 입력",
                placeholder: "예: 외부 견적 메일에 미확정 할인율을 먼저 넣지 마세요",
                value: state.rejectReasonMap.get(ticket.id) || "",
                onInput: (e) => {
                  state.rejectReasonMap.set(ticket.id, e.target.value);
                },
              }),
              el("div", { className: "row" }, [
                el("button", {
                  type: "button",
                  className: "btn btn-danger btn-sm",
                  disabled: isBusy,
                  textContent: isBusy ? "처리 중..." : "거절 확정 및 반례 저장",
                  onClick: () => handleRejectTicket(ticket.id, ticket.version),
                }),
              ]),
            ])
          : null,
      ]),
    );
  } else if (ticket.status === "failed" || ticket.status === "outcome_unknown" || ticket.status === "rejected" || ticket.status === "cancelled") {
    const errDetail = ticket.executionResult?.error || ticket.decisionReason || `처리 상태: ${ticket.status}`;
    parts.push(
      el("div", { className: "redact-overlay-band" }, [
        el("strong", {
          textContent:
            ticket.status === "rejected"
              ? "거절됨"
              : ticket.status === "outcome_unknown"
                ? "실행 결과 확인 필요"
                : ticket.status === "cancelled"
                  ? "취소됨"
                  : "실행 실패",
        }),
        el("span", { textContent: errDetail }),
      ]),
    );
  } else {
    parts.push(
      el("div", { className: "safe-attach" }, [
        icon("check", 15),
        el("span", {
          textContent: ticket.executionResult?.summary || `처리 상태: ${ticket.status} (${ticket.decisionReason || "완료"})`,
        }),
      ]),
    );
  }

  return el("div", { className: "canvas-card" }, parts);
}

function renderMailTicketBody(ticket, dirtyBadge, onDraftChange = null) {
  const draft = getDraftForTicket(ticket);
  const activeTab = state.mailTabs.get(ticket.id) || "edit";
  const readonly = ticket.status !== "pending";

  const tabBar = el("div", { className: "between" }, [
    el("div", { className: "seg", role: "tablist", "aria-label": "메일 검토 탭" }, [
      el("button", {
        type: "button",
        role: "tab",
        "aria-selected": String(activeTab === "safety"),
        className: `seg-btn ${activeTab === "safety" ? "is-active" : ""}`,
        textContent: "가려질 항목 · 위험 확인",
        onClick: () => {
          state.mailTabs.set(ticket.id, "safety");
          triggerRender();
        },
      }),
      el("button", {
        type: "button",
        role: "tab",
        "aria-selected": String(activeTab === "edit"),
        className: `seg-btn ${activeTab === "edit" ? "is-active" : ""}`,
        textContent: "실제 발송 본문 편집",
        onClick: () => {
          state.mailTabs.set(ticket.id, "edit");
          triggerRender();
        },
      }),
    ]),
    !readonly
      ? el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          textContent: "원안 복원",
          onClick: () => {
            restoreTicketDraft(ticket);
            if (typeof onDraftChange === "function") onDraftChange();
            triggerRender();
          },
        })
      : null,
  ]);

  const safetyPanel = el("div", { className: "col", hidden: activeTab !== "safety" }, [
    el("div", { className: "redact-overlay-band" }, [
      el("strong", { textContent: "BlindVault 비밀 마스킹 · 비신뢰 입력 점검" }),
      el("span", {
        textContent: (ticket.evidenceRefs || []).length
          ? `외부 읽기 출처 ${ticket.evidenceRefs.length}건에서 유입된 수신자/요청이 있어 수동 L2 승인으로 격상되었습니다.`
          : "비밀 토큰·자격증명은 런타임 출력 단계에서 자동 마스킹됩니다.",
      }),
    ]),
    el("div", { className: "kv-list" }, [
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "수신자" }), el("div", { className: "kv-val", textContent: draft.to || "" })]),
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "제목" }), el("div", { className: "kv-val", textContent: draft.subject || "" })]),
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "본문 미리보기" }), el("div", { className: "kv-val", textContent: draft.body || "" })]),
    ]),
  ]);

  const syncDirty = createSyncDirty(ticket, dirtyBadge, onDraftChange);

  const editPanel = el("div", { className: "col", hidden: activeTab !== "edit" }, [
    el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "수신자 (To)" }),
      el("input", {
        type: "email",
        className: "input",
        disabled: readonly,
        value: draft.to || "",
        onInput: (e) => {
          draft.to = e.target.value;
          syncDirty();
        },
      }),
    ]),
    el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "제목 (Subject)" }),
      el("input", {
        type: "text",
        className: "input",
        disabled: readonly,
        value: draft.subject || "",
        onInput: (e) => {
          draft.subject = e.target.value;
          syncDirty();
        },
      }),
    ]),
    el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "발송 본문 (수정 시 GMA 선호 교정이 자동 학습됩니다)" }),
      el("textarea", {
        className: "textarea-box",
        rows: 7,
        disabled: readonly,
        value: draft.body || "",
        onInput: (e) => {
          draft.body = e.target.value;
          syncDirty();
        },
      }),
    ]),
  ]);

  return el("div", { className: "col" }, [tabBar, safetyPanel, editPanel]);
}

function renderAppHandoffBody(ticket) {
  const payload = ticket.effectivePayload || ticket.rawPayload || {};
  const safeHref = payload.url ? validateSafeHttpsUrl(payload.url) : null;
  const gmaPool =
    state.activeGmaRules?.length > 0
      ? state.activeGmaRules
      : (state.memories || []).filter((m) => m.state === "active");
  const gmaTopRules = gmaPool.slice(0, 3).map((m) => `- ${m.text}`);

  const buildCopyText = () => {
    const base = String(payload.instruction || "").trim();
    if (!state.includeGmaInHandoffCopy || gmaTopRules.length === 0) return base;
    return `${base}\n\n[내 판단 기준(MyBee GMA)]\n${gmaTopRules.join("\n")}`;
  };

  return el("div", { className: "col" }, [
    el("div", { className: "inline-edit-box" }, [
      el("div", { className: "between" }, [
        el("span", { className: "bold", textContent: `외부 앱 인계: ${payload.app || "app"}` }),
        el("span", { className: "tag tag-info", textContent: "1탭 복사 · 완료 확인" }),
      ]),
      payload.reason ? el("div", { className: "muted", textContent: `이유: ${payload.reason}` }) : null,
    ]),
    el("div", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "전달할 지시문 전문" }),
      el("pre", { className: "mono-pre", textContent: payload.instruction || "" }),
    ]),
    payload.url
      ? el("div", { className: "browser-bar" }, [
          el("span", { className: "browser-url", textContent: payload.url }),
          safeHref
            ? null
            : el("span", { className: "tag tag-danger", textContent: "HTTPS URL만 허용됨" }),
        ])
      : null,
    el("div", { className: "between" }, [
      el("label", { className: "checkbox-inline" }, [
        el("input", {
          type: "checkbox",
          checked: state.includeGmaInHandoffCopy,
          onChange: (e) => {
            state.includeGmaInHandoffCopy = e.target.checked;
            triggerRender();
          },
        }),
        el("span", { textContent: `내 GMA 기준(${gmaTopRules.length}건) 함께 복사` }),
      ]),
      el("div", { className: "row" }, [
        el("button", {
          id: "handoffCopyBtn",
          type: "button",
          className: "btn btn-sm",
          onClick: async () => {
            try {
              await navigator.clipboard.writeText(buildCopyText());
              showToast("지시문과 판단 기준을 클립보드에 복사했습니다.");
            } catch {
              showToast("클립보드 복사를 사용할 수 없습니다.");
            }
          },
        }, [icon("copy", 13), el("span", { textContent: "지시문 복사" })]),
        safeHref
          ? el("a", {
              className: "btn btn-sm btn-primary",
              href: safeHref,
              target: "_blank",
              rel: "noopener noreferrer",
            }, [el("span", { textContent: "HTTPS 앱 열기" }), icon("external", 13)])
          : payload.url
            ? el("span", { className: "tag tag-danger", textContent: "허용되지 않은 URL 형식" })
            : null,
      ]),
    ]),
  ]);
}

function renderBrowserHandoffBody(ticket) {
  const payload = ticket.effectivePayload || ticket.rawPayload || {};
  const safeHref = validateSafeExternalUrl(payload.url);

  return el("div", { className: "col" }, [
    el("div", { className: "inline-edit-box" }, [
      el("div", { className: "bold", textContent: "보안·로그인·결제 확인 단계 — 사람 인계 대기" }),
      el("div", { className: "muted", textContent: "MyBee는 CAPTCHA나 결제를 절대 자동 우회하지 않습니다. 아래 안전한 링크에서 직접 처리한 뒤 완료 승인을 눌러 주세요." }),
    ]),
    el("div", { className: "browser-frame" }, [
      el("div", { className: "browser-bar" }, [
        el("span", { className: "browser-url", textContent: payload.url || "(URL 없음)" }),
        safeHref
          ? el("a", {
              className: "btn btn-sm btn-primary",
              href: safeHref,
              target: "_blank",
              rel: "noopener noreferrer",
            }, [el("span", { textContent: "새 탭에서 열기" }), icon("external", 13)])
          : el("span", { className: "tag tag-danger", textContent: "허용되지 않은 URL 형식" }),
      ]),
      el("div", { className: "browser-inner" }, [
        el("div", { className: "kv-list" }, [
          el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "멈춘 사유" }), el("div", { className: "kv-val", textContent: payload.reason || "-" })]),
          el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "상황 요약" }), el("div", { className: "kv-val", textContent: payload.summary || "-" })]),
          payload.browserId
            ? el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "세션 ID" }), el("div", { className: "kv-val", textContent: payload.browserId })])
            : null,
        ]),
      ]),
    ]),
  ]);
}

function renderCalendarTicketBody(ticket, dirtyBadge, onDraftChange = null) {
  const draft = getDraftForTicket(ticket);
  const readonly = ticket.status !== "pending";
  const syncDirty = createSyncDirty(ticket, dirtyBadge, onDraftChange);

  return el("div", { className: "col" }, [
    !readonly && isDraftModified(ticket)
      ? el("div", { className: "between" }, [
          el("span", { className: "muted", textContent: "일정 내용을 수정했습니다." }),
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-sm",
            textContent: "원안 복원",
            onClick: () => {
              restoreTicketDraft(ticket);
              if (typeof onDraftChange === "function") onDraftChange();
              triggerRender();
            },
          }),
        ])
      : null,
    el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "일정 제목" }),
      el("input", {
        type: "text",
        className: "input",
        disabled: readonly,
        value: draft.title || "",
        onInput: (e) => {
          draft.title = e.target.value;
          syncDirty();
        },
      }),
    ]),
    el("div", { className: "conflict-grid" }, [
      el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "시작 시각 (ISO)" }),
        el("input", {
          type: "text",
          className: "input",
          disabled: readonly,
          value: draft.start || "",
          onInput: (e) => {
            draft.start = e.target.value;
            syncDirty();
          },
        }),
      ]),
      el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: "종료 시각 (ISO)" }),
        el("input", {
          type: "text",
          className: "input",
          disabled: readonly,
          value: draft.end || "",
          onInput: (e) => {
            draft.end = e.target.value;
            syncDirty();
          },
        }),
      ]),
    ]),
    el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: "참석자 (쉼표 구분 이메일)" }),
      el("input", {
        type: "text",
        className: "input",
        disabled: readonly,
        value: Array.isArray(draft.attendees) ? draft.attendees.join(", ") : "",
        onInput: (e) => {
          draft.attendees = e.target.value
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
          syncDirty();
        },
      }),
    ]),
  ]);
}

function renderGenericTicketBody(ticket, dirtyBadge, onDraftChange = null) {
  const draft = getDraftForTicket(ticket);
  const rawBase = ticket.rawPayload || {};
  const readonly = ticket.status !== "pending";
  const entries = Object.entries(draft);
  const editableCaps = new Set(["files.write_note", "files.move"]);
  const canEdit = !readonly && editableCaps.has(ticket.capability);
  const syncDirty = createSyncDirty(ticket, dirtyBadge, onDraftChange);

  const renderEditableField = (k, v) => {
    const baseVal = Object.hasOwn(rawBase, k) ? rawBase[k] : v;
    if (typeof baseVal === "boolean") {
      return el("label", { className: "checkbox-inline" }, [
        el("input", {
          type: "checkbox",
          checked: Boolean(v),
          onChange: (e) => {
            draft[k] = e.target.checked;
            syncDirty();
          },
        }),
        el("span", { textContent: k }),
      ]);
    }
    if (typeof baseVal === "number") {
      return el("label", { className: "col-tight" }, [
        el("span", { className: "section-label", textContent: k }),
        el("input", {
          type: "number",
          step: Number.isInteger(baseVal) ? "1" : "any",
          className: "input",
          value: v ?? "",
          onInput: (e) => {
            const num = Number(e.target.value);
            if (e.target.value !== "" && Number.isFinite(num)) {
              draft[k] = Number.isInteger(baseVal) ? Math.trunc(num) : num;
              syncDirty();
            }
          },
        }),
      ]);
    }
    if (typeof baseVal === "object" && baseVal !== null) {
      return el("div", { className: "kv-row" }, [
        el("div", { className: "kv-key", textContent: k }),
        el("div", { className: "kv-val", textContent: JSON.stringify(v) }),
      ]);
    }
    return el("label", { className: "col-tight" }, [
      el("span", { className: "section-label", textContent: k }),
      typeof v === "string" && v.length > 80
        ? el("textarea", {
            className: "textarea-box",
            rows: 4,
            value: v,
            onInput: (e) => {
              draft[k] = e.target.value;
              syncDirty();
            },
          })
        : el("input", {
            type: "text",
            className: "input",
            value: typeof v === "string" ? v : JSON.stringify(v),
            onInput: (e) => {
              draft[k] = e.target.value;
              syncDirty();
            },
          }),
    ]);
  };

  return el("div", { className: "col" }, [
    ticket.capability === "files.delete"
      ? el("div", { className: "redact-overlay-band" }, [
          el("strong", { textContent: "영구 삭제 경고" }),
          el("span", { textContent: "삭제는 L1 되돌리기가 불가능합니다. 경로가 정확한지 확인 후 승인하세요." }),
        ])
      : null,
    canEdit && isDraftModified(ticket)
      ? el("div", { className: "between" }, [
          el("span", { className: "muted", textContent: "인자를 수정했습니다." }),
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-sm",
            textContent: "원안 복원",
            onClick: () => {
              restoreTicketDraft(ticket);
              if (typeof onDraftChange === "function") onDraftChange();
              triggerRender();
            },
          }),
        ])
      : null,
    canEdit
      ? el("div", { className: "col" }, entries.map(([k, v]) => renderEditableField(k, v)))
      : el(
          "div",
          { className: "kv-list" },
          entries.map(([k, v]) =>
            el("div", { className: "kv-row" }, [
              el("div", { className: "kv-key", textContent: k }),
              el("div", { className: "kv-val", textContent: typeof v === "string" ? v : JSON.stringify(v) }),
            ]),
          ),
        ),
  ]);
}

function renderRunSummaryCanvas(run) {
  if (!run) {
    return el("div", { className: "canvas-card" }, [
      el("div", { className: "bold", textContent: "선택된 실행 또는 결재 건이 없습니다" }),
      el("p", { className: "muted", textContent: "홈이나 좌측 진행 중인 일 목록에서 항목을 선택하세요." }),
    ]);
  }
  const runUndos = (state.digest.activity || []).filter((a) => a.run_id === run.id);
  return el("div", { className: "canvas-card" }, [
    el("div", { className: "between" }, [
      el("span", { className: "bold", textContent: `실행 요약 (${run.botId})` }),
      el("span", {
        className: `tag ${
          run.status === "failed"
            ? "tag-danger"
            : run.status === "deferred"
              ? "tag-warn"
              : run.status === "filtered_noop"
                ? ""
                : "tag-ok"
        }`,
        textContent: run.status === "deferred" ? "보류됨(상태 저장 대기)" : run.status,
      }),
    ]),
    el("div", { className: "kv-list" }, [
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "요약" }), el("div", { className: "kv-val", textContent: run.summary || "-" })]),
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "트리거" }), el("div", { className: "kv-val", textContent: run.triggerType || "-" })]),
      el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "엔진" }), el("div", { className: "kv-val", textContent: run.cliUsed || "0원 1차 필터" })]),
      run.filterOutput
        ? el("div", { className: "kv-row" }, [el("div", { className: "kv-key", textContent: "1차 필터 출력" }), el("div", { className: "kv-val", textContent: run.filterOutput })])
        : null,
    ]),
    runUndos.length > 0
      ? el("div", { className: "col" }, [
          el("div", { className: "section-label", textContent: "L1 자동 실행 · 되돌리기" }),
          ...runUndos.map((u) =>
            el("div", { className: "between step-trace-row" }, [
              el("div", { className: "col-tight" }, [
                el("span", { className: "bold", textContent: u.summary }),
                el("span", { className: "muted", textContent: u.reverted_at === "revert_unknown" ? `확인 필요: ${u.revert_result || ""}` : u.reverted_at ? `되돌림 완료: ${u.revert_result || ""}` : fmtIsoShort(u.created_at) }),
              ]),
              u.reverted_at
                ? el("span", { className: `tag ${u.reverted_at === "revert_unknown" ? "tag-warn" : ""}`, textContent: u.reverted_at === "revert_unknown" ? "확인 필요" : "복원됨" })
                : el("button", {
                    type: "button",
                    className: "btn btn-sm",
                    disabled: state.busyActions.has(`undo:${u.id}`),
                    textContent: state.busyActions.has(`undo:${u.id}`) ? "복원 중..." : "1클릭 되돌리기",
                    onClick: () =>
                      withBusy(`undo:${u.id}`, () =>
                        runSafe(async () => {
                          await api(`/api/undo/${encodeURIComponent(u.id)}`, { method: "POST", body: {} });
                          showToast("L1 작업을 이전 상태로 되돌렸습니다.");
                          await refreshAll(true);
                        }, "되돌리기 오류"),
                      ),
                  }),
            ]),
          ),
        ])
      : null,
  ]);
}
