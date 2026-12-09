// Zero-XSS DOM-only client for MyBee (0 innerHTML, 0 inline styles, strict CSP).
import { channelMark, el, icon, progressSvg } from "/icons.js";

sessionStorage.removeItem("ak_auth");

const LEVELS = ["L0", "L1", "L2", "L3"];
const LEASE_OPTIONS = [
  { hours: 1, label: "1시간" },
  { hours: 3, label: "3시간" },
  { hours: 8, label: "8시간" },
  { hours: 720, label: "30일" },
];

const appEl = document.getElementById("app");
const srStatusEl = document.getElementById("srStatus");
const toastHostEl = document.getElementById("toastHost");

const storedLease = Number(sessionStorage.getItem("ak_lease_hours") || "3");

const state = {
  view: "home", // home | workspace | routines | memory
  authHeader: sessionStorage.getItem("ak_session") ? `Bearer ${sessionStorage.getItem("ak_session")}` : "",
  authRequired: false,
  theme: localStorage.getItem("ak_ui_theme") === "dark" ? "dark" : "light",
  sidebarRail: localStorage.getItem("ak_ui_rail") === "1",
  mobSidebarOpen: false,
  mobWsTab: "chat", // chat | canvas

  overview: null,
  inbox: [],
  digest: { digests: [], activity: [], runs: [], filteredSummary: { today: {}, byBot: [] }, undoStats: { available: 0, reverted: 0 } },
  botsData: { bots: [], capabilities: [], policyRules: [] },
  doctor: null,
  gatewayStatus: null,

  memories: [],
  memoryFilter: { query: "", scope: "", state: "active", mode: "recall" },
  memoryConflicts: [],
  memoryCounts: { total: 0, active: 0, candidate: 0, conflict: 0 },
  memoryRemoteStatus: "disabled",
  lastAutoLearned: null,
  editingMemoryId: null,
  editingMemoryDraft: { text: "", condition: "" },
  newMemText: "",
  newMemScope: "global",
  newMemKind: "rule",

  selectedTicketId: null,
  selectedRunId: null,
  runCache: new Map(), // runId -> { run, tickets }

  homePrompt: "",
  homeBotId: "",
  homeDryRun: false,
  submittingCommand: false,
  lastDryRunResult: null,
  followUpText: "",

  editedDrafts: new Map(), // ticketId -> payload
  mailTabs: new Map(), // ticketId -> 'safety' | 'edit'
  promoteChecked: new Map(), // ticketId -> boolean
  approveNoteMap: new Map(), // ticketId -> string
  rejectOpenMap: new Map(), // ticketId -> boolean
  rejectReasonMap: new Map(), // ticketId -> string
  leaseHours: LEASE_OPTIONS.some((o) => o.hours === storedLease) ? storedLease : 3,

  killReleaseConfirm: false,
  activeModal: null, // null | 'briefing' | 'settings' | 'cmdk' | 'dryrun' | 'undo-learned'
  settingsTab: "connections", // connections | messengers | safety
  cmdkQuery: "",

  sseAbort: null,
  sseOnline: false,
  sseRetryMs: 1000,
  sseReconnectTimer: null,
  countdownTicker: null,
  refreshSeq: 0,

  liveCountdownNodes: [], // Array<{ textNode, svgHolder, untilMs, durationMs }>
};

applyTheme();

function applyTheme() {
  document.documentElement.setAttribute("data-theme", state.theme === "dark" ? "dark" : "light");
}

function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  localStorage.setItem("ak_ui_theme", state.theme);
  applyTheme();
  render();
}

function showToast(msg) {
  if (!toastHostEl) return;
  toastHostEl.textContent = String(msg);
  toastHostEl.hidden = false;
  if (srStatusEl) srStatusEl.textContent = String(msg);
  clearTimeout(toastHostEl._timer);
  toastHostEl._timer = setTimeout(() => {
    toastHostEl.hidden = true;
  }, 3200);
}

function isUserEditingInApp() {
  const active = document.activeElement;
  if (!active || !appEl.contains(active)) return false;
  return active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT";
}

function formatLeaseLabel(hours) {
  const found = LEASE_OPTIONS.find((o) => o.hours === hours);
  return found ? found.label : `${hours}시간`;
}

function fmtRelTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return "방금";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}분 전`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}시간 전`;
  return d.toLocaleDateString("ko-KR", { month: "short", day: "numeric" });
}

function fmtIsoShort(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function validateSafeExternalUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if ((u.protocol === "https:" || u.protocol === "http:") && !u.username && !u.password) {
      return u.toString();
    }
  } catch {
    // ignore malformed URL
  }
  return null;
}

async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.authHeader) headers.Authorization = state.authHeader;
  let fetchOpts = { ...opts, headers };
  if (opts.body !== undefined && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    fetchOpts = { ...opts, headers, body: JSON.stringify(opts.body) };
  }
  const resp = await fetch(url, fetchOpts);
  if (resp.status === 401) {
    sessionStorage.removeItem("ak_session");
    state.authHeader = "";
    state.authRequired = true;
    render();
    throw new Error("운영실 인증이 필요합니다.");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

async function runSafe(fn) {
  try {
    await fn();
  } catch (err) {
    showToast(err?.message || String(err));
  }
}

function makeDirectAuthHeader(user, secret) {
  const effUser = user || "admin";
  if (!user || (!secret.includes(":") && secret.startsWith("ak_"))) return `Bearer ${secret}`;
  const bytes = new TextEncoder().encode(`${effUser}:${secret}`);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

async function fetchMemoriesFiltered() {
  const f = state.memoryFilter;
  const params = new URLSearchParams();
  if (f.query) params.set("query", f.query);
  if (f.scope) params.set("scope", f.scope);
  if (f.state) params.set("state", f.state);
  const useRecall = f.mode === "recall" && (f.state === "active" || f.state === "");
  params.set("mode", useRecall ? "recall" : "list");
  return api(`/api/memory?${params.toString()}`);
}

async function fetchRunDetail(runId, forceRender = false) {
  if (!runId) return null;
  try {
    const res = await api(`/api/runs/${encodeURIComponent(runId)}`);
    state.runCache.set(runId, { run: res.run, tickets: res.tickets || [] });
    if (forceRender) render();
    return res;
  } catch {
    return null;
  }
}

async function refreshAll(forceRender = false) {
  const seq = ++state.refreshSeq;
  const [ov, inboxRes, digestRes, botsRes, memRes] = await Promise.all([
    api("/api/overview"),
    api("/api/inbox"),
    api("/api/digest"),
    api("/api/bots"),
    fetchMemoriesFiltered(),
  ]);
  if (seq !== state.refreshSeq) return;

  state.authRequired = false;
  state.overview = ov;
  state.inbox = inboxRes.items || [];
  state.digest = digestRes;
  state.botsData = botsRes;
  state.memories = memRes.memories || [];
  state.memoryConflicts = memRes.conflicts || [];
  state.memoryCounts = memRes.counts || { total: state.memories.length, active: 0, candidate: 0, conflict: 0 };
  state.memoryRemoteStatus = memRes.remoteStatus || "disabled";
  state.lastAutoLearned = memRes.lastAutoLearned || null;

  const bots = state.botsData.bots || [];
  if (!state.homeBotId || !bots.some((b) => b.id === state.homeBotId)) {
    state.homeBotId = (bots.find((b) => b.enabled && !b.killed) || bots[0])?.id || "";
  }

  if (!state.overview?.globalKilled) {
    state.killReleaseConfirm = false;
  }

  // Reconcile selected workspace ticket/run
  if (state.selectedTicketId && !state.inbox.some((t) => t.id === state.selectedTicketId)) {
    const cached = state.selectedRunId ? state.runCache.get(state.selectedRunId) : null;
    if (!cached) state.selectedTicketId = state.inbox[0]?.id || null;
  }
  if (state.view === "workspace" && state.selectedRunId) {
    fetchRunDetail(state.selectedRunId, false).then(() => {
      if (!isUserEditingInApp()) render();
    });
  }

  if (state.activeModal === "settings") {
    loadSettingsExtras(false);
  }

  if (forceRender || !isUserEditingInApp()) {
    render();
  }
}

async function loadSettingsExtras(forceRender = true) {
  try {
    const [docRes, gwRes] = await Promise.all([api("/api/doctor"), api("/api/gateway/status")]);
    state.doctor = docRes;
    state.gatewayStatus = gwRes;
    if (forceRender && !isUserEditingInApp()) render();
  } catch (err) {
    showToast(`진단 조회 실패: ${err.message}`);
  }
}

function openSettingsModal(tab = "connections") {
  state.activeModal = "settings";
  state.settingsTab = tab;
  state.mobSidebarOpen = false;
  render();
  loadSettingsExtras(true);
}

/* ==================== WORKSPACE & TICKET ACTIONS ==================== */
async function openWorkspaceForTicket(ticket) {
  if (!ticket) return;
  state.view = "workspace";
  state.selectedTicketId = ticket.id;
  state.selectedRunId = ticket.runId;
  state.mobSidebarOpen = false;
  state.mobWsTab = "canvas";
  render();
  await fetchRunDetail(ticket.runId, true);
}

async function openWorkspaceForRun(runId) {
  if (!runId) return;
  state.view = "workspace";
  state.selectedRunId = runId;
  const matchInbox = state.inbox.find((t) => t.runId === runId);
  state.selectedTicketId = matchInbox ? matchInbox.id : null;
  state.mobSidebarOpen = false;
  state.mobWsTab = matchInbox ? "canvas" : "chat";
  render();
  const detail = await fetchRunDetail(runId, false);
  if (detail?.tickets?.length) {
    const activeTicket = detail.tickets.find((t) => t.status === "pending" || t.status === "countdown");
    if (activeTicket) state.selectedTicketId = activeTicket.id;
  }
  render();
}

function getDraftForTicket(ticket) {
  if (!state.editedDrafts.has(ticket.id)) {
    state.editedDrafts.set(ticket.id, structuredClone(ticket.effectivePayload || ticket.rawPayload || {}));
  }
  return state.editedDrafts.get(ticket.id);
}

function isDraftModified(ticket) {
  const draft = getDraftForTicket(ticket);
  const base = ticket.rawPayload || {};
  return JSON.stringify(draft) !== JSON.stringify(base);
}

function computeSuggestedPromotion(ticket, draft) {
  if (!ticket || !draft || typeof draft !== "object") return null;
  if (ticket.capability === "mail.send") {
    const rawTo = String(draft.to || "").trim().toLowerCase();
    const m = rawTo.match(/^[^\s@<>]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/);
    return m ? { toDomain: m[1] } : null;
  }
  if (ticket.capability.startsWith("files.") && ticket.capability !== "files.delete") {
    const rawP = String(draft.toPath || "").trim().replace(/^\/+|\/+$/g, "");
    const idx = rawP.lastIndexOf("/");
    return idx > 0 ? { pathPrefix: rawP.slice(0, idx) } : null;
  }
  if (ticket.capability === "system.restart_service") {
    const svc = String(draft.service || "").trim();
    return /^[a-z0-9][a-z0-9._-]{1,80}$/.test(svc) ? { kind: svc } : null;
  }
  return null;
}

async function handleApproveTicket(ticket, delayMs = 5000) {
  try {
    const draft = getDraftForTicket(ticket);
    const modified = isDraftModified(ticket);
    const dynamicPromote = computeSuggestedPromotion(ticket, draft);
    const wantPromote = Boolean(state.promoteChecked.get(ticket.id) && dynamicPromote);
    const note = String(state.approveNoteMap.get(ticket.id) || "").trim();
    const res = await api(`/api/tickets/${encodeURIComponent(ticket.id)}/approve`, {
      method: "POST",
      body: {
        editedPayload: modified ? draft : undefined,
        delayMs,
        expectedVersion: ticket.version,
        promoteCondition: wantPromote ? dynamicPromote : undefined,
        promoteHours: wantPromote ? state.leaseHours : undefined,
        note: note || undefined,
      },
    });
    showToast(delayMs > 0 ? "5초 유예 시작 — 취소하려면 Esc 또는 취소 버튼을 누르세요." : "승인 및 실행 완료");
    if (res.ticket?.status === "executed") {
      state.editedDrafts.delete(ticket.id);
      state.promoteChecked.delete(ticket.id);
      state.approveNoteMap.delete(ticket.id);
    }
    await refreshAll(true);
  } catch (err) {
    showToast(`승인 오류: ${err.message}`);
  }
}

async function handleCancelCountdown(ticketId) {
  try {
    await api(`/api/tickets/${encodeURIComponent(ticketId)}/cancel-countdown`, { method: "POST", body: {} });
    showToast("실행 유예를 취소하고 결재 대기로 되돌렸습니다.");
    await refreshAll(true);
  } catch (err) {
    showToast(`취소 오류: ${err.message}`);
  }
}

async function handleRejectTicket(ticketId) {
  try {
    const reason = String(state.rejectReasonMap.get(ticketId) || "").trim();
    await api(`/api/tickets/${encodeURIComponent(ticketId)}/reject`, {
      method: "POST",
      body: { reason },
    });
    state.rejectOpenMap.delete(ticketId);
    state.rejectReasonMap.delete(ticketId);
    state.editedDrafts.delete(ticketId);
    showToast("요청을 거절하고 GMA 반례 기억으로 저장했습니다.");
    await refreshAll(true);
  } catch (err) {
    showToast(`거절 오류: ${err.message}`);
  }
}

async function handleKillAll() {
  try {
    const res = await api("/api/kill-all", { method: "POST", body: {} });
    state.killReleaseConfirm = false;
    showToast(`비상 정지 완료: 봇 ${res.killedBots || 0}개 즉시 중단`);
    await refreshAll(true);
  } catch (err) {
    showToast(`비상 정지 오류: ${err.message}`);
  }
}

async function handleReviveAll() {
  try {
    const res = await api("/api/revive-all", { method: "POST", body: {} });
    state.killReleaseConfirm = false;
    showToast(`정지 해제 완료: ${res.revivedBots || 0}개 봇 중 기존 활성 ${res.reenabledBots || 0}개 복원`);
    await refreshAll(true);
  } catch (err) {
    showToast(`정지 해제 오류: ${err.message}`);
  }
}

async function handleSubmitCommand({ instruction, botId, dryRun }) {
  const clean = String(instruction || "").trim();
  if (!clean) {
    showToast("요청 내용을 입력해 주세요.");
    return;
  }
  state.submittingCommand = true;
  render();
  try {
    const res = await api("/api/command", {
      method: "POST",
      body: {
        instruction: clean,
        botId: botId || state.homeBotId || undefined,
        dryRun: Boolean(dryRun),
      },
    });
    state.homePrompt = "";
    state.followUpText = "";
    if (dryRun && res.run?.previewActions) {
      state.lastDryRunResult = { botId: res.run.botId, run: res.run };
      state.activeModal = "dryrun";
      showToast("Dry-Run 시뮬레이션 완료");
      await refreshAll(true);
      return;
    }
    showToast("작업 요청을 처리했습니다.");
    await refreshAll(false);
    if (res.run?.id) {
      await openWorkspaceForRun(res.run.id);
    } else {
      render();
    }
  } catch (err) {
    showToast(`작업 실행 오류: ${err.message}`);
  } finally {
    state.submittingCommand = false;
    render();
  }
}

/* ==================== RENDER ROOT & SHELL CHROME ==================== */
function render() {
  state.liveCountdownNodes = [];

  if (state.authRequired) {
    appEl.replaceChildren(renderLoginScreen());
    return;
  }

  const children = [];
  if (state.overview?.globalKilled) {
    children.push(renderKillTopBar());
  }

  const countdownTicket = state.inbox.find((t) => t.status === "countdown");
  if (countdownTicket) {
    children.push(renderGlobalGraceBar(countdownTicket));
  }

  children.push(renderMobileTopbar());

  const frame = el("div", { className: "app-frame" }, [
    renderSidebar(),
    el("main", { className: "main-area", id: "mainArea" }, renderActiveView()),
  ]);
  children.push(frame);

  if (state.activeModal === "briefing") children.push(renderBriefingModal());
  else if (state.activeModal === "settings") children.push(renderSettingsModal());
  else if (state.activeModal === "cmdk") children.push(renderCmdkModal());
  else if (state.activeModal === "dryrun") children.push(renderDryRunModal());
  else if (state.activeModal === "undo-learned") children.push(renderUndoLearnedModal());

  appEl.replaceChildren(...children);
  syncCountdownTick();
}

function renderKillTopBar() {
  const counts = state.overview?.counts || {};
  const left = el("div", { className: "kill-top-left" }, [
    icon("shield", 16),
    el("strong", { textContent: "비상 정지 활성" }),
    el("span", { textContent: "모든 자동 실행과 외부 발신이 멈췄습니다." }),
    el("span", {
      className: "kill-summary-pill tabular",
      textContent: `중지 ${counts.botsKilled ?? counts.botsTotal ?? 0}/${counts.botsTotal ?? 0}`,
    }),
  ]);

  const right = state.killReleaseConfirm
    ? el("div", { className: "row" }, [
        el("span", { className: "kill-confirm-note", textContent: "기존 활성 루틴만 다시 켜집니다." }),
        el("button", { type: "button", className: "btn btn-sm", textContent: "재가동 확인", onClick: handleReviveAll }),
        el("button", {
          type: "button",
          className: "btn btn-sm btn-ghost-light",
          textContent: "취소",
          onClick: () => {
            state.killReleaseConfirm = false;
            render();
          },
        }),
      ])
    : el("div", { className: "row" }, [
        el("button", {
          type: "button",
          className: "btn btn-sm",
          textContent: "정지 해제",
          onClick: () => {
            state.killReleaseConfirm = true;
            render();
          },
        }),
      ]);

  return el("div", { className: "kill-top-bar", role: "alert" }, [left, right]);
}

function renderGlobalGraceBar(ticket) {
  const untilMs = new Date(ticket.countdownUntil || Date.now()).getTime();
  const textNode = el("strong", { textContent: "" });
  const svgHolder = el("div", { className: "grace-bar-track-wrap" });
  state.liveCountdownNodes.push({ textNode, svgHolder, untilMs, durationMs: 5000, summary: ticket.summary });

  return el("div", { className: "global-grace-bar", id: "shellGraceBar", role: "status" }, [
    el("div", { className: "row flex-1" }, [
      el("span", { className: "tag tag-warn", textContent: "실행 유예 중" }),
      el("span", { textContent: `${ticket.summary || ticket.title} ·` }),
      textNode,
      svgHolder,
    ]),
    el("div", { className: "row" }, [
      el("button", {
        type: "button",
        className: "btn btn-sm",
        textContent: "화면 열기",
        onClick: () => openWorkspaceForTicket(ticket),
      }),
      el("button", {
        type: "button",
        className: "btn btn-sm btn-danger",
        textContent: "지금 취소 (Esc)",
        onClick: () => handleCancelCountdown(ticket.id),
      }),
    ]),
  ]);
}

function renderMobileTopbar() {
  const pending = state.inbox.length;
  return el("header", { className: "mob-topbar" }, [
    el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      "aria-label": "메뉴 열기",
      onClick: () => {
        state.mobSidebarOpen = !state.mobSidebarOpen;
        render();
      },
    }, icon("menu", 18)),
    el("button", {
      type: "button",
      className: "sb-brand-btn",
      onClick: () => {
        state.view = "home";
        state.mobSidebarOpen = false;
        render();
      },
    }, [
      el("span", { className: "brand-square", textContent: "MB" }),
      el("span", { textContent: "MyBee" }),
    ]),
    el("div", { className: "row" }, [
      pending > 0 ? el("span", { className: "tag tag-warn tabular", textContent: `대기 ${pending}` }) : null,
      el("button", {
        type: "button",
        className: "btn btn-sm",
        textContent: "⌘K",
        onClick: () => {
          state.activeModal = "cmdk";
          state.cmdkQuery = "";
          render();
        },
      }),
    ]),
  ]);
}

function renderSidebar() {
  const counts = state.overview?.counts || {};
  const rail = state.sidebarRail && !state.mobSidebarOpen;
  const cls = ["sidebar", rail ? "is-rail" : "", state.mobSidebarOpen ? "is-mob-open" : ""].filter(Boolean).join(" ");

  const navBtn = (id, label, iconName, badgeVal = 0, warn = false) =>
    el(
      "button",
      {
        type: "button",
        className: `sb-item ${state.view === id ? "is-active" : ""}`,
        title: label,
        onClick: () => {
          state.view = id;
          state.mobSidebarOpen = false;
          render();
        },
      },
      [
        el("span", { className: "sb-item-left" }, [
          icon(iconName, 16),
          rail ? null : el("span", { className: "sb-item-title", textContent: label }),
        ]),
        !rail && badgeVal > 0 ? el("span", { className: `sb-count tabular ${warn ? "is-warn" : ""}`, textContent: String(badgeVal) }) : null,
      ],
    );

  // Build active threads list (pending tickets + recent non-duplicate runs)
  const threadItems = [];
  const seenRunIds = new Set();
  for (const t of state.inbox.slice(0, 5)) {
    seenRunIds.add(t.runId);
    const active = state.view === "workspace" && state.selectedTicketId === t.id;
    threadItems.push(
      el(
        "button",
        {
          type: "button",
          className: `sb-item ${active ? "is-active" : ""}`,
          title: t.summary || t.title,
          onClick: () => openWorkspaceForTicket(t),
        },
        [
          el("span", { className: "sb-item-left" }, [
            el("span", { className: "dot dot-warn" }),
            rail ? null : el("span", { className: "sb-item-title", textContent: t.summary || t.title }),
          ]),
          rail ? null : el("span", { className: "sb-count is-warn", textContent: "L2" }),
        ],
      ),
    );
  }
  for (const r of (state.digest.runs || []).slice(0, 8)) {
    if (seenRunIds.has(r.id) || r.status === "filtered_noop") continue;
    seenRunIds.add(r.id);
    const active = state.view === "workspace" && !state.selectedTicketId && state.selectedRunId === r.id;
    threadItems.push(
      el(
        "button",
        {
          type: "button",
          className: `sb-item ${active ? "is-active" : ""}`,
          title: r.summary || r.bot_id,
          onClick: () => openWorkspaceForRun(r.id),
        },
        [
          el("span", { className: "sb-item-left" }, [
            el("span", { className: `dot ${r.status === "failed" ? "dot-danger" : "dot-ok"}` }),
            rail ? null : el("span", { className: "sb-item-title", textContent: r.summary || r.bot_id }),
          ]),
        ],
      ),
    );
    if (threadItems.length >= 7) break;
  }

  const memBadge = (counts.memoriesCandidate || 0) + (counts.memoriesConflict || 0);
  const globalKilled = Boolean(state.overview?.globalKilled);
  const nodeAddr = state.overview?.node ? `${state.overview.node.host}:${state.overview.node.port}` : "local";

  return el("aside", { className: cls, "aria-label": "주 탐색" }, [
    el("div", { className: "sb-brand-row" }, [
      el(
        "button",
        {
          type: "button",
          className: "sb-brand-btn",
          onClick: () => {
            if (rail) {
              state.sidebarRail = false;
              localStorage.setItem("ak_ui_rail", "0");
            } else {
              state.view = "home";
            }
            render();
          },
        },
        [el("span", { className: "brand-square", textContent: "MB" }), rail ? null : el("span", { textContent: "MyBee" })],
      ),
      rail
        ? null
        : el("button", {
            type: "button",
            className: "kbd-btn",
            title: "사이드바 접기",
            textContent: "접기",
            onClick: () => {
              state.sidebarRail = true;
              localStorage.setItem("ak_ui_rail", "1");
              render();
            },
          }),
    ]),

    el(
      "button",
      {
        type: "button",
        className: "sb-new-btn",
        title: "새 작업 맡기기",
        onClick: () => {
          state.view = "home";
          state.mobSidebarOpen = false;
          render();
          setTimeout(() => document.getElementById("homePromptInput")?.focus(), 20);
        },
      },
      [icon("plus", 15), rail ? null : el("span", { textContent: "새 작업 맡기기" })],
    ),

    el("nav", { className: "sb-nav" }, [
      navBtn("home", "홈", "home", state.inbox.length, state.inbox.length > 0),
      navBtn("routines", "루틴", "repeat", counts.botsEnabled || 0, false),
      navBtn("memory", "기억", "memory", memBadge, memBadge > 0),
    ]),

    rail ? null : el("div", { className: "sb-section-label", textContent: "진행 중인 일" }),
    el("div", { className: "sb-threads" }, rail ? [] : threadItems.length ? threadItems : [el("span", { className: "muted", textContent: "최근 실행 내역 없음" })]),

    el("div", { className: "sb-footer" }, [
      el(
        "button",
        {
          type: "button",
          className: `sb-item ${globalKilled ? "is-kill-on" : "is-kill-ready"}`,
          title: globalKilled ? "비상 정지 활성 중" : "즉시 비상 정지",
          onClick: globalKilled
            ? () => {
                state.killReleaseConfirm = true;
                render();
              }
            : handleKillAll,
        },
        [
          el("span", { className: "sb-item-left" }, [
            icon("stop", 15),
            rail ? null : el("span", { textContent: globalKilled ? "비상 정지 활성 중" : "즉시 비상 정지" }),
          ]),
        ],
      ),
      el(
        "button",
        {
          type: "button",
          className: "sb-item",
          title: "연결 · 안전 설정",
          onClick: () => openSettingsModal("connections"),
        },
        [el("span", { className: "sb-item-left" }, [icon("settings", 16), rail ? null : el("span", { textContent: "연결 · 안전" })])],
      ),
      el(
        "button",
        {
          type: "button",
          className: "sb-item",
          title: "테마 전환",
          onClick: toggleTheme,
        },
        [
          el("span", { className: "sb-item-left" }, [
            icon(state.theme === "dark" ? "sun" : "moon", 16),
            rail ? null : el("span", { textContent: state.theme === "dark" ? "라이트 모드" : "다크 모드" }),
          ]),
        ],
      ),
      state.authHeader
        ? el(
            "button",
            {
              type: "button",
              className: "sb-item",
              title: "로그아웃",
              onClick: async () => {
                try {
                  await fetch("/api/auth/logout", {
                    method: "POST",
                    headers: { Authorization: state.authHeader, "Content-Type": "application/json" },
                    body: "{}",
                  });
                } catch {
                  // ignore
                }
                sessionStorage.removeItem("ak_session");
                state.authHeader = "";
                state.authRequired = true;
                render();
              },
            },
            [el("span", { className: "sb-item-left" }, [icon("lock", 15), rail ? null : el("span", { textContent: "로그아웃" })])],
          )
        : null,
      rail
        ? null
        : el("div", { className: "sb-node-note" }, [
            el("span", {
              className: `dot ${globalKilled || !state.sseOnline ? "dot-danger" : state.inbox.length > 0 ? "dot-warn" : "dot-ok"}`,
            }),
            el("span", { textContent: `${nodeAddr} · ${state.sseOnline ? "실시간 연결" : "재연결 대기"}` }),
          ]),
    ]),
  ]);
}

function renderActiveView() {
  if (state.view === "workspace") return renderWorkspaceView();
  if (state.view === "routines") return renderRoutinesView();
  if (state.view === "memory") return renderMemoryView();
  return renderHomeView();
}

/* ==================== VIEW 1: HOME ==================== */
function capabilityVisual(capName) {
  if (capName === "mail.send") return { iconName: "mail", cls: "is-mail", label: "이메일 발송" };
  if (capName === "browser.paseo_handoff") return { iconName: "globe", cls: "is-browser", label: "공유 브라우저 인계" };
  if (capName === "calendar.propose_event") return { iconName: "calendar", cls: "", label: "일정 등록" };
  if (capName === "files.delete") return { iconName: "trash", cls: "is-danger", label: "파일 삭제" };
  if (capName === "system.restart_service") return { iconName: "server", cls: "is-danger", label: "서비스 재시작" };
  return { iconName: "shield", cls: "", label: capName };
}

function renderHomeView() {
  const counts = state.overview?.counts || {};
  const bots = state.botsData.bots || [];
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;

  const listNode =
    state.inbox.length > 0
      ? el(
          "div",
          { className: "home-list" },
          state.inbox.map((ticket) => {
            const vis = capabilityVisual(ticket.capability);
            const highRisk = (ticket.riskSignals || []).some((s) => s.severity === "high");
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
                      el("span", { className: "tag", textContent: ticket.botId }),
                      highRisk ? el("span", { className: "tag tag-danger", textContent: "위험 확인 필요" }) : null,
                      ticket.status === "countdown" ? el("span", { className: "tag tag-warn", textContent: "유예 중" }) : null,
                    ]),
                    el("div", {
                      className: "home-row-sub",
                      textContent: `${ticket.summary} · ${fmtRelTime(ticket.createdAt)}`,
                    }),
                  ]),
                ]),
                el("div", { className: "home-row-right" }, [
                  el("span", { className: "home-row-cta" }, [el("span", { textContent: "검토하기" }), icon("arrowRight", 14)]),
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
            textContent: "외부 이메일 발송, 공유 브라우저 보안·로그인 인계, 파일 삭제처럼 승인이 필요할 때만 멈춥니다.",
          }),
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
    bots.map((b) => el("option", { value: b.id, selected: b.id === state.homeBotId, textContent: `${b.name} (${b.id})` })),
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
                  render();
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
      handleSubmitCommand({ instruction: state.homePrompt, botId: state.homeBotId, dryRun: state.homeDryRun });
    },
  }, [
    el("textarea", {
      id: "homePromptInput",
      className: "prompt-input",
      rows: 2,
      placeholder: "무엇을 봇에게 맡길까요? (예: 미열람 제휴 메일 확인하고 답장 초안 준비해 줘)",
      value: state.homePrompt,
      onInput: (e) => {
        state.homePrompt = e.target.value;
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
        type: "button",
        className: "btn btn-sm",
        onClick: () => {
          state.activeModal = "briefing";
          render();
        },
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
      el("div", { className: "home-section-head" }, [
        el("span", { className: "section-label", textContent: `결재 대기 ${state.inbox.length}건` }),
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          textContent: "⌘K 빠른 이동",
          onClick: () => {
            state.activeModal = "cmdk";
            state.cmdkQuery = "";
            render();
          },
        }),
      ]),
      listNode,
      promptCard,
      footer,
    ]),
  ]);
}

/* ==================== VIEW 2: SPLIT WORKSPACE ==================== */
function renderWorkspaceView() {
  const activeTicket =
    (state.selectedTicketId && (state.inbox.find((t) => t.id === state.selectedTicketId) || null)) || null;
  const cachedRunObj = state.selectedRunId ? state.runCache.get(state.selectedRunId) : null;
  const run = cachedRunObj?.run || null;
  const runTickets = cachedRunObj?.tickets || [];
  const displayTicket = activeTicket || (runTickets.find((t) => t.id === state.selectedTicketId) || runTickets[0]) || null;

  const title = displayTicket?.title || run?.summary || run?.botId || "작업 상세";
  const botId = displayTicket?.botId || run?.botId || state.homeBotId;
  const taintedList = run?.taintedSources || displayTicket?.evidenceRefs || [];
  const recalledList = (run?.recalledMemories?.length ? run.recalledMemories : displayTicket?.recalledMemories) || [];
  const stepsList = run?.steps || [];

  // Mobile Workspace Context + Tabs
  const mobContext = el("div", { className: "mob-ws-context" }, [
    el("button", {
      type: "button",
      className: "btn btn-ghost btn-sm",
      onClick: () => {
        state.view = "home";
        render();
      },
    }, [icon("arrowLeft", 15), el("span", { textContent: "홈" })]),
    el("span", { className: "ws-title flex-1", textContent: title }),
    el("span", { className: "tag", textContent: botId || "-" }),
  ]);

  const mobTabs = el("div", { className: "mob-ws-tabs" }, [
    el("button", {
      type: "button",
      className: `utab ${state.mobWsTab === "chat" ? "is-active" : ""}`,
      textContent: "대화 · 근거 과정",
      onClick: () => {
        state.mobWsTab = "chat";
        render();
      },
    }),
    el("button", {
      type: "button",
      className: `utab ${state.mobWsTab === "canvas" ? "is-active" : ""}`,
      textContent: displayTicket ? "결재 · 편집 화면" : "실행 결과",
      onClick: () => {
        state.mobWsTab = "canvas";
        render();
      },
    }),
  ]);

  // Left Pane: Execution Thread & Transparency Drawers
  const leftPane = el("section", { className: `ws-pane ws-pane-left ${state.mobWsTab === "canvas" ? "mob-hidden" : ""}` }, [
    el("div", { className: "ws-header" }, [
      el("div", { className: "ws-header-left" }, [
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          onClick: () => {
            state.view = "home";
            render();
          },
        }, [icon("arrowLeft", 15), el("span", { textContent: "홈" })]),
        el("span", { className: "ws-title", textContent: title }),
      ]),
      el("div", { className: "row" }, [
        botId ? el("span", { className: "tag", textContent: botId }) : null,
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
            el("div", { className: "msg-body", textContent: run.summary || `상태: ${run.status}` }),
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

      el("details", { className: "ws-fold", open: true }, [
        el("summary", { textContent: `처리 과정 보기 (${stepsList.length}단계)` }),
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
      ]),

      el("details", { className: "ws-fold", open: recalledList.length > 0 || taintedList.length > 0 }, [
        el("summary", { textContent: `왜 이렇게 골랐나요? (기억 ${recalledList.length} · 원문 근거 ${taintedList.length})` }),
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
      ]),
    ]),

    el("form", {
      className: "ws-composer-wrap",
      onSubmit: (e) => {
        e.preventDefault();
        handleSubmitCommand({ instruction: state.followUpText, botId, dryRun: false });
      },
    }, [
      el("div", { className: "ws-composer-box" }, [
        el("div", { className: "ws-composer-row" }, [
          el("input", {
            type: "text",
            className: "ws-composer-input",
            placeholder: `${botId || "봇"}에게 후속 지시 보내기...`,
            value: state.followUpText,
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

  // Right Pane: Living Contextual L2 Canvas or Run Outcome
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

  // Risk strip
  parts.push(
    el("div", { className: "between" }, [
      el("div", { className: "row" }, [
        el("span", { className: "tag tag-warn", textContent: ticket.capability }),
        ...signals.map((sig) =>
          el("span", {
            className: `tag ${sig.severity === "high" ? "tag-danger" : sig.severity === "medium" ? "tag-warn" : ""}`,
            textContent: sig.label,
            title: sig.detail,
          }),
        ),
      ]),
      el("span", { className: "muted", textContent: fmtIsoShort(ticket.createdAt) }),
    ]),
  );

  // Dirty edit badge & dynamic promotion node (updated cleanly in-place without re-rendering inputs)
  const dirtyBadge = el("span", { className: "tag tag-info", textContent: "수정됨 — 승인 시 교정 학습", hidden: !isDraftModified(ticket) });
  let curPromoteCond = computeSuggestedPromotion(ticket, getDraftForTicket(ticket));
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

  // Specific Canvas Body by Capability
  if (ticket.capability === "mail.send") {
    parts.push(renderMailTicketBody(ticket, dirtyBadge, onDraftChange));
  } else if (ticket.capability === "browser.paseo_handoff") {
    parts.push(renderBrowserHandoffBody(ticket));
  } else if (ticket.capability === "calendar.propose_event") {
    parts.push(renderCalendarTicketBody(ticket, dirtyBadge, onDraftChange));
  } else {
    parts.push(renderGenericTicketBody(ticket, dirtyBadge, onDraftChange));
  }

  parts.push(dirtyBadge);

  // Action Dock based on Ticket Status
  if (ticket.status === "countdown") {
    const untilMs = new Date(ticket.countdownUntil || Date.now()).getTime();
    const textNode = el("strong", { textContent: "" });
    const svgHolder = el("div");
    state.liveCountdownNodes.push({ textNode, svgHolder, untilMs, durationMs: 5000, summary: ticket.summary });
    parts.push(
      el("div", { className: "grace-bar" }, [
        el("div", { className: "between" }, [
          el("span", { className: "bold", textContent: "5초 실행 유예 카운트다운 진행 중" }),
          textNode,
        ]),
        svgHolder,
        el("div", { className: "row" }, [
          el("button", {
            type: "button",
            className: "btn btn-danger btn-sm",
            textContent: "지금 취소하고 수정으로 돌아가기 (Esc)",
            onClick: () => handleCancelCountdown(ticket.id),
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
          placeholder: "선택: 승인/교정 메모 (다음 판단 시 GMA 규칙에 함께 반영됩니다)",
          value: state.approveNoteMap.get(ticket.id) || "",
          onInput: (e) => {
            state.approveNoteMap.set(ticket.id, e.target.value);
          },
        }),
        promoteWrap,
        el("div", { className: "between" }, [
          el("div", { className: "row" }, [
            el("button", {
              type: "button",
              className: "btn btn-primary btn-cta-main",
              textContent: ticket.capability === "browser.paseo_handoff" ? "직접 확인 완료 · 인계 승인" : "5초 유예 후 승인",
              onClick: () => handleApproveTicket(ticket, ticket.capability === "browser.paseo_handoff" ? 0 : 5000),
            }),
            el("button", {
              type: "button",
              className: "btn btn-danger",
              textContent: rejectOpen ? "거절 입력 닫기" : "거절 (반례 저장)",
              onClick: () => {
                state.rejectOpenMap.set(ticket.id, !rejectOpen);
                render();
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
                  textContent: "거절 확정 및 반례 저장",
                  onClick: () => handleRejectTicket(ticket.id),
                }),
              ]),
            ])
          : null,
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
    el("div", { className: "seg" }, [
      el("button", {
        type: "button",
        className: `seg-btn ${activeTab === "safety" ? "is-active" : ""}`,
        textContent: "가려질 항목 · 위험 확인",
        onClick: () => {
          state.mailTabs.set(ticket.id, "safety");
          render();
        },
      }),
      el("button", {
        type: "button",
        className: `seg-btn ${activeTab === "edit" ? "is-active" : ""}`,
        textContent: "실제 발송 본문 편집",
        onClick: () => {
          state.mailTabs.set(ticket.id, "edit");
          render();
        },
      }),
    ]),
    !readonly
      ? el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          textContent: "원안 복원",
          onClick: () => {
            state.editedDrafts.set(ticket.id, structuredClone(ticket.rawPayload));
            render();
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

  const syncDirty = () => {
    dirtyBadge.hidden = !isDraftModified(ticket);
    if (onDraftChange) onDraftChange();
  };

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
  const syncDirty = () => {
    dirtyBadge.hidden = !isDraftModified(ticket);
    if (onDraftChange) onDraftChange();
  };

  return el("div", { className: "col" }, [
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
  const readonly = ticket.status !== "pending";
  const entries = Object.entries(draft);
  const editableCaps = new Set(["files.write_note", "files.move"]);
  const canEdit = !readonly && editableCaps.has(ticket.capability);
  const syncDirty = () => {
    dirtyBadge.hidden = !isDraftModified(ticket);
    if (onDraftChange) onDraftChange();
  };

  return el("div", { className: "col" }, [
    ticket.capability === "files.delete"
      ? el("div", { className: "redact-overlay-band" }, [
          el("strong", { textContent: "영구 삭제 경고" }),
          el("span", { textContent: "삭제는 L1 되돌리기가 불가능합니다. 경로가 정확한지 확인 후 승인하세요." }),
        ])
      : null,
    canEdit
      ? el(
          "div",
          { className: "col" },
          entries.map(([k, v]) =>
            el("label", { className: "col-tight" }, [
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
            ]),
          ),
        )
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
      el("span", { className: `tag ${run.status === "failed" ? "tag-danger" : run.status === "filtered_noop" ? "" : "tag-ok"}`, textContent: run.status }),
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
      ? el(
          "div",
          { className: "col" },
          [
            el("div", { className: "section-label", textContent: "L1 자동 실행 · 되돌리기" }),
            ...runUndos.map((u) =>
              el("div", { className: "between step-trace-row" }, [
                el("div", { className: "col-tight" }, [
                  el("span", { className: "bold", textContent: u.summary }),
                  el("span", { className: "muted", textContent: u.reverted_at ? `되돌림 완료: ${u.revert_result || ""}` : fmtIsoShort(u.created_at) }),
                ]),
                u.reverted_at
                  ? el("span", { className: "tag", textContent: "복원됨" })
                  : el("button", {
                      type: "button",
                      className: "btn btn-sm",
                      textContent: "1클릭 되돌리기",
                      onClick: async () => {
                        try {
                          await api(`/api/undo/${encodeURIComponent(u.id)}`, { method: "POST", body: {} });
                          showToast("L1 작업을 이전 상태로 되돌렸습니다.");
                          await refreshAll(true);
                        } catch (err) {
                          showToast(`되돌리기 오류: ${err.message}`);
                        }
                      },
                    }),
              ]),
            ),
          ],
        )
      : null,
  ]);
}

/* ==================== VIEW 3: ROUTINES ==================== */
function renderRoutinesView() {
  const bots = state.botsData.bots || [];
  const capMap = new Map((state.botsData.capabilities || []).map((c) => [c.name, c]));
  const rules = state.botsData.policyRules || [];

  const botCards = bots.map((b) => {
    const recentRuns = b.recentRuns || [];
    const paddedRuns = [...Array(Math.max(0, 7 - recentRuns.length)).fill(null), ...recentRuns.slice(-7)];
    const steps = b.stepsSummary || [];
    const capLevels = b.config?.capabilityLevels || {};

    return el("div", { className: "lib-row" }, [
      el("div", { className: "lib-row-head" }, [
        el("div", { className: "lib-row-body" }, [
          el("div", { className: "lib-row-title" }, [
            el("span", { textContent: b.name }),
            el("span", { className: "tag", textContent: b.id }),
            b.killed
              ? el("span", { className: "tag tag-danger", textContent: "비상 정지됨" })
              : b.enabled
                ? el("span", { className: "tag tag-ok", textContent: "자동 가동 중" })
                : el("span", { className: "tag", textContent: "일시 정지" }),
          ]),
          el("div", { className: "lib-row-meta", textContent: `${b.role || ""} · 스케줄: ${b.schedule || "수동"} · 주력: ${b.cliPrimary} (예비: ${b.cliFallback})` }),
          b.prerequisite && !b.enabled
            ? el("div", { className: "lib-row-meta", textContent: `켜기 전 안내: ${b.prerequisite}` })
            : null,
        ]),
        el("div", { className: "lib-row-actions" }, [
          el("button", {
            type: "button",
            className: `switch ${b.enabled && !b.killed ? "is-on" : ""}`,
            role: "switch",
            "aria-checked": String(Boolean(b.enabled && !b.killed)),
            "aria-label": `${b.name} 자동 실행 전환`,
            disabled: b.killed,
            onClick: async () => {
              try {
                await api(`/api/bots/${encodeURIComponent(b.id)}/toggle`, {
                  method: "POST",
                  body: { enabled: !b.enabled },
                });
                showToast(`${b.name} ${!b.enabled ? "켜짐" : "꺼짐"}`);
                await refreshAll(true);
              } catch (err) {
                showToast(err.message);
              }
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm",
            textContent: "Dry-Run",
            onClick: async () => {
              try {
                const res = await api(`/api/bots/${encodeURIComponent(b.id)}/dry-run`, { method: "POST", body: {} });
                state.lastDryRunResult = { botId: b.id, run: res.run };
                state.activeModal = "dryrun";
                await refreshAll(true);
              } catch (err) {
                showToast(`Dry-Run 오류: ${err.message}`);
              }
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            disabled: b.killed,
            textContent: "지금 실행",
            onClick: async () => {
              try {
                const res = await api(`/api/bots/${encodeURIComponent(b.id)}/run`, { method: "POST", body: {} });
                showToast(`${b.name} 실행 완료`);
                await refreshAll(false);
                if (res.run?.id) await openWorkspaceForRun(res.run.id);
              } catch (err) {
                showToast(`실행 오류: ${err.message}`);
              }
            },
          }),
          b.killed
            ? el("button", {
                type: "button",
                className: "btn btn-sm btn-warn",
                textContent: "정지 해제",
                onClick: async () => {
                  try {
                    await api(`/api/bots/${encodeURIComponent(b.id)}/revive`, { method: "POST", body: { enabled: true } });
                    showToast(`${b.name} 재가동 완료`);
                    await refreshAll(true);
                  } catch (err) {
                    showToast(err.message);
                  }
                },
              })
            : el("button", {
                type: "button",
                className: "btn btn-sm btn-danger",
                textContent: "정지",
                onClick: async () => {
                  try {
                    await api(`/api/bots/${encodeURIComponent(b.id)}/kill`, { method: "POST", body: {} });
                    showToast(`${b.name} 즉시 정지됨`);
                    await refreshAll(true);
                  } catch (err) {
                    showToast(err.message);
                  }
                },
              }),
        ]),
      ]),

      // Storyboard Steps + Recent 7 Outcome Dots
      el("div", { className: "between" }, [
        el(
          "div",
          { className: "storyboard-row" },
          steps.map((st, idx) =>
            el("span", { className: "storyboard-item" }, [
              idx > 0 ? el("span", { className: "storyboard-arrow", textContent: "→" }) : null,
              el("span", {
                className: `storyboard-step ${st.level === "L2" ? "is-l2" : ""}`,
                textContent: `${st.label} (${st.level})`,
              }),
            ]),
          ),
        ),
        el("div", { className: "outcome-dots-wrap" }, [
          el("span", { className: "muted", textContent: "최근 7회:" }),
          el(
            "div",
            { className: "outcome-dots" },
            paddedRuns.map((r) => {
              if (!r) return el("span", { className: "outcome-dot is-empty", title: "이력 없음" });
              const dotCls =
                r.status === "waiting_approval"
                  ? "is-human"
                  : r.status === "failed" || r.status === "budget_halted"
                    ? "is-fail"
                    : r.status === "filtered_noop"
                      ? "is-filtered"
                      : "is-ok";
              return el("button", {
                type: "button",
                className: `outcome-dot ${dotCls}`,
                title: `${r.status} · ${r.summary || fmtIsoShort(r.startedAt)}`,
                onClick: () => openWorkspaceForRun(r.id),
              });
            }),
          ),
          el("span", { className: "muted tabular", textContent: `오늘 ${b.todayUsage?.cliRuns || 0}/${b.dailyRunCap}` }),
        ]),
      ]),

      // Monotonic Capability Level Matrix
      el("details", { className: "ws-fold" }, [
        el("summary", { textContent: `권한 정책 설정 (${Object.keys(capLevels).length}개 · 상향 잠금만 허용)` }),
        el(
          "div",
          { className: "fold-box" },
          Object.entries(capLevels).map(([capName, curLvl]) => {
            const meta = capMap.get(capName);
            const minLvl = meta?.defaultLevel || "L0";
            const hardLocked = Boolean(meta?.hardLocked || minLvl === "L3");
            return el("div", { className: "between" }, [
              el("span", { textContent: `${meta?.title || capName} (${capName}, 기본 ${minLvl})` }),
              hardLocked
                ? el("span", { className: "tag tag-danger", textContent: "L3 영구 차단" })
                : el(
                    "select",
                    {
                      className: "select-inline",
                      value: curLvl,
                      onChange: async (e) => {
                        try {
                          await api(`/api/bots/${encodeURIComponent(b.id)}/capability-level`, {
                            method: "POST",
                            body: { capability: capName, level: e.target.value },
                          });
                          showToast(`${capName} 권한을 ${e.target.value}로 변경했습니다.`);
                          await refreshAll(true);
                        } catch (err) {
                          showToast(err.message);
                          render();
                        }
                      },
                    },
                    LEVELS.map((lv) =>
                      el("option", {
                        value: lv,
                        selected: lv === curLvl,
                        disabled: LEVELS.indexOf(lv) < LEVELS.indexOf(minLvl),
                        textContent: lv,
                      }),
                    ),
                  ),
            ]);
          }),
        ),
      ]),
    ]);
  });

  return el("div", { className: "page-scroll" }, [
    el("div", { className: "lib-wrap" }, [
      el("div", { className: "lib-header" }, [
        el("div", {}, [
          el("h1", { className: "page-title", textContent: "루틴 · 봇 실행 관리" }),
          el("p", { className: "page-sub", textContent: "각 봇의 0원 1차 필터 흐름과 최근 7회 결과, 일일 상한 및 L0~L3 권한을 제어합니다." }),
        ]),
        el("button", {
          type: "button",
          className: "btn btn-sm",
          textContent: "승격 규칙 · 비상 정지 설정",
          onClick: () => openSettingsModal("safety"),
        }),
      ]),
      el("div", { className: "lib-card" }, botCards.length ? botCards : [el("div", { className: "lib-row", textContent: "등록된 봇이 없습니다." })]),
      rules.length > 0
        ? el("div", { className: "lib-card" }, [
            el("div", { className: "lib-row" }, [
              el("div", { className: "between" }, [
                el("span", { className: "bold", textContent: `승격된 L1 신뢰 규칙 (${rules.length}건)` }),
                el("button", {
                  type: "button",
                  className: "btn btn-danger btn-sm",
                  textContent: "모두 즉시 회수",
                  onClick: () => runSafe(async () => {
                    await api("/api/policy/revoke-all", { method: "POST", body: {} });
                    showToast("승격된 L1 규칙을 모두 회수했습니다.");
                    await refreshAll(true);
                  }),
                }),
              ]),
              ...rules.map((r) =>
                el("div", { className: "between step-trace-row" }, [
                  el("span", { textContent: `${r.botId} · ${r.capability} · ${JSON.stringify(r.condition)} (만료: ${fmtIsoShort(r.expiresAt)})` }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm",
                    textContent: "회수",
                    onClick: () => runSafe(async () => {
                      await api(`/api/policy/rules/${encodeURIComponent(r.id)}`, { method: "DELETE" });
                      showToast("규칙을 회수했습니다.");
                      await refreshAll(true);
                    }),
                  }),
                ]),
              ),
            ]),
          ])
        : null,
    ]),
  ]);
}

/* ==================== VIEW 4: MEMORY (GMA) ==================== */
function renderMemoryView() {
  const f = state.memoryFilter;
  const counts = state.memoryCounts || {};
  const tabDef = [
    { id: "all", label: "전체", count: counts.total ?? 0 },
    { id: "active", label: "사용 중", count: counts.active ?? 0 },
    { id: "candidate", label: "새로 확인", count: counts.candidate ?? 0 },
    { id: "conflict", label: "충돌", count: counts.conflict ?? 0 },
  ];

  const reloadMemories = async () => {
    try {
      const memRes = await fetchMemoriesFiltered();
      state.memories = memRes.memories || [];
      state.memoryConflicts = memRes.conflicts || [];
      state.memoryCounts = memRes.counts || state.memoryCounts;
      state.memoryRemoteStatus = memRes.remoteStatus || "disabled";
      state.lastAutoLearned = memRes.lastAutoLearned || null;
      render();
    } catch (err) {
      showToast(err.message);
    }
  };

  const conflictSection =
    state.memoryConflicts.length > 0 && (f.state === "conflict" || f.state === "all" || f.state === "active")
      ? el(
          "div",
          { className: "col" },
          state.memoryConflicts.map((c) =>
            el("div", { className: "lib-card" }, [
              el("div", { className: "lib-row" }, [
                el("div", { className: "between" }, [
                  el("span", { className: "tag tag-danger", textContent: `기억 충돌 (${c.relation})` }),
                  el("span", { className: "muted", textContent: c.reason || "서로 상반되는 기준이 활성 상태입니다." }),
                ]),
                el("div", { className: "conflict-grid" }, [
                  el("div", { className: "conflict-col" }, [
                    el("span", { className: "tag", textContent: `규칙 A · ${c.a?.scope || ""}` }),
                    el("div", { className: "bold", textContent: c.aText }),
                    el("button", {
                      type: "button",
                      className: "btn btn-sm btn-primary",
                      textContent: "규칙 A 유지 (B 철회)",
                      onClick: () => runSafe(async () => {
                        await api("/api/memory/withdraw", { method: "POST", body: { id: c.bId, reason: "충돌 해소: 규칙 A 선택" } });
                        showToast("규칙 B를 철회하고 A를 유지했습니다.");
                        await refreshAll(true);
                      }),
                    }),
                  ]),
                  el("div", { className: "conflict-col" }, [
                    el("span", { className: "tag", textContent: `규칙 B · ${c.b?.scope || ""}` }),
                    el("div", { className: "bold", textContent: c.bText }),
                    el("button", {
                      type: "button",
                      className: "btn btn-sm btn-primary",
                      textContent: "규칙 B 유지 (A 철회)",
                      onClick: () => runSafe(async () => {
                        await api("/api/memory/withdraw", { method: "POST", body: { id: c.aId, reason: "충돌 해소: 규칙 B 선택" } });
                        showToast("규칙 A를 철회하고 B를 유지했습니다.");
                        await refreshAll(true);
                      }),
                    }),
                  ]),
                ]),
              ]),
            ]),
          ),
        )
      : null;

  const memCards = state.memories.map((m) => {
    const isEditing = state.editingMemoryId === m.id;
    const draft = isEditing ? state.editingMemoryDraft : { text: m.text, condition: m.condition || "" };

    return el("div", { className: "lib-row" }, [
      el("div", { className: "between" }, [
        el("div", { className: "row" }, [
          el("span", { className: `tag ${m.kind === "counterexample" ? "tag-danger" : m.state === "candidate" ? "tag-warn" : "tag-info"}`, textContent: m.kind }),
          el("span", { className: "tag", textContent: m.scope }),
          el("span", { className: "tag", textContent: m.origin === "gma-hub" ? "gma-hub" : m.state }),
        ]),
        m.usageStats
          ? el("span", { className: "muted tabular", textContent: `주입 ${m.usageStats.injected} · 승인 ${m.usageStats.approved} · 수정 ${m.usageStats.edited} · 거절 ${m.usageStats.rejected}` })
          : null,
      ]),
      isEditing
        ? el("div", { className: "inline-edit-box" }, [
            el("input", {
              type: "text",
              className: "input",
              value: draft.text,
              onInput: (e) => {
                state.editingMemoryDraft.text = e.target.value;
              },
            }),
            el("input", {
              type: "text",
              className: "input",
              placeholder: "조건 (선택)",
              value: draft.condition,
              onInput: (e) => {
                state.editingMemoryDraft.condition = e.target.value;
              },
            }),
            el("div", { className: "row" }, [
              el("button", {
                type: "button",
                className: "btn btn-sm btn-primary",
                textContent: "정정 저장",
                onClick: () => runSafe(async () => {
                  await api("/api/memory/correct", {
                    method: "POST",
                    body: { id: m.id, text: state.editingMemoryDraft.text, condition: state.editingMemoryDraft.condition },
                  });
                  state.editingMemoryId = null;
                  showToast("기억을 정정했습니다.");
                  await refreshAll(true);
                }),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm",
                textContent: "취소",
                onClick: () => {
                  state.editingMemoryId = null;
                  render();
                },
              }),
            ]),
          ])
        : el("div", { className: "between" }, [
            el("div", { className: "col-tight flex-1" }, [
              el("div", { className: "bold", textContent: m.text }),
              m.condition ? el("div", { className: "muted", textContent: `조건: ${m.condition}` }) : null,
            ]),
            m.origin !== "gma-hub"
              ? el("div", { className: "row" }, [
                  m.state === "candidate"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-primary",
                        textContent: "채택",
                        onClick: () => runSafe(async () => {
                          await api("/api/memory/adopt", { method: "POST", body: { id: m.id } });
                          showToast("후보 기억을 활성 규칙으로 채택했습니다.");
                          await refreshAll(true);
                        }),
                      })
                    : null,
                  m.state === "candidate"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        textContent: "반려",
                        onClick: () => runSafe(async () => {
                          await api("/api/memory/reject-candidate", { method: "POST", body: { id: m.id } });
                          showToast("후보를 반려했습니다.");
                          await refreshAll(true);
                        }),
                      })
                    : null,
                  m.state === "active"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm",
                        textContent: "수정",
                        onClick: () => {
                          state.editingMemoryId = m.id;
                          state.editingMemoryDraft = { text: m.text, condition: m.condition || "" };
                          render();
                        },
                      })
                    : null,
                  m.state === "active"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        textContent: "철회",
                        onClick: () => runSafe(async () => {
                          await api("/api/memory/withdraw", { method: "POST", body: { id: m.id } });
                          showToast("기억을 철회했습니다.");
                          await refreshAll(true);
                        }),
                      })
                    : null,
                ])
              : null,
          ]),
    ]);
  });

  return el("div", { className: "page-scroll" }, [
    el("div", { className: "lib-wrap" }, [
      el("div", { className: "lib-header" }, [
        el("div", {}, [
          el("h1", { className: "page-title", textContent: "기억 · GMA 판단 기준" }),
          el("p", { className: "page-sub", textContent: "수정 승인·거절에서 학습된 기준, 에이전트 제안 후보 격리, 상반 규칙 충돌을 관리합니다." }),
        ]),
        el("div", { className: "row" }, [
          el("span", {
            className: `tag ${state.memoryRemoteStatus === "ok" ? "tag-ok" : state.memoryRemoteStatus === "degraded" ? "tag-danger" : ""}`,
            textContent: `허브: ${state.memoryRemoteStatus}`,
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm",
            disabled: !state.lastAutoLearned,
            textContent: "직전 학습 되돌리기",
            onClick: () => {
              state.activeModal = "undo-learned";
              render();
            },
          }),
        ]),
      ]),

      el("div", { className: "between" }, [
        el(
          "div",
          { className: "seg" },
          tabDef.map((t) =>
            el("button", {
              type: "button",
              className: `seg-btn ${f.state === t.id ? "is-active" : ""}`,
              textContent: `${t.label} (${t.count})`,
              onClick: () => {
                f.state = t.id;
                reloadMemories();
              },
            }),
          ),
        ),
        el("div", { className: "row-nowrap" }, [
          el("input", {
            type: "search",
            className: "input",
            placeholder: "기억 검색...",
            value: f.query,
            onInput: (e) => {
              f.query = e.target.value;
            },
            onKeydown: (e) => {
              if (e.key === "Enter") reloadMemories();
            },
          }),
          el("button", { type: "button", className: "btn btn-sm", textContent: "검색", onClick: reloadMemories }),
        ]),
      ]),

      el("form", {
        className: "prompt-card",
        onSubmit: (e) => {
          e.preventDefault();
          if (!state.newMemText.trim()) return;
          runSafe(async () => {
            await api("/api/memory/record", {
              method: "POST",
              body: { text: state.newMemText.trim(), scope: state.newMemScope, kind: state.newMemKind },
            });
            state.newMemText = "";
            showToast("새 판단 기준을 저장했습니다.");
            await refreshAll(true);
          });
        },
      }, [
        el("div", { className: "row" }, [
          el("input", {
            type: "text",
            className: "input flex-1",
            placeholder: "새 규칙/반례 추가 (예: 견적 요청 메일에는 승인 전 할인율을 기재하지 말 것)",
            value: state.newMemText,
            onInput: (e) => {
              state.newMemText = e.target.value;
            },
          }),
          el(
            "select",
            {
              className: "select-inline",
              value: state.newMemScope,
              onChange: (e) => {
                state.newMemScope = e.target.value;
              },
            },
            [
              el("option", { value: "global", textContent: "전체(global)" }),
              ...(state.botsData.bots || []).map((b) => el("option", { value: `bot:${b.id}`, textContent: b.id })),
            ],
          ),
          el(
            "select",
            {
              className: "select-inline",
              value: state.newMemKind,
              onChange: (e) => {
                state.newMemKind = e.target.value;
              },
            },
            [
              el("option", { value: "rule", textContent: "규칙" }),
              el("option", { value: "preference", textContent: "선호" }),
              el("option", { value: "counterexample", textContent: "금지/반례" }),
            ],
          ),
          el("button", { type: "submit", className: "btn btn-primary btn-sm", textContent: "저장" }),
        ]),
      ]),

      conflictSection,
      el("div", { className: "lib-card" }, memCards.length ? memCards : [el("div", { className: "lib-row muted", textContent: "해당 조건의 기억이 없습니다." })]),
    ]),
  ]);
}

/* ==================== MODALS ==================== */
function closeModal() {
  state.activeModal = null;
  render();
}

function renderBriefingModal() {
  const fs = state.digest.filteredSummary || { today: {}, byBot: [] };
  const todayTotal = fs.today?.totalChecks || 0;
  const todayFiltered = fs.today?.filteredNoop || 0;
  const todayLlm = fs.today?.llmRuns || 0;
  const filteredPct = todayTotal > 0 ? Math.round((todayFiltered / todayTotal) * 100) : 0;

  return el("div", { className: "backdrop", onClick: (e) => e.target === e.currentTarget && closeModal() }, [
    el("div", { className: "modal-1col", role: "dialog", "aria-modal": "true", "aria-label": "브리핑 및 AI 비용 0원 필터 보고" }, [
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
          progressSvg(filteredPct, "lease-track", "prop-filtered", 10),
          fs.byBot?.length
            ? el("table", { className: "funnel-table" }, [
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
                  el("span", { className: "muted", textContent: `${a.bot_id} · ${a.capability} · ${a.reverted_at ? `복원됨: ${a.revert_result || ""}` : fmtIsoShort(a.created_at)}` }),
                ]),
                a.reverted_at
                  ? el("span", { className: "tag", textContent: "복원됨" })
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
    ]),
  ]);
}

function renderSettingsModal() {
  const navTab = (id, label, ic) =>
    el(
      "button",
      {
        type: "button",
        className: `sb-item ${state.settingsTab === id ? "is-active" : ""}`,
        onClick: () => {
          state.settingsTab = id;
          render();
        },
      },
      [el("span", { className: "sb-item-left" }, [icon(ic, 15), el("span", { textContent: label })])],
    );

  let body;
  if (state.settingsTab === "messengers") body = renderSettingsMessengersTab();
  else if (state.settingsTab === "safety") body = renderSettingsSafetyTab();
  else body = renderSettingsConnectionsTab();

  return el("div", { className: "backdrop", onClick: (e) => e.target === e.currentTarget && closeModal() }, [
    el("div", { className: "modal-2col", role: "dialog", "aria-modal": "true", "aria-label": "연결 및 안전 설정" }, [
      el("nav", { className: "modal-nav" }, [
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
    ]),
  ]);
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

    el("div", { className: "section-label", textContent: "로컬 AI CLI 엔진 (구독형 OAuth / 로컬)" }),
    el(
      "div",
      { className: "lib-card" },
      clis.map((c) =>
        el("div", { className: "lib-row" }, [
          el("div", { className: "between" }, [
            el("div", { className: "col-tight" }, [
              el("span", { className: "bold", textContent: `${c.id} ${c.version || ""}` }),
              el("span", { className: "muted", textContent: c.authHint || c.hint || (c.available ? "설치됨" : "미설치") }),
            ]),
            el("span", {
              className: `tag ${c.available && c.authReady ? "tag-ok" : c.available ? "tag-warn" : ""}`,
              textContent: c.available ? (c.authReady ? "인증·준비 완료" : "인증 확인 필요") : "미설치",
            }),
          ]),
        ]),
      ),
    ),

    el("div", { className: "section-label", textContent: "런타임 어댑터 (Native 기본 / Paseo / Hermes)" }),
    el(
      "div",
      { className: "lib-card" },
      adapters.map((a) =>
        el("div", { className: "lib-row" }, [
          el("div", { className: "between" }, [
            el("div", { className: "col-tight" }, [
              el("span", { className: "bold", textContent: a.id }),
              el("span", { className: "muted", textContent: a.hint || "" }),
            ]),
            el("span", { className: `tag ${a.available ? "tag-ok" : ""}`, textContent: a.available ? "연결 가능" : "미설치" }),
          ]),
        ]),
      ),
    ),

    el("div", { className: "section-label", textContent: `메일·캘린더 드라이버 (메일: ${drivers.mailDriver || "auto"} · 캘린더: ${drivers.calendarDriver || "auto"})` }),
    el(
      "div",
      { className: "lib-card" },
      (drivers.drivers || []).map((d) =>
        el("div", { className: "lib-row" }, [
          el("div", { className: "between" }, [
            el("div", { className: "col-tight" }, [
              el("span", { className: "bold", textContent: `${d.id} ${d.version || ""}` }),
              el("span", { className: "muted", textContent: d.hint || "" }),
            ]),
            el("span", { className: `tag ${d.available ? "tag-ok" : ""}`, textContent: d.available ? "준비 완료" : "미설치" }),
          ]),
        ]),
      ),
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
            sessionStorage.setItem("ak_lease_hours", String(opt.hours));
            showToast(`승격 기본 임대 기간을 ${opt.label}로 설정했습니다.`);
            render();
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
      progressSvg(Math.min(100, rules.length * 20), "lease-track", "lease-fill", 8),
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
                  render();
                },
              }),
            ])
          : el("button", {
              type: "button",
              className: "btn btn-sm btn-primary",
              textContent: "정지 해제",
              onClick: () => {
                state.killReleaseConfirm = true;
                render();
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

function renderCmdkModal() {
  const q = state.cmdkQuery.trim().toLowerCase();
  const actions = [
    { label: "홈 · 결재 대기 목록", run: () => { state.view = "home"; closeModal(); } },
    { label: "루틴 · 봇 실행 관리", run: () => { state.view = "routines"; closeModal(); } },
    { label: "기억 · GMA 판단 기준", run: () => { state.view = "memory"; closeModal(); } },
    { label: "정시 브리핑 · ₩0 필터 보기", run: () => { state.activeModal = "briefing"; render(); } },
    { label: "연결 · 안전 설정", run: () => openSettingsModal("connections") },
    { label: "즉시 비상 정지 (Kill All)", run: () => { closeModal(); handleKillAll(); } },
    ...state.inbox.map((t) => ({ label: `[결재] ${t.title || t.summary} (${t.botId})`, run: () => { closeModal(); openWorkspaceForTicket(t); } })),
    ...(state.botsData.bots || []).map((b) => ({ label: `[봇] ${b.name} (${b.id}) — 실행`, run: () => { closeModal(); handleSubmitCommand({ instruction: `${b.name} 정기 점검 실행`, botId: b.id, dryRun: false }); } })),
  ];
  const filtered = q ? actions.filter((a) => a.label.toLowerCase().includes(q)) : actions;

  return el("div", { className: "backdrop", onClick: (e) => e.target === e.currentTarget && closeModal() }, [
    el("div", { className: "cmdk-box", role: "dialog", "aria-modal": "true", "aria-label": "빠른 이동" }, [
      el("div", { className: "ws-header" }, [
        icon("search", 16),
        el("input", {
          id: "cmdkSearchInput",
          type: "search",
          className: "ws-composer-input",
          placeholder: "화면, 결재 티켓, 봇, 비상 정지 검색...",
          value: state.cmdkQuery,
          onInput: (e) => {
            state.cmdkQuery = e.target.value;
            render();
            setTimeout(() => {
              const inp = document.getElementById("cmdkSearchInput");
              if (inp) {
                inp.focus();
                inp.setSelectionRange(state.cmdkQuery.length, state.cmdkQuery.length);
              }
            }, 0);
          },
        }),
        el("button", { type: "button", className: "btn btn-sm btn-ghost", textContent: "Esc", onClick: closeModal }),
      ]),
      el(
        "div",
        { className: "cmdk-list" },
        filtered.length > 0
          ? filtered.slice(0, 14).map((item) =>
              el("button", { type: "button", className: "cmdk-row", onClick: item.run }, [
                el("span", { textContent: item.label }),
                icon("arrowRight", 14),
              ]),
            )
          : [el("div", { className: "muted", textContent: "일치하는 항목이 없습니다." })],
      ),
    ]),
  ]);
}

function renderDryRunModal() {
  const res = state.lastDryRunResult;
  const actions = res?.run?.previewActions || [];
  return el("div", { className: "backdrop", onClick: (e) => e.target === e.currentTarget && closeModal() }, [
    el("div", { className: "modal-1col", role: "dialog", "aria-modal": "true", "aria-label": "Dry-Run 시뮬레이션 결과" }, [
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
    ]),
  ]);
}

function renderUndoLearnedModal() {
  const mem = state.lastAutoLearned;
  return el("div", { className: "backdrop", onClick: (e) => e.target === e.currentTarget && closeModal() }, [
    el("div", { className: "modal-1col", role: "dialog", "aria-modal": "true", "aria-label": "직전 자동 학습 되돌리기" }, [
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
    ]),
  ]);
}

function renderLoginScreen() {
  let user = "admin";
  let pass = "";
  let errText = "";
  const errNode = el("p", { className: "error-text", hidden: true });

  return el("div", { className: "backdrop" }, [
    el("form", {
      className: "login-card",
      onSubmit: async (e) => {
        e.preventDefault();
        try {
          const directAuth = makeDirectAuthHeader(user, pass);
          const loginResp = await fetch("/api/auth/login", {
            method: "POST",
            headers: { Authorization: directAuth, "Content-Type": "application/json" },
            body: "{}",
          });
          if (!loginResp.ok) throw new Error("아이디 또는 비밀번호/토큰이 올바르지 않습니다.");
          const { sessionToken } = await loginResp.json();
          sessionStorage.setItem("ak_session", sessionToken);
          state.authHeader = `Bearer ${sessionToken}`;
          state.authRequired = false;
          await refreshAll(true);
          startSse();
        } catch (err) {
          errText = err.message;
          errNode.textContent = errText;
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
          value: user,
          autocomplete: "username",
          onInput: (e) => {
            user = e.target.value;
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

/* ==================== COUNTDOWN, SSE & GLOBAL SHORTCUTS ==================== */
function syncCountdownTick() {
  const hasNodes = state.liveCountdownNodes.length > 0;
  if (!hasNodes) {
    if (state.countdownTicker) {
      clearInterval(state.countdownTicker);
      state.countdownTicker = null;
    }
    return;
  }
  const update = () => {
    const now = Date.now();
    for (const n of state.liveCountdownNodes) {
      const remMs = Math.max(0, n.untilMs - now);
      const sec = (remMs / 1000).toFixed(1);
      n.textNode.textContent = remMs > 0 ? `${sec}초 뒤 실행` : "실행 처리 중...";
      const pct = Math.max(0, Math.min(100, Math.round((remMs / n.durationMs) * 100)));
      n.svgHolder.replaceChildren(progressSvg(pct, "grace-svg-track", "grace-svg-fill", 6));
    }
  };
  update();
  if (!state.countdownTicker) {
    state.countdownTicker = setInterval(update, 150);
  }
}

async function startSse() {
  if (state.sseAbort) state.sseAbort.abort();
  state.sseAbort = new AbortController();
  const headers = {};
  if (state.authHeader) headers.Authorization = state.authHeader;
  try {
    const resp = await fetch("/events", { headers, signal: state.sseAbort.signal });
    if (resp.status === 401) {
      state.sseOnline = false;
      return;
    }
    if (!resp.ok || !resp.body) throw new Error("SSE stream unavailable");
    state.sseOnline = true;
    state.sseRetryMs = 1000;
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      const blocks = buf.split("\n\n");
      buf = blocks.pop() || "";
      for (const blk of blocks) {
        if (blk.includes("event:")) {
          refreshAll(false).catch(() => {});
        }
      }
    }
  } catch (err) {
    if (err.name === "AbortError") return;
  }
  state.sseOnline = false;
  clearTimeout(state.sseReconnectTimer);
  state.sseReconnectTimer = setTimeout(() => {
    state.sseRetryMs = Math.min(15000, state.sseRetryMs * 1.5);
    startSse();
  }, state.sseRetryMs);
}

document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    state.activeModal = state.activeModal === "cmdk" ? null : "cmdk";
    state.cmdkQuery = "";
    render();
    if (state.activeModal === "cmdk") {
      setTimeout(() => document.getElementById("cmdkSearchInput")?.focus(), 10);
    }
    return;
  }
  if (e.key === "Escape") {
    if (state.activeModal) {
      closeModal();
      return;
    }
    const cdTicket = state.inbox.find((t) => t.status === "countdown");
    if (cdTicket) {
      e.preventDefault();
      handleCancelCountdown(cdTicket.id);
    }
  }
});

// Boot
refreshAll(true)
  .then(() => startSse())
  .catch(() => render());
