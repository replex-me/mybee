// Shared client state, Zero-XSS API helpers, storage migration, and modal shell for MyBee.
import { el } from "/icons.js";

export const LEVELS = ["L0", "L1", "L2", "L3"];
export const LEASE_OPTIONS = [
  { hours: 1, label: "1시간" },
  { hours: 3, label: "3시간" },
  { hours: 8, label: "8시간" },
  { hours: 720, label: "30일" },
];

export const KEYS = Object.freeze({
  SESSION: "mybee_session",
  LEASE: "mybee_lease_hours",
  THEME: "mybee_ui_theme",
  RAIL: "mybee_ui_rail",
});

function readMigrated(storage, newKey, legacyKey) {
  try {
    const cur = storage.getItem(newKey);
    if (cur !== null) {
      if (storage.getItem(legacyKey) !== null) storage.removeItem(legacyKey);
      return cur;
    }
    const legacy = storage.getItem(legacyKey);
    if (legacy !== null) {
      storage.setItem(newKey, legacy);
      storage.removeItem(legacyKey);
      return legacy;
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
  return null;
}

try {
  sessionStorage.removeItem("ak_auth");
} catch {
  // ignore
}

const storedSession = readMigrated(sessionStorage, KEYS.SESSION, "ak_session") || "";
const storedLease = Number(readMigrated(sessionStorage, KEYS.LEASE, "ak_lease_hours") || "3");
const storedTheme = readMigrated(localStorage, KEYS.THEME, "ak_ui_theme");
const storedRail = readMigrated(localStorage, KEYS.RAIL, "ak_ui_rail");

export const appEl = document.getElementById("app");
export const srStatusEl = document.getElementById("srStatus");
export const toastHostEl = document.getElementById("toastHost");

const initialDeepLinkTicketId = (() => {
  try {
    return new URLSearchParams(window.location.search).get("ticket") || null;
  } catch {
    return null;
  }
})();

export const state = {
  view: "home", // home | workspace | routines | memory
  authHeader: storedSession ? `Bearer ${storedSession}` : "",
  authRequired: false,
  loginUser: "admin",
  rememberLogin: true,
  bootError: null,
  theme: storedTheme === "dark" ? "dark" : "light",
  sidebarRail: storedRail === "1",
  mobSidebarOpen: false,
  mobWsTab: "chat", // chat | canvas

  overview: null,
  inbox: [],
  inboxTotal: 0,
  digest: { digests: [], todayDigests: [], activity: [], runs: [], filteredSummary: { today: {}, byBot: [] }, undoStats: { available: 0, reverted: 0 } },
  botsData: { bots: [], capabilities: [], policyRules: [] },
  doctor: null,
  gatewayStatus: null,
  externalBotsData: { bots: [], extHub: { enabled: false, host: "127.0.0.1", port: 0, publicUrl: "", allowedHosts: [] }, permittedCapabilities: [] },
  connectorsData: null,

  memories: [],
  memoryTotal: 0,
  memoryTruncated: false,
  memoryFilter: { query: "", scope: "", state: "active", mode: "list", offset: 0, limit: 50 },
  memoryConflicts: [],
  memoryCounts: { total: 0, active: 0, candidate: 0, conflict: 0 },
  activeGmaRules: [],
  memoryRemoteStatus: "disabled",
  lastAutoLearned: null,
  editingMemoryId: null,
  editingMemoryDraft: { text: "", condition: "" },
  newMemText: "",
  newMemScope: "global",
  newMemKind: "rule",

  selectedTicketId: null,
  selectedRunId: null,
  deepLinkTicketId: initialDeepLinkTicketId,
  deepLinkTicket: null,
  deepLinkError: null,
  runCache: new Map(), // runId -> { run, tickets }
  foldOpen: new Map(), // foldKey -> boolean

  homePrompt: "",
  homePromptDigestId: null,
  homeBotId: "",
  homeDryRun: false,
  briefingExpanded: false,
  includeGmaInHandoffCopy: true,
  submittingCommand: false,
  lastDryRunResult: null,
  followUpText: "",

  newExtBotDraft: { id: "", name: "", label: "Claude Duet", allowedScopes: "", includeGlobal: false, dailyProposalCap: 10 },
  lastMintedExtToken: null,

  editedDrafts: new Map(), // ticketId -> payload
  mailTabs: new Map(), // ticketId -> 'safety' | 'edit'
  promoteChecked: new Map(), // ticketId -> boolean
  approveNoteMap: new Map(), // ticketId -> string
  rejectOpenMap: new Map(), // ticketId -> boolean
  rejectReasonMap: new Map(), // ticketId -> string
  leaseHours: LEASE_OPTIONS.some((o) => o.hours === storedLease) ? storedLease : 3,

  killReleaseConfirm: false,
  activeModal: null, // null | 'briefing' | 'settings' | 'cmdk' | 'dryrun' | 'undo-learned'
  settingsTab: "connections", // connections | hub | messengers | safety
  cmdkQuery: "",
  cmdkActiveIdx: 0,
  lastFocusedEl: null,
  isComposing: false,

  sseAbort: null,
  sseOnline: false,
  sseRetryMs: 1000,
  sseReconnectTimer: null,
  sseDebounceTimer: null,
  countdownTicker: null,
  refreshSeq: 0,
  memoryReloadSeq: 0,

  liveCountdownNodes: [], // Array<{ ticketId, version, textNode, svgHolder, untilMs, durationMs }>
};

export function isImeEvent(e) {
  return Boolean(e?.isComposing || state.isComposing || e?.keyCode === 229);
}

const _hooks = {
  render: () => {},
  startSse: () => {},
  stopSse: () => {},
  updateSseStatus: () => {},
};

export function setHooks(hooks = {}) {
  Object.assign(_hooks, hooks);
}

export function triggerRender() {
  _hooks.render();
}

export function startSseHook() {
  _hooks.startSse();
}

export function stopSseHook() {
  _hooks.stopSse();
}

export function updateSseStatusHook() {
  _hooks.updateSseStatus();
}

applyTheme();

export function applyTheme() {
  document.documentElement.setAttribute("data-theme", state.theme === "dark" ? "dark" : "light");
}

export function toggleTheme() {
  state.theme = state.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem(KEYS.THEME, state.theme);
  } catch {
    // ignore
  }
  applyTheme();
  triggerRender();
}

export function showToast(msg) {
  const txt = String(msg);
  if (toastHostEl) {
    toastHostEl.textContent = txt;
    toastHostEl.hidden = false;
    clearTimeout(toastHostEl._timer);
    toastHostEl._timer = setTimeout(() => {
      toastHostEl.hidden = true;
    }, 3200);
  }
  if (srStatusEl) {
    srStatusEl.textContent = txt;
  }
}

export function isUserEditingInApp() {
  if (state.isComposing) return true;
  const active = document.activeElement;
  if (!active || !appEl.contains(active)) return false;
  if (active.isContentEditable) return true;
  return active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT";
}

export function formatLeaseLabel(hours) {
  const found = LEASE_OPTIONS.find((o) => o.hours === hours);
  return found ? found.label : `${hours}시간`;
}

export function fmtRelTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - d.getTime()) / 1000));
  if (diffSec < 60) return "방금";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}분 전`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}시간 전`;
  return d.toLocaleDateString("ko-KR", { month: "short", day: "numeric" });
}

export function fmtIsoShort(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString("ko-KR", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

export function validateSafeExternalUrl(raw) {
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

export function validateSafeHttpsUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol === "https:" && !u.username && !u.password) {
      return u.toString();
    }
  } catch {
    // ignore malformed URL
  }
  return null;
}

export function clearSessionAuth() {
  stopSseHook();
  try {
    sessionStorage.removeItem(KEYS.SESSION);
    sessionStorage.removeItem("ak_session");
  } catch {
    // ignore
  }
  state.authHeader = "";
  state.authRequired = true;
  state.lastMintedExtToken = null;
  state.inbox = [];
  state.memories = [];
  state.activeGmaRules = [];
  state.runCache.clear();
  state.deepLinkTicket = null;
  state.externalBotsData = {
    bots: [],
    extHub: { enabled: false, host: "127.0.0.1", port: 0, publicUrl: "", allowedHosts: [] },
    permittedCapabilities: [],
  };
  state.connectorsData = null;
  state.homePromptDigestId = null;
}

export async function handleLogout() {
  try {
    await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        ...(state.authHeader ? { Authorization: state.authHeader } : {}),
        "Content-Type": "application/json",
      },
      body: "{}",
    });
  } catch {
    // ignore logout transport error
  }
  clearSessionAuth();
  triggerRender();
}

export async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.authHeader) headers.Authorization = state.authHeader;
  let fetchOpts = { credentials: "same-origin", ...opts, headers };
  if (opts.body !== undefined && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    fetchOpts = { credentials: "same-origin", ...opts, headers, body: JSON.stringify(opts.body) };
  }
  const resp = await fetch(url, fetchOpts);
  if (resp.status === 401) {
    clearSessionAuth();
    triggerRender();
    throw new Error("운영실 인증이 필요합니다.");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

export async function runSafe(fn, errPrefix = "") {
  try {
    await fn();
  } catch (err) {
    const msg = err?.message || String(err);
    showToast(errPrefix ? `${errPrefix}: ${msg}` : msg);
  }
}

export function makeDirectAuthHeader(user, secret) {
  const effUser = user || "admin";
  if (!user || (!secret.includes(":") && (secret.startsWith("ak_") || secret.startsWith("mybee_")))) {
    return `Bearer ${secret}`;
  }
  const bytes = new TextEncoder().encode(`${effUser}:${secret}`);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

export async function fetchMemoriesFiltered({ limitOverride = null, offsetOverride = null } = {}) {
  const f = state.memoryFilter;
  const params = new URLSearchParams();
  if (f.query) params.set("query", f.query);
  if (f.scope) params.set("scope", f.scope);
  if (f.state) params.set("state", f.state);
  const useRecall = Boolean(f.query.trim()) && f.mode === "recall" && (f.state === "active" || f.state === "");
  params.set("mode", useRecall ? "recall" : "list");
  params.set("limit", String(limitOverride ?? f.limit));
  params.set("offset", String(offsetOverride ?? f.offset));
  return api(`/api/memory?${params.toString()}`);
}

export async function reloadMemories({ append = false } = {}) {
  const seq = ++state.memoryReloadSeq;
  await runSafe(async () => {
    const f = state.memoryFilter;
    const reqState = f.state;
    const reqMode = f.mode;
    const reqQuery = f.query;
    const memRes = await fetchMemoriesFiltered();
    if (seq !== state.memoryReloadSeq) return;
    if (f.state !== reqState || f.mode !== reqMode || f.query !== reqQuery) return;
    const incoming = memRes.memories || [];
    if (append) {
      const seen = new Set(state.memories.map((m) => m.id));
      state.memories = [...state.memories, ...incoming.filter((m) => !seen.has(m.id))];
    } else {
      state.memories = incoming;
    }
    state.memoryTotal = Number(memRes.total ?? state.memories.length);
    state.memoryTruncated = Boolean(memRes.truncated);
    state.memoryConflicts = memRes.conflicts || [];
    state.memoryCounts = memRes.counts || state.memoryCounts;
    state.memoryRemoteStatus = memRes.remoteStatus || "disabled";
    state.lastAutoLearned = memRes.lastAutoLearned || null;
    if (!append && f.state === "conflict") {
      state.memoryTruncated = Boolean(memRes.truncated);
    }
    triggerRender();
  });
}

export async function fetchRunDetail(runId, forceRender = false) {
  if (!runId) return null;
  try {
    const res = await api(`/api/runs/${encodeURIComponent(runId)}`);
    state.runCache.set(runId, { run: res.run, tickets: res.tickets || [] });
    if (forceRender) triggerRender();
    return res;
  } catch {
    return null;
  }
}

export async function openTicketByDeepLink(ticketId) {
  if (!ticketId) return;
  state.view = "workspace";
  state.selectedTicketId = ticketId;
  state.mobSidebarOpen = false;
  state.mobWsTab = "canvas";
  try {
    const res = await api(`/api/tickets/${encodeURIComponent(ticketId)}`);
    state.deepLinkTicket = res.ticket || null;
    state.deepLinkError = null;
    state.selectedRunId = res.ticket?.runId || null;
    triggerRender();
    if (res.ticket?.runId) {
      await fetchRunDetail(res.ticket.runId, true);
    }
  } catch (err) {
    if (state.authRequired) {
      state.deepLinkTicketId = ticketId;
      state.deepLinkError = null;
      return;
    }
    state.deepLinkTicket = null;
    state.deepLinkError = err?.message || "요청하신 결재 티켓을 찾을 수 없습니다.";
    state.selectedRunId = null;
    triggerRender();
  }
}

export function goHome() {
  state.view = "home";
  state.mobSidebarOpen = false;
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  try {
    if (window.location.search.includes("ticket=")) {
      window.history.replaceState(null, "", "/");
    }
  } catch {
    // ignore history error
  }
  triggerRender();
}

export async function refreshAll(forceRender = false) {
  const seq = ++state.refreshSeq;
  const memCountNeeded = Math.min(200, Math.max(state.memoryFilter.limit, state.memories.length, state.memoryFilter.offset + state.memoryFilter.limit));
  const [ov, inboxRes, digestRes, botsRes, memRes] = await Promise.all([
    api("/api/overview"),
    api("/api/inbox"),
    api("/api/digest"),
    api("/api/bots"),
    fetchMemoriesFiltered({ limitOverride: memCountNeeded, offsetOverride: 0 }),
  ]);
  if (seq !== state.refreshSeq) return;

  state.bootError = null;
  state.authRequired = false;
  state.overview = ov;
  if (Array.isArray(ov?.topActiveRules)) {
    state.activeGmaRules = ov.topActiveRules;
  }
  state.inbox = inboxRes.items || [];
  state.inboxTotal = Number(inboxRes.total ?? state.inbox.length);
  state.digest = digestRes;
  state.botsData = botsRes;
  state.memories = memRes.memories || [];
  state.memoryTotal = Number(memRes.total ?? state.memories.length);
  state.memoryTruncated = Boolean(memRes.truncated) || state.memoryTotal > state.memories.length;
  if (state.memoryFilter.offset >= state.memories.length) {
    state.memoryFilter.offset = Math.max(0, state.memories.length - state.memoryFilter.limit);
  }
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

  if (state.selectedTicketId && !state.inbox.some((t) => t.id === state.selectedTicketId)) {
    const cached = state.selectedRunId ? state.runCache.get(state.selectedRunId) : null;
    const isDeepLinked =
      (state.deepLinkTicket && state.deepLinkTicket.id === state.selectedTicketId) || Boolean(state.deepLinkError);
    if (!cached && !isDeepLinked && !state.deepLinkTicketId) {
      state.selectedTicketId = state.inbox[0]?.id || null;
    }
  }

  if (state.deepLinkTicketId) {
    const targetId = state.deepLinkTicketId;
    state.deepLinkTicketId = null;
    await openTicketByDeepLink(targetId);
    return;
  }

  const extras = [];
  if (state.view === "workspace" && state.deepLinkTicket && state.deepLinkTicket.id === state.selectedTicketId) {
    extras.push(
      api(`/api/tickets/${encodeURIComponent(state.selectedTicketId)}`)
        .then((res) => {
          if (res?.ticket) state.deepLinkTicket = res.ticket;
        })
        .catch(() => {}),
    );
  }
  if (state.view === "workspace" && state.selectedRunId) {
    extras.push(fetchRunDetail(state.selectedRunId, false));
  }
  if (state.activeModal === "settings") {
    extras.push(loadSettingsExtras(false));
  }
  if (extras.length > 0) {
    await Promise.allSettled(extras);
    if (seq !== state.refreshSeq) return;
  }

  if (forceRender || !isUserEditingInApp()) {
    triggerRender();
  }
}

export async function loadSettingsExtras(forceRender = true) {
  await runSafe(async () => {
    const [docRes, gwRes, extRes, connRes] = await Promise.all([
      api("/api/doctor"),
      api("/api/gateway/status"),
      api("/api/external-bots"),
      api("/api/connectors"),
    ]);
    state.doctor = docRes;
    state.gatewayStatus = gwRes;
    state.externalBotsData = extRes;
    state.connectorsData = connRes;
    if (forceRender && !isUserEditingInApp()) triggerRender();
  }, "진단 조회 실패");
}

export function openModal(name, afterRender = null) {
  state.mobSidebarOpen = false;
  if (!state.activeModal) {
    const cur = document.activeElement;
    state.lastFocusedEl = cur ? { node: cur, id: cur.id || "" } : null;
  }
  state.activeModal = name;
  triggerRender();
  if (typeof afterRender === "function") {
    setTimeout(afterRender, 10);
  } else {
    setTimeout(() => {
      const dlg = document.querySelector("[role='dialog']");
      if (dlg && !dlg.contains(document.activeElement)) {
        const firstBtn = dlg.querySelector("input:not(:disabled), button:not(:disabled), [tabindex='0']");
        firstBtn?.focus();
      }
    }, 10);
  }
}

export function closeModal() {
  const prev = state.lastFocusedEl;
  state.lastFocusedEl = null;
  state.activeModal = null;
  triggerRender();
  if (prev) {
    const target = prev.node?.isConnected ? prev.node : prev.id ? document.getElementById(prev.id) : null;
    if (target && typeof target.focus === "function") target.focus();
  }
}

export function openSettingsModal(tab = "connections") {
  state.settingsTab = tab;
  state.mobSidebarOpen = false;
  openModal("settings");
  loadSettingsExtras(true);
}

export function openCmdkModal() {
  state.cmdkQuery = "";
  state.cmdkActiveIdx = 0;
  openModal("cmdk", () => document.getElementById("cmdkSearchInput")?.focus());
}

/**
 * Shared accessible modal wrapper providing backdrop dismissal and Tab focus trapping.
 */
export function renderModalShell({ ariaLabel, sizeClass = "modal-1col", children }) {
  return el(
    "div",
    {
      className: "backdrop",
      onClick: (e) => {
        if (e.target === e.currentTarget) closeModal();
      },
    },
    [
      el(
        "div",
        {
          className: sizeClass,
          role: "dialog",
          "aria-modal": "true",
          "aria-label": ariaLabel,
          onKeydown: (e) => {
            if (e.key !== "Tab") return;
            const focusables = [
              ...e.currentTarget.querySelectorAll(
                'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
              ),
            ].filter((node) => !node.hidden && node.offsetParent !== null);
            if (focusables.length === 0) return;
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            if (e.shiftKey && (document.activeElement === first || !e.currentTarget.contains(document.activeElement))) {
              e.preventDefault();
              last.focus();
            } else if (!e.shiftKey && (document.activeElement === last || !e.currentTarget.contains(document.activeElement))) {
              e.preventDefault();
              first.focus();
            }
          },
        },
        children,
      ),
    ],
  );
}

export function createSyncDirty(ticket, dirtyBadge, onDraftChange) {
  return () => {
    dirtyBadge.hidden = !isDraftModified(ticket);
    if (onDraftChange) onDraftChange();
  };
}

export async function openWorkspaceForTicket(ticket) {
  if (!ticket) return;
  state.view = "workspace";
  state.selectedTicketId = ticket.id;
  state.selectedRunId = ticket.runId;
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  state.mobSidebarOpen = false;
  state.mobWsTab = "canvas";
  triggerRender();
  await fetchRunDetail(ticket.runId, true);
}

export async function openWorkspaceForRun(runId) {
  if (!runId) return;
  state.view = "workspace";
  state.selectedRunId = runId;
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  const matchInbox = state.inbox.find((t) => t.runId === runId);
  state.selectedTicketId = matchInbox ? matchInbox.id : null;
  state.mobSidebarOpen = false;
  state.mobWsTab = matchInbox ? "canvas" : "chat";
  triggerRender();
  const detail = await fetchRunDetail(runId, false);
  if (state.view === "workspace" && state.selectedRunId === runId) {
    if (detail?.tickets?.length) {
      const activeTicket = detail.tickets.find((t) => t.status === "pending" || t.status === "countdown");
      if (activeTicket) state.selectedTicketId = activeTicket.id;
    }
    triggerRender();
  }
}

export function getDraftForTicket(ticket) {
  if (!state.editedDrafts.has(ticket.id)) {
    state.editedDrafts.set(ticket.id, structuredClone(ticket.effectivePayload || ticket.rawPayload || {}));
  }
  return state.editedDrafts.get(ticket.id);
}

export function isDraftModified(ticket) {
  const draft = getDraftForTicket(ticket);
  const base = ticket.rawPayload || {};
  return JSON.stringify(draft) !== JSON.stringify(base);
}

export function computeSuggestedPromotion(ticket, draft) {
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

export async function handleApproveTicket(ticket, delayMs = 5000) {
  await runSafe(async () => {
    const draft = getDraftForTicket(ticket);
    const modified = isDraftModified(ticket);
    const dynamicPromote = ticket.allowPromotion === false ? null : computeSuggestedPromotion(ticket, draft);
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
  }, "승인 오류");
}

export async function handleCancelCountdown(ticketId) {
  await runSafe(async () => {
    await api(`/api/tickets/${encodeURIComponent(ticketId)}/cancel-countdown`, { method: "POST", body: {} });
    showToast("실행 유예를 취소하고 결재 대기로 되돌렸습니다.");
    await refreshAll(true);
  }, "취소 오류");
}

export async function handleRejectTicket(ticketId) {
  await runSafe(async () => {
    const reason = String(state.rejectReasonMap.get(ticketId) || "").trim();
    const res = await api(`/api/tickets/${encodeURIComponent(ticketId)}/reject`, {
      method: "POST",
      body: { reason },
    });
    state.rejectOpenMap.delete(ticketId);
    state.rejectReasonMap.delete(ticketId);
    state.editedDrafts.delete(ticketId);
    showToast(
      res?.memory
        ? "요청을 거절하고 GMA 반례 기억으로 저장했습니다."
        : "요청을 거절했습니다. (반례 기억 저장 건너뜀)",
    );
    await refreshAll(true);
  }, "거절 오류");
}

export async function handleKillAll() {
  await runSafe(async () => {
    const res = await api("/api/kill-all", { method: "POST", body: {} });
    state.killReleaseConfirm = false;
    showToast(`비상 정지 완료: 봇 ${res.killedBots || 0}개 즉시 중단`);
    await refreshAll(true);
  }, "비상 정지 오류");
}

export async function handleReviveAll() {
  await runSafe(async () => {
    const res = await api("/api/revive-all", { method: "POST", body: {} });
    state.killReleaseConfirm = false;
    showToast(`정지 해제 완료: ${res.revivedBots || 0}개 봇 중 기존 활성 ${res.reenabledBots || 0}개 복원`);
    await refreshAll(true);
  }, "정지 해제 오류");
}

export async function handleSubmitCommand({ instruction, botId, dryRun, sourceDigestId = null }) {
  const clean = String(instruction || "").trim();
  if (!clean) {
    showToast("요청 내용을 입력해 주세요.");
    return;
  }
  const effectiveDigestId = sourceDigestId || state.homePromptDigestId || undefined;
  state.submittingCommand = true;
  triggerRender();
  try {
    const res = await api("/api/command", {
      method: "POST",
      body: {
        instruction: clean,
        botId: botId || state.homeBotId || undefined,
        dryRun: Boolean(dryRun),
        ...(effectiveDigestId ? { sourceDigestId: effectiveDigestId } : {}),
      },
    });
    state.homePrompt = "";
    state.homePromptDigestId = null;
    state.followUpText = "";
    if (dryRun && res.run?.previewActions) {
      state.lastDryRunResult = { botId: res.run.botId, run: res.run };
      showToast("Dry-Run 시뮬레이션 완료");
      await refreshAll(false);
      openModal("dryrun");
      return;
    }
    showToast("작업 요청을 처리했습니다.");
    await refreshAll(false);
    if (res.run?.id) {
      await openWorkspaceForRun(res.run.id);
    } else {
      triggerRender();
    }
  } catch (err) {
    showToast(`작업 실행 오류: ${err.message}`);
  } finally {
    state.submittingCommand = false;
    triggerRender();
  }
}
