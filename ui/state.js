// Shared client state, Zero-XSS API helpers, storage migration, and modal shell for MyBee.
import { el } from "/icons.js";

export const LEVELS = ["L0", "L1", "L2", "L3"];
export const EXT_HUB_TOOL_NAMES = [
  "hub_status",
  "hub_recall_principles",
  "hub_propose_action",
  "hub_add_briefing",
  "hub_propose_memory",
];
export const DEFAULT_EXT_CAPABILITIES = [
  "mail.send",
  "calendar.propose_event",
  "browser.paseo_handoff",
  "handoff.app_action",
];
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
  logoutWarning: null,
  pendingLogoutRetryAuth: "",
  pendingLogoutRetryToken: "",
  loginUser: "admin",
  loginMode: "password", // password | token
  rememberLogin: true,
  bootError: null,
  theme: storedTheme === "dark" ? "dark" : "light",
  sidebarRail: storedRail === "1",
  mobSidebarOpen: false,
  mobWsTab: "chat", // chat | canvas

  overview: null,
  inbox: [],
  inboxTotal: 0,
  inboxLimit: 50,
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
  editingMemoryDraft: { text: "", condition: "", kind: "rule", adoptingCandidate: false },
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

  newExtBotDraft: {
    id: "",
    name: "",
    label: "",
    allowedScopes: "",
    includeGlobal: false,
    dailyProposalCap: 10,
    allowedCapabilities: null,
    allowedTools: null,
  },
  editingExtBotId: null,
  editingExtBotDraft: null,
  lastMintedExtToken: null,

  editedDrafts: new Map(), // ticketId -> { draft, version }
  resetRequested: new Set(), // ticketIds explicitly restored to rawPayload via UI button
  mailTabs: new Map(), // ticketId -> 'safety' | 'edit'
  promoteChecked: new Map(), // ticketId -> boolean
  approveNoteMap: new Map(), // ticketId -> string
  rejectOpenMap: new Map(), // ticketId -> boolean
  rejectReasonMap: new Map(), // ticketId -> string
  leaseHours: LEASE_OPTIONS.some((o) => o.hours === storedLease) ? storedLease : 3,

  killReleaseConfirm: false,
  confirmAction: null,
  busyActions: new Set(),
  pendingRender: false,
  authGen: 0,
  activeLoginToken: null,
  authAbortControllers: new Set(),
  activeModal: null, // null | 'briefing' | 'settings' | 'cmdk' | 'dryrun' | 'undo-learned' | 'confirm'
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
  navSeq: 0,
  refreshSeq: 0,
  inboxSeq: 0,
  memoryReloadSeq: 0,
  memoryFetchSeq: 0,
  memoryAppliedSeq: 0,
  memoryDesiredCount: 50,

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
  syncGraceBar: () => {},
};

export function setHooks(hooks = {}) {
  Object.assign(_hooks, hooks);
}

export function triggerRender() {
  _hooks.render();
}

export async function withBusy(key, fn) {
  if (!key) return fn();
  if (state.busyActions.has(key)) return;
  state.busyActions.add(key);
  triggerRender();
  try {
    return await fn();
  } finally {
    state.busyActions.delete(key);
    triggerRender();
  }
}

export function openConfirmModal({ title, message, confirmLabel = "확인", danger = true, restoreParent = true, onConfirm }) {
  const returnModal = restoreParent && state.activeModal && state.activeModal !== "confirm" ? state.activeModal : null;
  state.confirmAction = { title, message, confirmLabel, danger, returnModal, onConfirm };
  openModal("confirm");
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

export function syncGraceBarHook() {
  _hooks.syncGraceBar();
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
  state.authGen += 1;
  state.navSeq += 1;
  state.refreshSeq += 1;
  state.inboxSeq += 1;
  state.memoryReloadSeq += 1;
  state.memoryFetchSeq += 1;
  state.memoryAppliedSeq = state.memoryFetchSeq;
  state.activeLoginToken = null;
  state.logoutWarning = null;
  state.pendingLogoutRetryAuth = "";
  state.pendingLogoutRetryToken = "";
  latestRunDetailSeq.clear();
  state.memoryDesiredCount = 50;
  for (const ctrl of [...state.authAbortControllers]) {
    try {
      ctrl.abort();
    } catch {
      // ignore abort error
    }
  }
  state.authAbortControllers.clear();
  stopSseHook();
  try {
    sessionStorage.removeItem(KEYS.SESSION);
    sessionStorage.removeItem("ak_session");
  } catch {
    // ignore
  }
  state.authHeader = "";
  state.authRequired = true;
  state.overview = null;
  state.inboxTotal = 0;
  state.inboxLimit = 50;
  state.digest = { digests: [], todayDigests: [], activity: [], runs: [], filteredSummary: { today: {}, byBot: [] }, undoStats: { available: 0, reverted: 0 } };
  state.botsData = { bots: [], capabilities: [], policyRules: [] };
  state.doctor = null;
  state.gatewayStatus = null;
  state.lastMintedExtToken = null;
  state.inbox = [];
  state.memories = [];
  state.memoryTotal = 0;
  state.memoryTruncated = false;
  state.memoryFilter = { query: "", scope: "", state: "active", mode: "list", offset: 0, limit: 50 };
  state.memoryConflicts = [];
  state.memoryCounts = { total: 0, active: 0, candidate: 0, conflict: 0 };
  state.activeGmaRules = [];
  state.lastAutoLearned = null;
  state.runCache.clear();
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  state.externalBotsData = {
    bots: [],
    extHub: { enabled: false, host: "127.0.0.1", port: 0, publicUrl: "", allowedHosts: [] },
    permittedCapabilities: [],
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
  state.connectorsData = null;
  state.activeModal = null;
  state.lastFocusedEl = null;
  state.mobSidebarOpen = false;
  state.homePromptDigestId = null;
  state.editingExtBotId = null;
  state.editingExtBotDraft = null;
  state.editingMemoryId = null;
  state.editingMemoryDraft = { text: "", condition: "", kind: "rule", adoptingCandidate: false };
  state.homePrompt = "";
  state.followUpText = "";
  state.newMemText = "";
  state.newMemScope = "global";
  state.newMemKind = "rule";
  state.lastDryRunResult = null;
  state.editedDrafts.clear();
  state.resetRequested.clear();
  state.promoteChecked.clear();
  state.approveNoteMap.clear();
  state.rejectOpenMap.clear();
  state.rejectReasonMap.clear();
  state.mailTabs.clear();
  state.confirmAction = null;
  state.busyActions.clear();
}

export async function handleLogout(overrideAuth = null, overrideRetryToken = null) {
  const wasWarning = Boolean(state.logoutWarning);
  const authHeaderSnapshot =
    typeof overrideAuth === "string" && overrideAuth
      ? overrideAuth
      : state.pendingLogoutRetryAuth || state.authHeader || "";
  const retryTokenSnapshot =
    typeof overrideRetryToken === "string" && overrideRetryToken
      ? overrideRetryToken
      : state.pendingLogoutRetryToken || "";
  clearSessionAuth();
  const logoutGen = state.authGen;
  triggerRender();
  try {
    const resp = await fetch("/api/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        ...(authHeaderSnapshot ? { Authorization: authHeaderSnapshot } : {}),
        "Content-Type": "application/json",
      },
      body: JSON.stringify(retryTokenSnapshot ? { logoutRetryToken: retryTokenSnapshot } : {}),
    });
    if (logoutGen !== state.authGen) return false;
    if (!resp.ok && resp.status !== 401) {
      const errJson = await resp.json().catch(() => ({}));
      if (logoutGen !== state.authGen) return false;
      state.pendingLogoutRetryAuth = authHeaderSnapshot;
      state.pendingLogoutRetryToken = errJson.logoutRetryToken || retryTokenSnapshot;
      state.logoutWarning = `서버 세션 만료에 실패했습니다 (${errJson.error || `HTTP ${resp.status}`}). 공용 기기라면 브라우저를 닫거나 다시 시도해 주세요.`;
      triggerRender();
      return false;
    }
    state.logoutWarning = null;
    state.pendingLogoutRetryAuth = "";
    state.pendingLogoutRetryToken = "";
    if (wasWarning) {
      showToast("서버 세션까지 안전하게 만료했습니다.");
      triggerRender();
    }
    return true;
  } catch (err) {
    if (logoutGen !== state.authGen) return false;
    state.pendingLogoutRetryAuth = authHeaderSnapshot;
    state.pendingLogoutRetryToken = retryTokenSnapshot;
    state.logoutWarning = `서버 로그아웃 요청을 전달하지 못했습니다 (${err?.message || "네트워크 오류"}). 다시 시도해 주세요.`;
    triggerRender();
    return false;
  }
}

export async function api(url, opts = {}) {
  const reqGen = state.authGen;
  const ctrl = new AbortController();
  state.authAbortControllers.add(ctrl);
  let abortListener = null;
  if (opts.signal) {
    if (opts.signal.aborted) ctrl.abort();
    else {
      abortListener = () => ctrl.abort();
      opts.signal.addEventListener("abort", abortListener, { once: true });
    }
  }
  const headers = { ...(opts.headers || {}) };
  if (state.authHeader) headers.Authorization = state.authHeader;
  let fetchOpts = { credentials: "same-origin", ...opts, signal: ctrl.signal, headers };
  if (opts.body !== undefined && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json";
    fetchOpts = { credentials: "same-origin", ...opts, signal: ctrl.signal, headers, body: JSON.stringify(opts.body) };
  }
  try {
    const resp = await fetch(url, fetchOpts);
    if (reqGen !== state.authGen) {
      const err = new Error("세션이 종료되어 요청이 취소되었습니다.");
      err.abortedByAuth = true;
      throw err;
    }
    if (resp.status === 401) {
      clearSessionAuth();
      triggerRender();
      throw new Error("운영실 인증이 필요합니다.");
    }
    const data = await resp.json().catch(() => ({}));
    if (reqGen !== state.authGen) {
      const err = new Error("세션이 종료되어 요청이 취소되었습니다.");
      err.abortedByAuth = true;
      throw err;
    }
    if (!resp.ok) {
      const err = new Error(data.error || `HTTP ${resp.status}`);
      err.status = resp.status;
      throw err;
    }
    return data;
  } catch (err) {
    if (reqGen !== state.authGen && (err?.name === "AbortError" || err?.abortedByAuth)) {
      const abortedErr = new Error("세션이 종료되어 요청이 취소되었습니다.");
      abortedErr.abortedByAuth = true;
      throw abortedErr;
    }
    throw err;
  } finally {
    state.authAbortControllers.delete(ctrl);
    if (opts.signal && abortListener) {
      try {
        opts.signal.removeEventListener("abort", abortListener);
      } catch {
        // ignore listener cleanup error
      }
    }
  }
}

export async function runSafe(fn, errPrefix = "") {
  try {
    await fn();
  } catch (err) {
    if (err?.abortedByAuth) return;
    const msg = err?.message || String(err);
    showToast(errPrefix ? `${errPrefix}: ${msg}` : msg);
  }
}

export function makeDirectAuthHeader(user, secret, mode = state.loginMode || "password") {
  const effUser = user || "admin";
  if (mode === "token" || !user || (!secret.includes(":") && (secret.startsWith("ak_") || secret.startsWith("mybee_")))) {
    return `Bearer ${secret}`;
  }
  const bytes = new TextEncoder().encode(`${effUser}:${secret}`);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

export async function fetchMemoriesFiltered({ limitOverride = null, offsetOverride = null, filterOverride = null } = {}) {
  const f = filterOverride || state.memoryFilter;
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

export async function reloadMemories({ append = false, nextOffset = null } = {}) {
  const seq = ++state.memoryReloadSeq;
  const fetchSeq = ++state.memoryFetchSeq;
  const gen = state.authGen;
  const f = state.memoryFilter;
  const targetOffset = nextOffset !== null ? nextOffset : f.offset;
  state.memoryDesiredCount = append ? Math.max(state.memoryDesiredCount || 50, targetOffset + f.limit) : f.limit;
  await runSafe(async () => {
    const reqState = f.state;
    const reqMode = f.mode;
    const reqQuery = f.query;
    const reqScope = f.scope;
    const memRes = await fetchMemoriesFiltered({ offsetOverride: targetOffset, filterOverride: { state: reqState, mode: reqMode, query: reqQuery, scope: reqScope, limit: f.limit, offset: targetOffset } });
    if (gen !== state.authGen || state.authRequired) return;
    if (seq !== state.memoryReloadSeq || fetchSeq < state.memoryAppliedSeq) return;
    if (f.state !== reqState || f.mode !== reqMode || f.query !== reqQuery || f.scope !== reqScope) return;
    state.memoryAppliedSeq = fetchSeq;
    if (nextOffset !== null) f.offset = nextOffset;
    const incoming = memRes.memories || [];
    if (append) {
      const seen = new Set(state.memories.map((m) => m.id));
      state.memories = [...state.memories, ...incoming.filter((m) => !seen.has(m.id))];
      state.memoryDesiredCount = Math.max(state.memoryDesiredCount || 50, state.memories.length);
    } else {
      state.memories = incoming;
    }
    state.memoryTotal = Number(memRes.total ?? state.memories.length);
    state.memoryTruncated = Boolean(memRes.truncated) || state.memories.length < state.memoryTotal;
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

export function navigateTo(view) {
  state.navSeq += 1;
  state.view = view;
  state.mobSidebarOpen = false;
  if (view !== "workspace") {
    state.deepLinkTicket = null;
    state.deepLinkError = null;
  }
  triggerRender();
  return state.navSeq;
}

let runDetailSeqCounter = 0;
const latestRunDetailSeq = new Map();

export async function fetchRunDetail(runId, forceRender = false, expectedNavSeq = null) {
  if (!runId) return null;
  const gen = state.authGen;
  const reqSeq = ++runDetailSeqCounter;
  latestRunDetailSeq.set(runId, reqSeq);
  try {
    const res = await api(`/api/runs/${encodeURIComponent(runId)}`);
    if (gen !== state.authGen || state.authRequired) return null;
    if (expectedNavSeq !== null && expectedNavSeq !== state.navSeq) return null;
    if (latestRunDetailSeq.get(runId) !== reqSeq) return null;
    state.runCache.set(runId, { run: res.run, tickets: res.tickets || [] });
    if (forceRender) triggerRender();
    return res;
  } catch {
    return null;
  }
}

export async function openTicketByDeepLink(ticketId) {
  if (!ticketId) return;
  const gen = state.authGen;
  const navSeq = ++state.navSeq;
  state.view = "workspace";
  state.selectedTicketId = ticketId;
  state.mobSidebarOpen = false;
  state.mobWsTab = "canvas";
  try {
    const res = await api(`/api/tickets/${encodeURIComponent(ticketId)}`);
    if (gen !== state.authGen || state.authRequired || navSeq !== state.navSeq) return;
    state.deepLinkTicket = res.ticket || null;
    state.deepLinkError = null;
    state.selectedRunId = res.ticket?.runId || null;
    triggerRender();
    if (res.ticket?.runId) {
      await fetchRunDetail(res.ticket.runId, true, navSeq);
    }
  } catch (err) {
    if (gen !== state.authGen || err?.abortedByAuth || navSeq !== state.navSeq) return;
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
  state.navSeq += 1;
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
  const navSeqSnap = state.navSeq;
  const memSeq = state.memoryReloadSeq;
  const memFetchSeq = ++state.memoryFetchSeq;
  const inboxSeqSnap = state.inboxSeq;
  const gen = state.authGen;
  const memFilterSnap = {
    state: state.memoryFilter.state,
    mode: state.memoryFilter.mode,
    query: state.memoryFilter.query,
    scope: state.memoryFilter.scope,
    limit: state.memoryFilter.limit,
    offset: state.memoryFilter.offset,
  };
  const memCountNeeded = Math.max(
    state.memoryFilter.limit,
    state.memoryDesiredCount || 50,
    state.memories.length,
    state.memoryFilter.offset + state.memoryFilter.limit,
  );
  const fetchInboxUpToLimit = async (targetLimit) => {
    const clampedTotal = Math.max(50, Number(targetLimit) || 50);
    const items = [];
    const seen = new Set();
    let total = 0;
    for (let off = 0; off < clampedTotal; off += 200) {
      const pageLim = Math.min(200, clampedTotal - off);
      const res = await api(`/api/inbox?limit=${encodeURIComponent(pageLim)}&offset=${encodeURIComponent(off)}`);
      const batch = res.items || [];
      total = Number(res.total ?? batch.length);
      for (const item of batch) {
        if (!item?.id || seen.has(item.id)) continue;
        seen.add(item.id);
        items.push(item);
      }
      if (batch.length < pageLim || items.length >= total) break;
    }
    return { items, total };
  };
  const fetchMemoriesUpToLimit = async (targetLimit) => {
    const useRecall = Boolean(memFilterSnap.query.trim()) && memFilterSnap.mode === "recall" && (memFilterSnap.state === "active" || memFilterSnap.state === "");
    if (useRecall) {
      return fetchMemoriesFiltered({
        limitOverride: Math.min(50, Math.max(1, targetLimit)),
        offsetOverride: 0,
        filterOverride: memFilterSnap,
      });
    }
    const items = [];
    const seen = new Set();
    let lastMeta = null;
    for (let off = 0; off < targetLimit; off += 200) {
      const pageLim = Math.min(200, targetLimit - off);
      const res = await fetchMemoriesFiltered({
        limitOverride: pageLim,
        offsetOverride: off,
        filterOverride: memFilterSnap,
      });
      lastMeta = res;
      const batch = res.memories || [];
      for (const m of batch) {
        if (!seen.has(m.id)) {
          seen.add(m.id);
          items.push(m);
        }
      }
      const total = Number(res.total ?? items.length);
      if (batch.length < pageLim || items.length >= total) break;
    }
    return {
      ...(lastMeta || {}),
      memories: items,
      truncated: Boolean(lastMeta?.truncated) || items.length < Number(lastMeta?.total ?? items.length),
    };
  };
  const [ov, inboxRes, digestRes, botsRes, memRes, extRes] = await Promise.all([
    api("/api/overview"),
    fetchInboxUpToLimit(state.inboxLimit),
    api("/api/digest"),
    api("/api/bots"),
    fetchMemoriesUpToLimit(memCountNeeded),
    api("/api/external-bots").catch(() => null),
  ]);
  if (gen !== state.authGen || state.authRequired || seq !== state.refreshSeq) return;

  const deepLinkSnapId = state.deepLinkTicket?.id || null;
  const runIdSnap = state.selectedRunId || null;
  let nextDeepTicketUpdate = null;
  let nextRunDetailUpdate = null;
  let nextSettingsExtrasUpdate = null;

  const extras = [];
  if (state.view === "workspace" && deepLinkSnapId && deepLinkSnapId === state.selectedTicketId) {
    extras.push(
      api(`/api/tickets/${encodeURIComponent(deepLinkSnapId)}`)
        .then((res) => {
          if (res?.ticket) nextDeepTicketUpdate = res.ticket;
        })
        .catch(() => {}),
    );
  }
  let refreshRunDetailSeq = null;
  if (state.view === "workspace" && runIdSnap) {
    refreshRunDetailSeq = ++runDetailSeqCounter;
    latestRunDetailSeq.set(runIdSnap, refreshRunDetailSeq);
    extras.push(
      api(`/api/runs/${encodeURIComponent(runIdSnap)}`)
        .then((res) => {
          if (res?.run) nextRunDetailUpdate = { runId: runIdSnap, run: res.run, tickets: res.tickets || [] };
        })
        .catch(() => {}),
    );
  }
  if (state.activeModal === "settings") {
    extras.push(
      fetchSettingsExtrasData()
        .then((res) => {
          nextSettingsExtrasUpdate = res;
        })
        .catch(() => {}),
    );
  }
  if (extras.length > 0) {
    await Promise.allSettled(extras);
    if (gen !== state.authGen || state.authRequired || seq !== state.refreshSeq) return;
  }

  state.bootError = null;
  state.authRequired = false;
  state.overview = ov;
  if (extRes) state.externalBotsData = extRes;
  if (Array.isArray(ov?.topActiveRules)) {
    state.activeGmaRules = ov.topActiveRules;
  }
  let needInboxResync = false;
  if (state.inboxSeq === inboxSeqSnap) {
    state.inbox = inboxRes.items || [];
    state.inboxTotal = Number(inboxRes.total ?? state.inbox.length);
  } else {
    if (inboxRes.total !== undefined) state.inboxTotal = Number(inboxRes.total);
    needInboxResync = true;
  }
  state.digest = digestRes;
  state.botsData = botsRes;
  const curF = state.memoryFilter;
  if (
    memSeq === state.memoryReloadSeq &&
    memFetchSeq >= state.memoryAppliedSeq &&
    curF.state === memFilterSnap.state &&
    curF.mode === memFilterSnap.mode &&
    curF.query === memFilterSnap.query &&
    curF.scope === memFilterSnap.scope
  ) {
    state.memoryAppliedSeq = memFetchSeq;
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
  }

  const bots = state.botsData.bots || [];
  if (!state.homeBotId || !bots.some((b) => b.id === state.homeBotId)) {
    state.homeBotId = (bots.find((b) => b.enabled && !b.killed) || bots[0])?.id || "";
  }

  if (!state.overview?.globalKilled) {
    state.killReleaseConfirm = false;
  }

  if (
    state.navSeq === navSeqSnap &&
    state.view === "workspace" &&
    nextDeepTicketUpdate &&
    state.deepLinkTicket?.id === deepLinkSnapId
  ) {
    state.deepLinkTicket = nextDeepTicketUpdate;
  }
  if (
    state.navSeq === navSeqSnap &&
    nextRunDetailUpdate &&
    latestRunDetailSeq.get(nextRunDetailUpdate.runId) === refreshRunDetailSeq
  ) {
    state.runCache.set(nextRunDetailUpdate.runId, { run: nextRunDetailUpdate.run, tickets: nextRunDetailUpdate.tickets });
  }
  const expiredCountdownProbes = [];
  if (!needInboxResync) {
    const inboxComplete = state.inbox.length >= state.inboxTotal;
    const activeById = new Map((state.inbox || []).map((t) => [t.id, t]));
    const expiredCutoffMs = Date.now() - 1000;
    const isExpiredCountdown = (t) => {
      if (!t || t.status !== "countdown") return false;
      const ms = t.countdownUntil ? Date.parse(t.countdownUntil) : Number.NaN;
      return Number.isFinite(ms) && ms <= expiredCutoffMs;
    };
    const seenProbeIds = new Set();
    if (state.deepLinkTicket?.id) {
      const liveDeep = activeById.get(state.deepLinkTicket.id);
      if (liveDeep && Number(liveDeep.version || 0) >= Number(state.deepLinkTicket.version || 0)) {
        state.deepLinkTicket = liveDeep;
      } else if (
        inboxComplete &&
        nextDeepTicketUpdate?.id !== state.deepLinkTicket.id &&
        ["pending", "countdown", "executing"].includes(state.deepLinkTicket.status)
      ) {
        state.deepLinkTicket = null;
      } else if (
        !inboxComplete &&
        !liveDeep &&
        nextDeepTicketUpdate?.id !== state.deepLinkTicket.id &&
        isExpiredCountdown(state.deepLinkTicket) &&
        !seenProbeIds.has(state.deepLinkTicket.id)
      ) {
        seenProbeIds.add(state.deepLinkTicket.id);
        expiredCountdownProbes.push({ id: state.deepLinkTicket.id, version: Number(state.deepLinkTicket.version || 0) });
      }
    }
    const refreshedRunId = nextRunDetailUpdate?.runId || null;
    for (const [cachedRunId, cached] of [...state.runCache.entries()]) {
      if (!Array.isArray(cached?.tickets)) continue;
      let dropStaleRun = false;
      const nextTickets = cached.tickets.map((t) => {
        const live = t?.id ? activeById.get(t.id) : null;
        if (live && Number(live.version || 0) >= Number(t.version || 0)) return live;
        if (
          inboxComplete &&
          cachedRunId !== refreshedRunId &&
          t &&
          ["pending", "countdown", "executing"].includes(t.status)
        ) {
          dropStaleRun = true;
        } else if (
          !inboxComplete &&
          !live &&
          cachedRunId !== refreshedRunId &&
          isExpiredCountdown(t) &&
          expiredCountdownProbes.length < 10 &&
          !seenProbeIds.has(t.id)
        ) {
          seenProbeIds.add(t.id);
          expiredCountdownProbes.push({ id: t.id, version: Number(t.version || 0) });
        }
        return t;
      });
      if (dropStaleRun) {
        state.runCache.delete(cachedRunId);
      } else {
        cached.tickets = nextTickets;
      }
    }
  }
  if (expiredCountdownProbes.length > 0 && gen === state.authGen && !state.authRequired) {
    const probeResults = await Promise.all(
      expiredCountdownProbes.map(async (item) => {
        try {
          const r = await api(`/api/tickets/${encodeURIComponent(item.id)}`);
          return { id: item.id, ticket: r?.ticket || null, missing: false };
        } catch (err) {
          return { id: item.id, ticket: null, missing: err?.status === 404 || err?.statusCode === 404 };
        }
      }),
    );
    if (gen !== state.authGen || state.authRequired) return;
    const probedById = new Map(probeResults.map((pr) => [pr.id, pr]));
    if (state.deepLinkTicket?.id && probedById.has(state.deepLinkTicket.id)) {
      const pr = probedById.get(state.deepLinkTicket.id);
      if (pr.missing) {
        state.deepLinkTicket = null;
      } else if (pr.ticket && Number(pr.ticket.version || 0) >= Number(state.deepLinkTicket.version || 0)) {
        state.deepLinkTicket = pr.ticket;
      }
    }
    for (const [cachedRunId, cached] of [...state.runCache.entries()]) {
      if (!Array.isArray(cached?.tickets)) continue;
      let dropRun = false;
      const updated = cached.tickets.map((t) => {
        const pr = t?.id ? probedById.get(t.id) : null;
        if (!pr) return t;
        if (pr.missing) {
          dropRun = true;
          return t;
        }
        if (pr.ticket && Number(pr.ticket.version || 0) >= Number(t.version || 0)) {
          return pr.ticket;
        }
        return t;
      });
      if (dropRun) {
        state.runCache.delete(cachedRunId);
      } else {
        cached.tickets = updated;
      }
    }
  }
  if (nextSettingsExtrasUpdate && state.activeModal === "settings") {
    state.doctor = nextSettingsExtrasUpdate.docRes;
    state.gatewayStatus = nextSettingsExtrasUpdate.gwRes;
    state.externalBotsData = nextSettingsExtrasUpdate.extRes;
    state.connectorsData = nextSettingsExtrasUpdate.connRes;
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
    syncGraceBarHook();
    await openTicketByDeepLink(targetId);
    if (needInboxResync && gen === state.authGen && !state.authRequired) {
      queueMicrotask(() => refreshAll(false).catch(() => {}));
    }
    return;
  }

  if (forceRender || !isUserEditingInApp()) {
    state.pendingRender = false;
    triggerRender();
  } else {
    state.pendingRender = true;
    syncGraceBarHook();
  }
  if (needInboxResync && gen === state.authGen && !state.authRequired) {
    queueMicrotask(() => refreshAll(false).catch(() => {}));
  }
}

export async function loadMoreInbox() {
  const gen = state.authGen;
  await withBusy("inbox-more", async () => {
    await runSafe(async () => {
      const startRefreshSeq = state.refreshSeq;
      const myInboxSeq = ++state.inboxSeq;
      const nextOffset = state.inbox.length;
      state.inboxLimit = Math.max(state.inboxLimit, nextOffset + 50);
      const res = await api(`/api/inbox?limit=50&offset=${encodeURIComponent(nextOffset)}`);
      if (gen !== state.authGen || state.authRequired) return;
      if (myInboxSeq !== state.inboxSeq || startRefreshSeq !== state.refreshSeq) {
        if (myInboxSeq === state.inboxSeq) {
          queueMicrotask(() => refreshAll(false).catch(() => {}));
        }
        return;
      }
      const seen = new Set(state.inbox.map((t) => t.id));
      for (const item of res.items || []) {
        if (!seen.has(item.id)) {
          seen.add(item.id);
          state.inbox.push(item);
        }
      }
      state.inboxLimit = Math.max(state.inboxLimit, state.inbox.length);
      if (res.total !== undefined) state.inboxTotal = Number(res.total);
      triggerRender();
    }, "결재 목록 오류");
  });
}

async function fetchSettingsExtrasData() {
  const [docRes, gwRes, extRes, connRes] = await Promise.all([
    api("/api/doctor"),
    api("/api/gateway/status"),
    api("/api/external-bots"),
    api("/api/connectors"),
  ]);
  return { docRes, gwRes, extRes, connRes };
}

export async function loadSettingsExtras(forceRender = true) {
  const gen = state.authGen;
  await runSafe(async () => {
    const { docRes, gwRes, extRes, connRes } = await fetchSettingsExtrasData();
    if (gen !== state.authGen || state.authRequired) return;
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

export function closeModal(opts = {}) {
  if (!opts?.force && state.activeModal === "confirm" && state.busyActions.has("confirm-modal")) {
    return;
  }
  const prevModal = state.activeModal;
  const returnModal = prevModal === "confirm" ? state.confirmAction?.returnModal || null : null;
  if (prevModal === "confirm") {
    state.confirmAction = null;
  }
  if (returnModal) {
    openModal(returnModal);
    return;
  }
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
    const entry = state.editedDrafts.get(ticket.id);
    if (entry) entry.userEdited = true;
    const mod = isDraftModified(ticket);
    dirtyBadge.hidden = !mod;
    if (onDraftChange) onDraftChange();
  };
}

export function restoreTicketDraft(ticket) {
  if (!ticket) return;
  state.editedDrafts.set(ticket.id, {
    draft: structuredClone(ticket.rawPayload || {}),
    version: ticket.version || 1,
    userEdited: false,
    baseIsRaw: true,
  });
  state.resetRequested.add(ticket.id);
  state.promoteChecked.set(ticket.id, false);
}

export async function openWorkspaceForTicket(ticket) {
  if (!ticket) return;
  const navSeq = ++state.navSeq;
  state.view = "workspace";
  state.selectedTicketId = ticket.id;
  state.selectedRunId = ticket.runId;
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  state.mobSidebarOpen = false;
  state.mobWsTab = "canvas";
  triggerRender();
  await fetchRunDetail(ticket.runId, true, navSeq);
}

export async function openWorkspaceForRun(runId) {
  if (!runId) return;
  const gen = state.authGen;
  const navSeq = ++state.navSeq;
  state.view = "workspace";
  state.selectedRunId = runId;
  state.deepLinkTicket = null;
  state.deepLinkError = null;
  const matchInbox = state.inbox.find((t) => t.runId === runId);
  state.selectedTicketId = matchInbox ? matchInbox.id : null;
  state.mobSidebarOpen = false;
  state.mobWsTab = matchInbox ? "canvas" : "chat";
  triggerRender();
  const detail = await fetchRunDetail(runId, false, navSeq);
  if (gen !== state.authGen || state.authRequired || navSeq !== state.navSeq) return;
  if (state.view === "workspace" && state.selectedRunId === runId) {
    if (detail?.tickets?.length) {
      const activeTicket = detail.tickets.find((t) => t.status === "pending" || t.status === "countdown");
      if (activeTicket) state.selectedTicketId = activeTicket.id;
    }
    triggerRender();
  }
}

export function getDraftForTicket(ticket) {
  const ver = ticket.version || 1;
  const entry = state.editedDrafts.get(ticket.id);
  if (!entry || entry.version !== ver) {
    state.editedDrafts.set(ticket.id, {
      draft: structuredClone(ticket.effectivePayload || ticket.rawPayload || {}),
      version: ver,
      userEdited: false,
      baseIsRaw: false,
    });
    if (entry && entry.version !== ver) {
      state.resetRequested.delete(ticket.id);
    }
  }
  return state.editedDrafts.get(ticket.id).draft;
}

export function isDraftModified(ticket) {
  const draft = getDraftForTicket(ticket);
  const entry = state.editedDrafts.get(ticket.id);
  const base = ticket.rawPayload || {};
  if (JSON.stringify(draft) !== JSON.stringify(base)) return true;
  if (entry?.baseIsRaw || state.resetRequested.has(ticket.id)) return false;
  return Array.isArray(ticket.maskedEditedFields) && ticket.maskedEditedFields.length > 0;
}

const UI_REDACTED_RE = /\[REDACTED(?:_[A-Z0-9]+)*\]/i;

export function computeSuggestedPromotion(ticket, draft) {
  if (!ticket || !draft || typeof draft !== "object") return null;
  let cond = null;
  if (ticket.capability === "mail.send") {
    const rawTo = String(draft.to || "").trim().toLowerCase();
    const m = rawTo.match(/^[^\s@<>]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/);
    cond = m ? { toDomain: m[1] } : null;
  } else if (ticket.capability === "files.move") {
    const rawP = String(draft.toPath || "").trim().replace(/^\/+|\/+$/g, "");
    const idx = rawP.lastIndexOf("/");
    cond = idx > 0 ? { toPrefix: rawP.slice(0, idx) } : null;
  } else if (ticket.capability.startsWith("files.") && ticket.capability !== "files.delete") {
    const rawP = String(draft.path || draft.toPath || "").trim().replace(/^\/+|\/+$/g, "");
    const idx = rawP.lastIndexOf("/");
    cond = idx > 0 ? { pathPrefix: rawP.slice(0, idx) } : null;
  } else if (ticket.capability === "system.restart_service") {
    const svc = String(draft.service || "").trim();
    cond = /^[a-z0-9][a-z0-9._-]{1,80}$/.test(svc) ? { kind: svc } : null;
  }
  if (!cond) return null;
  for (const val of Object.values(cond)) {
    if (typeof val === "string" && UI_REDACTED_RE.test(val)) return null;
  }
  return cond;
}

export function computeDraftPatch(ticket, draft, opts = {}) {
  const entry = ticket?.id ? state.editedDrafts.get(ticket.id) : null;
  const useRawBase =
    opts.useRawBase === true ||
    Boolean(entry?.baseIsRaw) ||
    Boolean(ticket?.id && state.resetRequested.has(ticket.id));
  const baseShown = useRawBase ? (ticket?.rawPayload || {}) : (ticket?.effectivePayload || ticket?.rawPayload || {});
  const patch = {};
  const keys = new Set([...Object.keys(baseShown), ...Object.keys(draft || {})]);
  for (const k of keys) {
    if (JSON.stringify(draft?.[k]) !== JSON.stringify(baseShown[k])) {
      patch[k] = draft?.[k];
    }
  }
  return patch;
}

export function patchTicketInCaches(updatedTicket) {
  if (!updatedTicket?.id) return;
  const idx = state.inbox.findIndex((t) => t.id === updatedTicket.id);
  if (idx !== -1) state.inbox[idx] = updatedTicket;
  if (state.deepLinkTicket?.id === updatedTicket.id) state.deepLinkTicket = updatedTicket;
  for (const cached of state.runCache.values()) {
    if (!Array.isArray(cached?.tickets)) continue;
    const tIdx = cached.tickets.findIndex((t) => t.id === updatedTicket.id);
    if (tIdx !== -1) cached.tickets[tIdx] = updatedTicket;
  }
  syncGraceBarHook();
}

export function getActiveCountdownTickets() {
  const byId = new Map();
  const consider = (t) => {
    if (!t?.id) return;
    const prev = byId.get(t.id);
    const tVer = Number(t.version || 0);
    const pVer = prev ? Number(prev.version || 0) : -1;
    if (!prev || tVer > pVer || (tVer === pVer && prev.status === "countdown" && t.status !== "countdown")) {
      byId.set(t.id, t);
    }
  };
  for (const t of state.inbox || []) consider(t);
  if (state.deepLinkTicket) consider(state.deepLinkTicket);
  for (const cached of state.runCache.values()) {
    for (const t of cached?.tickets || []) consider(t);
  }
  const active = [...byId.values()].filter((t) => t.status === "countdown");
  active.sort((a, b) => {
    const ta = new Date(a.countdownUntil || 0).getTime();
    const tb = new Date(b.countdownUntil || 0).getTime();
    if (ta !== tb) return ta - tb;
    return String(a.id).localeCompare(String(b.id));
  });
  if (state.view === "workspace" && state.selectedTicketId) {
    const selIdx = active.findIndex((t) => t.id === state.selectedTicketId);
    if (selIdx > 0) {
      const [sel] = active.splice(selIdx, 1);
      active.unshift(sel);
    }
  }
  return active;
}

export function findCountdownTicketForEscape() {
  return getActiveCountdownTickets()[0] || null;
}

export async function handleApproveTicket(ticket, delayMs = null) {
  const effectiveDelay = delayMs !== null ? delayMs : state.overview?.countdownMs ?? 5000;
  let shouldRefresh = false;
  let backgroundRefresh = false;
  await withBusy(`ticket-approve:${ticket.id}`, async () => {
    try {
      const draft = getDraftForTicket(ticket);
      const entry = state.editedDrafts.get(ticket.id);
      const rawBase = ticket.rawPayload || {};
      const shownBase = ticket.effectivePayload || rawBase;
      const changedFromShown = JSON.stringify(draft) !== JSON.stringify(shownBase);
      const matchesRawVisibly = JSON.stringify(draft) === JSON.stringify(rawBase);
      const hasMaskedServerEdit = Array.isArray(ticket.maskedEditedFields) && ticket.maskedEditedFields.length > 0;
      const explicitlyReset =
        Boolean(entry?.baseIsRaw) ||
        state.resetRequested.has(ticket.id) ||
        (Boolean(ticket.editedPayload) &&
          !hasMaskedServerEdit &&
          matchesRawVisibly &&
          (changedFromShown || Boolean(entry?.userEdited)));
      const patch = computeDraftPatch(ticket, draft, { useRawBase: explicitlyReset });
      const dynamicPromote = ticket.allowPromotion === false ? null : computeSuggestedPromotion(ticket, draft);
      const wantPromote = Boolean(state.promoteChecked.get(ticket.id) && dynamicPromote);
      const note = String(state.approveNoteMap.get(ticket.id) || "").trim();
      const res = await api(`/api/tickets/${encodeURIComponent(ticket.id)}/approve`, {
        method: "POST",
        body: {
          editedPatch: Object.keys(patch).length > 0 ? patch : undefined,
          resetEdit: explicitlyReset ? true : undefined,
          delayMs: effectiveDelay,
          expectedVersion: ticket.version,
          promoteCondition: wantPromote ? dynamicPromote : undefined,
          promoteHours: wantPromote ? state.leaseHours : undefined,
          note: note || undefined,
        },
      });
      state.resetRequested.delete(ticket.id);
      if (res?.ticket) {
        patchTicketInCaches(res.ticket);
      }
      showToast(effectiveDelay > 0 ? "실행 유예 시작 — 취소하려면 Esc 또는 취소 버튼을 누르세요." : "승인 및 실행 완료");
      if (res.ticket?.status === "executed") {
        state.editedDrafts.delete(ticket.id);
        state.promoteChecked.delete(ticket.id);
        state.approveNoteMap.delete(ticket.id);
      }
      shouldRefresh = true;
      backgroundRefresh = res?.ticket?.status === "countdown";
    } catch (err) {
      if (err?.abortedByAuth) return;
      if (err?.status === 409) {
        showToast("결재 상태나 버전이 변경되어 최신 정보로 새로고침했습니다.");
        shouldRefresh = true;
        return;
      }
      showToast(`승인 오류: ${err?.message || String(err)}`);
    }
  });
  if (shouldRefresh) {
    if (backgroundRefresh) {
      void refreshAll(true).catch(() => {});
    } else {
      await refreshAll(true).catch(() => {});
    }
  }
}

function findTicketByIdInState(ticketId) {
  if (!ticketId) return null;
  if (state.deepLinkTicket?.id === ticketId) return state.deepLinkTicket;
  const fromInbox = (state.inbox || []).find((t) => t.id === ticketId);
  if (fromInbox) return fromInbox;
  for (const cached of state.runCache.values()) {
    const match = (cached?.tickets || []).find((t) => t.id === ticketId);
    if (match) return match;
  }
  return null;
}

export async function handleCancelCountdown(ticketId, expectedVersion = undefined) {
  const versionToUse = Number.isInteger(expectedVersion)
    ? expectedVersion
    : findTicketByIdInState(ticketId)?.version;
  let shouldRefresh = false;
  await withBusy(`ticket-cancel:${ticketId}`, async () => {
    try {
      const body = Number.isInteger(versionToUse) ? { expectedVersion: versionToUse } : {};
      const res = await api(`/api/tickets/${encodeURIComponent(ticketId)}/cancel-countdown`, { method: "POST", body });
      if (res?.ticket) patchTicketInCaches(res.ticket);
      showToast("실행 유예를 취소하고 결재 대기로 되돌렸습니다.");
      shouldRefresh = true;
    } catch (err) {
      if (err?.abortedByAuth) return;
      if (err?.status === 409) {
        showToast("결재 상태나 버전이 변경되어 최신 정보로 새로고침했습니다.");
        shouldRefresh = true;
        return;
      }
      showToast(`취소 오류: ${err?.message || String(err)}`);
    }
  });
  if (shouldRefresh) {
    await refreshAll(true).catch(() => {});
  }
}

export async function handleRejectTicket(ticketId, expectedVersion = undefined) {
  const versionToUse = Number.isInteger(expectedVersion)
    ? expectedVersion
    : findTicketByIdInState(ticketId)?.version;
  let shouldRefresh = false;
  await withBusy(`ticket-reject:${ticketId}`, async () => {
    try {
      const reason = String(state.rejectReasonMap.get(ticketId) || "").trim();
      const body = { reason };
      if (Number.isInteger(versionToUse)) body.expectedVersion = versionToUse;
      const res = await api(`/api/tickets/${encodeURIComponent(ticketId)}/reject`, {
        method: "POST",
        body,
      });
      state.rejectOpenMap.delete(ticketId);
      state.rejectReasonMap.delete(ticketId);
      state.editedDrafts.delete(ticketId);
      state.resetRequested.delete(ticketId);
      state.promoteChecked.delete(ticketId);
      showToast(
        res?.memory
          ? "요청을 거절하고 GMA 반례 기억으로 저장했습니다."
          : "요청을 거절했습니다. (반례 기억 저장 건너뜀)",
      );
      shouldRefresh = true;
    } catch (err) {
      if (err?.abortedByAuth) return;
      if (err?.status === 409) {
        showToast("결재 상태나 버전이 변경되어 최신 정보로 새로고침했습니다.");
        shouldRefresh = true;
        return;
      }
      showToast(`거절 오류: ${err?.message || String(err)}`);
    }
  });
  if (shouldRefresh) {
    await refreshAll(true).catch(() => {});
  }
}

export async function handleKillAll() {
  await withBusy("kill-all", async () => {
    await runSafe(async () => {
      const res = await api("/api/kill-all", { method: "POST", body: {} });
      state.killReleaseConfirm = false;
      showToast(`비상 정지 완료: 봇 ${res.killedBots || 0}개 즉시 중단`);
      await refreshAll(true);
    }, "비상 정지 오류");
  });
}

export async function handleReviveAll() {
  await withBusy("revive-all", async () => {
    await runSafe(async () => {
      const res = await api("/api/revive-all", { method: "POST", body: {} });
      state.killReleaseConfirm = false;
      showToast(`정지 해제 완료: ${res.revivedBots || 0}개 봇 중 기존 활성 ${res.reenabledBots || 0}개 복원`);
      await refreshAll(true);
    }, "정지 해제 오류");
  });
}

export async function handleSubmitCommand({ instruction, botId, dryRun, sourceDigestId = null, fromHome = false }) {
  const clean = String(instruction || "").trim();
  if (!clean) {
    showToast("요청 내용을 입력해 주세요.");
    return;
  }
  if (state.submittingCommand) return;
  const effectiveDigestId = sourceDigestId || (fromHome ? state.homePromptDigestId : null) || undefined;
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
    if (fromHome) {
      state.homePrompt = "";
      state.homePromptDigestId = null;
    } else {
      state.followUpText = "";
    }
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
