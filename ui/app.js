// Zero-XSS DOM-only client for Local Agent Kernel (never uses innerHTML on untrusted/data strings).
// Authenticates via POST /api/auth/login into short-lived opaque session tokens (never stores raw Basic credentials).

sessionStorage.removeItem("ak_auth");

const NON_ASCII_CTRL_RE = /[^\x20-\x7e]/;

const state = {
  tab: "inbox",
  authHeader: sessionStorage.getItem("ak_session") ? `Bearer ${sessionStorage.getItem("ak_session")}` : "",
  overview: null,
  inbox: [],
  digest: { digests: [], activity: [], runs: [] },
  botsData: { bots: [], capabilities: [] },
  memories: [],
  focusedIdx: 0,
  focusedTicketId: null,
  editedDrafts: new Map(), // ticketId -> payload copy
  promoteChecked: new Map(), // ticketId -> boolean
  sseAbort: null,
  sseOnline: false,
  sseRetryMs: 1000,
  sseReconnectTimer: null,
  countdownTicker: null,
  refreshSeq: 0,
};

const els = {
  main: document.getElementById("mainContent"),
  srStatus: document.getElementById("srStatus"),
  statusLine: document.getElementById("statusLine"),
  quietDot: document.getElementById("quietDot"),
  badgeInbox: document.getElementById("badgeInbox"),
  badgeUndo: document.getElementById("badgeUndo"),
  logoutBtn: document.getElementById("logoutBtn"),
  loginModal: document.getElementById("loginModal"),
  loginForm: document.getElementById("loginForm"),
  loginUser: document.getElementById("loginUser"),
  loginPass: document.getElementById("loginPass"),
  loginError: document.getElementById("loginError"),
  cmdModal: document.getElementById("cmdModal"),
  cmdBtn: document.getElementById("cmdBtn"),
  cmdClose: document.getElementById("cmdClose"),
  cmdForm: document.getElementById("cmdForm"),
  cmdInput: document.getElementById("cmdInput"),
  cmdBotSelect: document.getElementById("cmdBotSelect"),
  cmdDryRun: document.getElementById("cmdDryRun"),
  detailModal: document.getElementById("detailModal"),
  detailModalBody: document.getElementById("detailModalBody"),
  toast: document.getElementById("toast"),
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "value") node.value = v;
    else if (k === "checked") node.checked = Boolean(v);
    else if (k === "hidden") node.hidden = Boolean(v);
    else if (k === "disabled") node.disabled = Boolean(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, String(v));
  }
  for (const ch of Array.isArray(children) ? children : [children]) {
    if (ch === null || ch === undefined) continue;
    node.appendChild(typeof ch === "string" ? document.createTextNode(ch) : ch);
  }
  return node;
}

function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.hidden = false;
  if (els.srStatus) els.srStatus.textContent = msg;
  clearTimeout(els.toast._t);
  els.toast._t = setTimeout(() => { els.toast.hidden = true; }, 3200);
}

async function api(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (state.authHeader) headers.Authorization = state.authHeader;
  const bodyObj = opts.body;
  if (bodyObj && typeof bodyObj !== "string") {
    headers["Content-Type"] = "application/json";
    opts = { ...opts, body: JSON.stringify(bodyObj) };
  }
  const resp = await fetch(url, { ...opts, headers });
  if (resp.status === 401) {
    sessionStorage.removeItem("ak_session");
    state.authHeader = "";
    els.loginModal.hidden = false;
    throw new Error("인증이 필요합니다.");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function makeDirectAuthHeader(user, secret) {
  const effUser = user || "replex";
  if (!user || (!secret.includes(":") && secret.startsWith("ak_"))) return `Bearer ${secret}`;
  const bytes = new TextEncoder().encode(`${effUser}:${secret}`);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}

function isUserEditingInMain() {
  const active = document.activeElement;
  if (!active || !els.main.contains(active)) return false;
  return active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT";
}

async function refreshAll(forceRender = false) {
  const seq = ++state.refreshSeq;
  const [ov, inboxRes, digestRes, botsRes, memRes] = await Promise.all([
    api("/api/overview"),
    api("/api/inbox"),
    api("/api/digest"),
    api("/api/bots"),
    api("/api/memory"),
  ]);
  if (seq !== state.refreshSeq) return;
  state.overview = ov;
  state.inbox = inboxRes.items || [];
  state.digest = digestRes;
  state.botsData = botsRes;
  state.memories = memRes.memories || [];

  // Reconcile focus cleanly
  if (state.inbox.length === 0) {
    state.focusedIdx = 0;
    state.focusedTicketId = null;
  } else {
    const foundIdx = state.focusedTicketId ? state.inbox.findIndex((t) => t.id === state.focusedTicketId) : -1;
    state.focusedIdx = foundIdx >= 0 ? foundIdx : Math.min(state.focusedIdx, state.inbox.length - 1);
    state.focusedTicketId = state.inbox[state.focusedIdx]?.id || null;
  }

  els.logoutBtn.hidden = false;
  updateChrome();
  if (forceRender || !isUserEditingInMain()) {
    renderCurrentTab();
  }
}

function updateChrome() {
  const ov = state.overview;
  if (!ov) return;
  const pending = state.inbox.length;
  els.quietDot.className = !state.sseOnline ? "status-dot offline" : pending > 0 ? "status-dot amber" : "status-dot";
  const sseSuffix = state.sseOnline ? "" : " · 실시간 연결 재시도 중";
  els.statusLine.textContent =
    pending > 0
      ? `결재 대기 ${pending}건 · 활성 봇 ${ov.counts.botsEnabled}/${ov.counts.botsTotal} · 오늘 호출 ${ov.counts.todayCliRuns}회${sseSuffix}`
      : `모두 정상 · 침묵 중 · 활성 봇 ${ov.counts.botsEnabled}/${ov.counts.botsTotal} · 오늘 호출 ${ov.counts.todayCliRuns}회${sseSuffix}`;

  els.badgeInbox.hidden = pending === 0;
  els.badgeInbox.textContent = String(pending);

  const undoCnt = ov.counts.undoAvailable || 0;
  els.badgeUndo.hidden = undoCnt === 0;
  els.badgeUndo.textContent = String(undoCnt);

  // Sync Command Palette bot selector
  const prevBot = els.cmdBotSelect.value;
  els.cmdBotSelect.replaceChildren();
  for (const b of state.botsData.bots || []) {
    els.cmdBotSelect.appendChild(el("option", { value: b.id, text: `${b.name} (${b.id})` }));
  }
  if (prevBot && [...els.cmdBotSelect.options].some((o) => o.value === prevBot)) {
    els.cmdBotSelect.value = prevBot;
  }
}

function switchTab(next) {
  state.tab = next;
  document.querySelectorAll(".tab").forEach((btn) => {
    const isSel = btn.dataset.tab === next;
    btn.classList.toggle("active", isSel);
    btn.setAttribute("aria-selected", isSel ? "true" : "false");
  });
  renderCurrentTab();
}

function renderCurrentTab() {
  els.main.replaceChildren();
  if (state.tab === "inbox") renderInbox();
  else if (state.tab === "digest") renderDigestAndActivity();
  else if (state.tab === "bots") renderBotsAndTrust();
  else if (state.tab === "memory") renderMemory();
}

function renderInbox() {
  if (state.inbox.length === 0) {
    els.main.appendChild(
      el("div", { class: "card calm-empty" }, [
        el("h2", { text: "모두 조용히 처리됨 — Inbox Zero" }),
        el("p", { class: "muted", text: "지금 결정할 L2 결재 건이 없습니다. 문제가 생기거나 외부 발송·변경이 필요할 때만 이 화면에 올라옵니다." }),
        el("div", { class: "btn-row calm-center-actions" }, [
          el("button", { class: "btn", text: "⌘K 작업 맡기기", onClick: openCmdPalette }),
          el("button", { class: "btn", text: "Bots & Dry-Run 보기", onClick: () => switchTab("bots") }),
        ]),
      ]),
    );
    return;
  }

  state.inbox.forEach((ticket, idx) => {
    const isFocused = idx === state.focusedIdx;
    const isCountdown = ticket.status === "countdown";
    const draft = state.editedDrafts.get(ticket.id) || structuredClone(ticket.effectivePayload);
    state.editedDrafts.set(ticket.id, draft);

    // Layer 1: Semantic Risk & Summary
    const pills = [
      el("span", { class: "badge badge-amber", text: `${ticket.botId}` }),
      el("span", { class: "badge badge-muted", text: ticket.capability }),
    ];
    for (const sig of ticket.riskSignals || []) {
      const cls = sig.severity === "high" ? "badge badge-red" : sig.severity === "medium" ? "badge badge-amber" : "badge badge-muted";
      pills.push(el("span", { class: cls, text: sig.label, title: sig.detail }));
    }

    const layer1 = el("div", { class: "card-layer" }, [
      el("div", { class: "card-head" }, [
        el("div", { class: "pill-row" }, pills),
        el("span", { class: "muted", text: formatTime(ticket.createdAt) }),
      ]),
      el("h3", { class: "card-title", text: ticket.summary || ticket.title }),
    ]);

    // Layer 2: Truthful Broker Payload + Edit-in-Place Widget
    const layer2 = el("div", { class: "card-layer" }, [buildPayloadWidget(ticket, draft, isCountdown)]);

    // Layer 3: Evidence Drawer + Trust Calibration + Actions
    const evidenceLines = (ticket.evidenceRefs || []).map(
      (ev) => `[비신뢰 외부 입력: ${ev.capability}]\n${ev.excerpt || ""}`,
    );
    const matchingRules = state.memories
      .filter((m) => m.scope === `bot:${ticket.botId}` || m.scope === "global")
      .slice(0, 4)
      .map((m) => `• (${m.kind}) ${m.text}`);

    const drawerText = [
      `실행 원문(Raw Payload):\n${JSON.stringify(ticket.rawPayload, null, 2)}`,
      ticket.editedPayload ? `\n수정 적용 본문(Effective Payload):\n${JSON.stringify(ticket.effectivePayload, null, 2)}` : "",
      evidenceLines.length ? `\n참고한 외부 입력:\n${evidenceLines.join("\n---\n")}` : "",
      matchingRules.length ? `\n적용된 GMA 기억:\n${matchingRules.join("\n")}` : "",
    ]
      .filter(Boolean)
      .join("\n");

    const actionFooter = [];
    if (isCountdown) {
      const secs = Math.max(0, Math.ceil((new Date(ticket.countdownUntil).getTime() - Date.now()) / 1000));
      actionFooter.push(
        el("div", { class: "countdown-bar-wrap", id: `cd-${ticket.id}`, "data-countdown-until": ticket.countdownUntil }, [
          el("div", { class: "flex-1-col" }, [
            el("div", { class: "countdown-title", id: `cd-title-${ticket.id}`, text: `LLM 재호출 없이 확정 내용 실행 중... (${secs}초 후 확정)` }),
            el("progress", { class: "countdown-progress", id: `cd-prog-${ticket.id}`, max: "100", value: String(Math.min(100, secs * 20)) }),
          ]),
          el("button", {
            class: "btn btn-danger",
            text: "즉시 취소",
            onClick: (e) => runWithBusyBtn(e.currentTarget, () => handleCancelCountdown(ticket.id)),
          }),
        ]),
      );
    } else {
      const promoteBox = ticket.suggestedPromotion
        ? el("label", { class: "checkbox-inline" }, [
            el("input", {
              type: "checkbox",
              checked: Boolean(state.promoteChecked.get(ticket.id)),
              onChange: (e) => state.promoteChecked.set(ticket.id, e.target.checked),
            }),
            el("span", { text: `같은 조건(${JSON.stringify(ticket.suggestedPromotion)})은 다음부터 L1 자동 처리` }),
          ])
        : el("span", { class: "muted", text: "단축키: E 수정 · ⌘↵ 승인 · X 거절" });

      actionFooter.push(
        el("div", { class: "card-actions" }, [
          promoteBox,
          el("div", { class: "btn-row" }, [
            el("button", {
              class: "btn btn-danger",
              text: "✕ 거절 + 이유",
              onClick: () => openRejectDialog(ticket),
            }),
            el("button", {
              class: "btn btn-amber",
              text: "⌘↵ 승인 및 실행 (5초 유예)",
              onClick: (e) => runWithBusyBtn(e.currentTarget, () => handleApprove(ticket)),
            }),
          ]),
        ]),
      );
    }

    const layer3 = el("div", { class: "card-layer" }, [
      el("details", { class: "evidence-drawer" }, [
        el("summary", { text: "▸ 왜 이렇게 판단했나? (원문 · 비신뢰 입력 · GMA 기억 보기)" }),
        el("div", { class: "evidence-box", text: drawerText }),
      ]),
      ...actionFooter,
    ]);

    els.main.appendChild(
      el(
        "article",
        {
          class: `card approval-card ${isFocused ? "focused" : ""} ${isCountdown ? "countdown-card" : ""}`,
          "data-ticket-id": ticket.id,
          onClick: () => {
            state.focusedIdx = idx;
            state.focusedTicketId = ticket.id;
          },
          onFocusin: () => {
            state.focusedIdx = idx;
            state.focusedTicketId = ticket.id;
          },
        },
        [layer1, layer2, layer3],
      ),
    );
  });
}

function renderExtraPayloadFields(draft, knownKeys) {
  const extraEntries = Object.entries(draft || {}).filter(([k]) => !knownKeys.includes(k));
  if (extraEntries.length === 0) return null;
  const rows = extraEntries.map(([k, v]) => [
    el("div", { class: "kv-key", text: k }),
    el("div", { class: "kv-val", text: typeof v === "string" ? v : JSON.stringify(v) }),
  ]);
  return el("div", { class: "warn-extra-box" }, [
    el("div", { class: "pill-row" }, [el("span", { class: "badge badge-amber", text: "편집기 외 추가 전달 필드 — 반드시 확인" })]),
    el("div", { class: "kv-grid mt-xs" }, rows.flat()),
  ]);
}

function buildPayloadWidget(ticket, draft, disabled) {
  if (ticket.capability === "mail.send") {
    const toVal = String(draft.to || "");
    const hasWeirdChars = NON_ASCII_CTRL_RE.test(toVal);
    return el("div", { class: "payload-editor" }, [
      el("label", { class: "field" }, [
        el("div", { class: "pill-row" }, [
          el("span", { text: "받는 사람 (To — 실제 발송 주소)" }),
          hasWeirdChars ? el("span", { class: "badge badge-red", text: "비표준·제어 문자 포함 주의" }) : null,
        ]),
        el("input", {
          type: "text",
          value: toVal,
          disabled,
          "data-edit-focus": ticket.id,
          onInput: (e) => { draft.to = e.target.value; },
        }),
      ]),
      el("label", { class: "field" }, [
        el("span", { text: "제목 (Subject)" }),
        el("input", {
          type: "text",
          value: draft.subject || "",
          disabled,
          onInput: (e) => { draft.subject = e.target.value; },
        }),
      ]),
      el("label", { class: "field" }, [
        el("span", { text: "본문 (카드 안에서 바로 수정 가능 · Edit-in-Place)" }),
        el("textarea", {
          rows: 4,
          value: draft.body || "",
          disabled,
          onInput: (e) => { draft.body = e.target.value; },
        }),
      ]),
      renderExtraPayloadFields(draft, ["to", "subject", "body"]),
    ]);
  }

  if (ticket.capability === "calendar.propose_event") {
    const attendeesText = Array.isArray(draft.attendees) ? draft.attendees.join(", ") : String(draft.attendees || "");
    return el("div", { class: "payload-editor" }, [
      el("label", { class: "field" }, [
        el("span", { text: "일정 제목" }),
        el("input", {
          type: "text",
          value: draft.title || "",
          disabled,
          "data-edit-focus": ticket.id,
          onInput: (e) => { draft.title = e.target.value; },
        }),
      ]),
      el("div", { class: "row-gap" }, [
        el("label", { class: "field flex-1" }, [
          el("span", { text: "시작" }),
          el("input", { type: "text", value: draft.start || "", disabled, onInput: (e) => { draft.start = e.target.value; } }),
        ]),
        el("label", { class: "field flex-1" }, [
          el("span", { text: "종료" }),
          el("input", { type: "text", value: draft.end || "", disabled, onInput: (e) => { draft.end = e.target.value; } }),
        ]),
      ]),
      attendeesText
        ? el("div", { class: "kv-grid mt-xs" }, [
            el("div", { class: "kv-key", text: "참석자" }),
            el("div", { class: "kv-val", text: attendeesText }),
          ])
        : null,
      renderExtraPayloadFields(draft, ["title", "start", "end", "attendees"]),
    ]);
  }

  const rows = Object.entries(draft).map(([k, v]) => [
    el("div", { class: "kv-key", text: k }),
    el("div", { class: "kv-val", text: typeof v === "string" ? v : JSON.stringify(v) }),
  ]);
  return el("div", { class: "payload-editor" }, [
    el("div", { class: "kv-grid" }, rows.flat()),
  ]);
}

function renderDigestAndActivity() {
  // 1. Digests
  els.main.appendChild(el("h2", { class: "section-title", text: "정시 묶음 브리핑 (Scheduled Digest)" }));
  if (!state.digest.digests?.length) {
    els.main.appendChild(el("div", { class: "card muted", text: "아직 쌓인 브리핑 항목이 없습니다. grants-watch 또는 daily-planner를 실행해 보세요." }));
  } else {
    for (const d of state.digest.digests) {
      els.main.appendChild(
        el("div", { class: "card" }, [
          el("div", { class: "card-head" }, [
            el("div", { class: "pill-row" }, [
              el("span", { class: "badge badge-blue", text: d.digest_slot }),
              el("span", { class: "badge badge-muted", text: d.bot_id }),
            ]),
            el("span", { class: "muted", text: formatTime(d.created_at) }),
          ]),
          el("h3", { class: "card-title", text: d.title }),
          el("p", { class: "muted prewrap-mt", text: d.summary_md }),
        ]),
      );
    }
  }

  // 2. L1 Auto Actions & 1-Click Undo
  els.main.appendChild(el("h2", { class: "section-title mt-md", text: "L1 자동 처리 및 1클릭 되돌리기 (Undo · 단축키 Z)" }));
  if (!state.digest.activity?.length) {
    els.main.appendChild(el("div", { class: "card muted", text: "자동 실행(L1) 이력이 아직 없습니다." }));
  } else {
    for (const a of state.digest.activity) {
      const reverted = Boolean(a.reverted_at);
      els.main.appendChild(
        el("div", { class: "card" }, [
          el("div", { class: "card-head" }, [
            el("div", { class: "pill-row" }, [
              el("span", { class: reverted ? "badge badge-muted" : "badge badge-blue", text: reverted ? "복원됨" : "L1 자동" }),
              el("span", { class: "badge badge-muted", text: `${a.bot_id} · ${a.capability}` }),
            ]),
            reverted
              ? el("span", { class: "muted", text: a.revert_result || "복원 완료" })
              : el("button", {
                  class: "btn btn-sm",
                  text: "↶ 되돌리기",
                  onClick: () => handleUndo(a.id),
                }),
          ]),
          el("p", { class: "item-summary", text: a.summary }),
        ]),
      );
    }
  }

  // 3. Recent Runs
  els.main.appendChild(el("h2", { class: "section-title mt-md", text: "최근 실행 로그 (0원 필터 포함)" }));
  for (const r of (state.digest.runs || []).slice(0, 12)) {
    const stCls =
      r.status === "filtered_noop"
        ? "badge badge-muted"
        : r.status === "waiting_approval"
          ? "badge badge-amber"
          : r.status === "failed" || r.status === "budget_halted"
            ? "badge badge-red"
            : "badge badge-blue";
    els.main.appendChild(
      el("div", { class: "card run-card" }, [
        el("div", { class: "card-head" }, [
          el("div", { class: "pill-row" }, [
            el("span", { class: stCls, text: r.status === "filtered_noop" ? "0원 필터 침묵" : r.status }),
            el("strong", { class: "fs-13", text: r.bot_id }),
            r.dry_run ? el("span", { class: "badge badge-muted", text: "DRY-RUN" }) : null,
            r.cli_used ? el("span", { class: "badge badge-muted", text: r.cli_used }) : null,
          ]),
          el("span", { class: "muted", text: formatTime(r.started_at) }),
        ]),
        el("p", { class: "muted mt-xs", text: r.error || r.summary || "완료" }),
      ]),
    );
  }
}

function renderBotsAndTrust() {
  // 1. Auto-detected CLIs
  els.main.appendChild(el("h2", { class: "section-title", text: "감지된 로컬 AI CLI (구독/로컬 재사용 · API 키 미노출)" }));
  const strip = el("div", { class: "cli-strip" });
  for (const c of state.overview?.clis || []) {
    strip.appendChild(
      el("div", { class: "cli-chip" }, [
        el("span", { class: c.available ? "badge badge-blue" : "badge badge-muted", text: c.id }),
        el("span", { text: c.available ? (c.authReady ? `준비됨 (${c.authHint})` : c.authHint) : "미설치" }),
      ]),
    );
  }
  els.main.appendChild(strip);

  // 2. Bots Grid
  els.main.appendChild(el("h2", { class: "section-title mt-md", text: "등록된 봇 · 권한 매트릭스 · 예산 통제" }));
  const grid = el("div", { class: "grid-2" });
  for (const b of state.botsData.bots || []) {
    const pct = Math.min(100, Math.round(((b.todayUsage?.cliRuns || 0) / Math.max(1, b.dailyRunCap)) * 100));
    const capBadges = Object.entries(b.config?.capabilityLevels || {}).map(([name, lvl]) => {
      const cls = lvl === "L3" ? "badge badge-red" : lvl === "L2" ? "badge badge-amber" : lvl === "L1" ? "badge badge-blue" : "badge badge-muted";
      return el("span", { class: cls, text: `${name}:${lvl}` });
    });

    grid.appendChild(
      el("div", { class: "card stack" }, [
        el("div", { class: "card-head" }, [
          el("div", {}, [
            el("h3", { class: "card-title m-0", text: b.name }),
            el("p", { class: "muted", text: `${b.id} · ${b.cliPrimary}${b.schedule ? ` · ${b.schedule}` : ""}` }),
          ]),
          el("span", {
            class: b.killed ? "badge badge-red" : b.enabled ? "badge badge-blue" : "badge badge-muted",
            text: b.killed ? "긴급 정지" : b.enabled ? "활성" : "대기(OFF)",
          }),
        ]),
        el("p", { class: "muted", text: b.role }),
        b.prerequisite && !b.enabled ? el("p", { class: "muted fs-12", text: `준비 조건: ${b.prerequisite}` }) : null,
        el("div", { class: "pill-row" }, capBadges),
        el("div", {}, [
          el("div", { class: "card-head" }, [
            el("span", { class: "muted", text: `오늘 CLI 호출 ${b.todayUsage?.cliRuns || 0}/${b.dailyRunCap}` }),
            el("span", { class: "muted", text: `연속 오류 ${b.todayUsage?.consecutiveErrors || 0}/${b.maxConsecutiveErrors}` }),
          ]),
          el("progress", { class: `usage-progress ${pct >= 80 ? "warn" : ""}`, max: "100", value: String(pct) }),
        ]),
        el("div", { class: "btn-row" }, [
          el("button", { class: "btn btn-sm", text: "Dry-Run 미리보기", onClick: (e) => runWithBusyBtn(e.currentTarget, () => runDryPreview(b.id)) }),
          b.killed
            ? el("button", {
                class: "btn btn-sm btn-primary",
                text: "정지 해제 및 복구",
                onClick: (e) => runWithBusyBtn(e.currentTarget, () => reviveBot(b.id)),
              })
            : el("button", {
                class: "btn btn-sm",
                text: b.enabled ? "끄기" : "켜기",
                onClick: (e) => runWithBusyBtn(e.currentTarget, () => toggleBot(b.id, !b.enabled)),
              }),
          !b.killed
            ? el("button", {
                class: "btn btn-sm btn-danger",
                text: "킬스위치",
                onClick: (e) => runWithBusyBtn(e.currentTarget, () => killBot(b.id)),
              })
            : null,
        ]),
      ]),
    );
  }
  els.main.appendChild(grid);
}

function renderMemory() {
  const form = el(
    "form",
    {
      class: "card stack",
      onSubmit: async (e) => {
        e.preventDefault();
        const text = e.target.memText.value.trim();
        if (!text) return;
        try {
          await api("/api/memory/record", {
            method: "POST",
            body: {
              scope: e.target.memScope.value.trim() || "global",
              kind: e.target.memKind.value,
              condition: e.target.memCond.value.trim(),
              text,
            },
          });
          showToast("GMA 판단 기준을 저장했습니다.");
          await refreshAll(true);
        } catch (err) {
          showToast(`저장 오류: ${err.message}`);
        }
      },
    },
    [
      el("h2", { class: "section-title m-0", text: "새 GMA 판단 기준·예외 추가" }),
      el("div", { class: "row-gap" }, [
        el("label", { class: "field flex-1" }, [
          el("span", { text: "적용 범위 (예: global 또는 bot:mail-sentry)" }),
          el("input", { type: "text", name: "memScope", value: "bot:mail-sentry" }),
        ]),
        el("label", { class: "field" }, [
          el("span", { text: "종류" }),
          el("select", { name: "memKind" }, [
            el("option", { value: "rule", text: "rule (기준)" }),
            el("option", { value: "preference", text: "preference (선호)" }),
            el("option", { value: "counterexample", text: "counterexample (반례·금지)" }),
          ]),
        ]),
      ]),
      el("label", { class: "field" }, [
        el("span", { text: "적용 조건 (선택)" }),
        el("input", { type: "text", name: "memCond", placeholder: "예: 제목에 계약·세금 키워드 포함 시" }),
      ]),
      el("label", { class: "field" }, [
        el("span", { text: "기준 문장" }),
        el("input", { type: "text", name: "memText", required: "true", placeholder: "예: 계약 관련 메일은 자동 보관하지 말고 반드시 L2 결재함으로 올릴 것" }),
      ]),
      el("div", { class: "modal-actions" }, [el("button", { type: "submit", class: "btn btn-primary", text: "기준 저장" })]),
    ],
  );
  els.main.appendChild(form);

  els.main.appendChild(el("h2", { class: "section-title mt-sm", text: `활성 GMA 기억 (${state.memories.length}건)` }));
  for (const m of state.memories) {
    els.main.appendChild(
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [
          el("div", { class: "pill-row" }, [
            el("span", { class: m.kind === "counterexample" ? "badge badge-red" : "badge badge-blue", text: m.kind }),
            el("span", { class: "badge badge-muted", text: m.scope }),
            m.condition ? el("span", { class: "badge badge-muted", text: `조건: ${m.condition}` }) : null,
          ]),
          el("div", { class: "btn-row" }, [
            el("button", { class: "btn btn-sm", text: "보완(정정)", onClick: () => openCorrectMemoryDialog(m) }),
            el("button", { class: "btn btn-sm btn-danger", text: "철회", onClick: () => handleWithdrawMemory(m.id) }),
          ]),
        ]),
        el("p", { class: "mem-text", text: m.text }),
      ]),
    );
  }
}

async function runWithBusyBtn(btn, fn) {
  if (!btn || btn.disabled) return;
  btn.disabled = true;
  try {
    await fn();
  } catch (err) {
    showToast(`오류: ${err.message || err}`);
  } finally {
    if (btn.isConnected) btn.disabled = false;
  }
}

async function handleApprove(ticket) {
  try {
    const draft = state.editedDrafts.get(ticket.id) || ticket.effectivePayload;
    const editedPayload = JSON.stringify(draft) !== JSON.stringify(ticket.rawPayload) ? draft : undefined;
    const promoteCondition = state.promoteChecked.get(ticket.id) ? ticket.suggestedPromotion : undefined;
    await api(`/api/tickets/${encodeURIComponent(ticket.id)}/approve`, {
      method: "POST",
      body: { editedPayload, promoteCondition, expectedVersion: ticket.version },
    });
    showToast("5초 취소 유예를 시작했습니다.");
    await refreshAll(true);
  } catch (err) {
    showToast(`오류: ${err.message}`);
  }
}

async function handleCancelCountdown(ticketId) {
  try {
    await api(`/api/tickets/${encodeURIComponent(ticketId)}/cancel-countdown`, { method: "POST", body: {} });
    showToast("실행을 취소하고 대기 상태로 되돌렸습니다.");
    await refreshAll(true);
  } catch (err) {
    showToast(`오류: ${err.message}`);
  }
}

function openRejectDialog(ticket) {
  els.detailModalBody.replaceChildren(
    el("div", { class: "modal-head" }, [
      el("h2", { text: "결재 거절 및 예외 기억 기록" }),
      el("button", { class: "btn btn-ghost btn-sm", text: "닫기", onClick: () => { els.detailModal.hidden = true; } }),
    ]),
    el("form", {
      class: "stack",
      onSubmit: async (e) => {
        e.preventDefault();
        const reason = e.target.reason.value.trim();
        try {
          await api(`/api/tickets/${encodeURIComponent(ticket.id)}/reject`, { method: "POST", body: { reason } });
          els.detailModal.hidden = true;
          showToast("거절 사유를 GMA 반례 기억으로 저장했습니다.");
          await refreshAll(true);
        } catch (err) {
          showToast(`거절 오류: ${err.message}`);
        }
      },
    }, [
      el("p", { class: "muted", text: `거절 사유를 남기면 ${ticket.botId}가 다음 실행부터 같은 실수를 반복하지 않습니다.` }),
      el("label", { class: "field" }, [
        el("span", { text: "거절 사유" }),
        el("textarea", { name: "reason", rows: 3, placeholder: "예: 계약 확정 전에는 가격 숫자를 메일로 먼저 제안하지 마세요." }),
      ]),
      el("div", { class: "modal-actions" }, [
        el("button", { type: "button", class: "btn", text: "취소", onClick: () => { els.detailModal.hidden = true; } }),
        el("button", { type: "submit", class: "btn btn-danger", text: "거절 확정" }),
      ]),
    ]),
  );
  els.detailModal.hidden = false;
}

function openCorrectMemoryDialog(mem) {
  els.detailModalBody.replaceChildren(
    el("div", { class: "modal-head" }, [
      el("h2", { text: "GMA 판단 기준 보완(정정)" }),
      el("button", { class: "btn btn-ghost btn-sm", text: "닫기", onClick: () => { els.detailModal.hidden = true; } }),
    ]),
    el("form", {
      class: "stack",
      onSubmit: async (e) => {
        e.preventDefault();
        try {
          await api("/api/memory/correct", {
            method: "POST",
            body: {
              id: mem.id,
              condition: e.target.cond.value.trim(),
              text: e.target.text.value.trim(),
              reason: e.target.why.value.trim() || "UI에서 기준 보완",
            },
          });
          els.detailModal.hidden = true;
          showToast("기존 이력을 보존하고 새 기준으로 정정했습니다.");
          await refreshAll(true);
        } catch (err) {
          showToast(`정정 오류: ${err.message}`);
        }
      },
    }, [
      el("label", { class: "field" }, [el("span", { text: "적용 조건" }), el("input", { name: "cond", value: mem.condition || "" })]),
      el("label", { class: "field" }, [el("span", { text: "보완된 기준" }), el("textarea", { name: "text", rows: 3, value: mem.text })]),
      el("label", { class: "field" }, [el("span", { text: "수정 이유" }), el("input", { name: "why", placeholder: "예: 예외 도메인 추가" })]),
      el("div", { class: "modal-actions" }, [el("button", { type: "submit", class: "btn btn-primary", text: "정정 저장" })]),
    ]),
  );
  els.detailModal.hidden = false;
}

async function handleWithdrawMemory(id) {
  try {
    await api("/api/memory/withdraw", { method: "POST", body: { id, reason: "UI에서 철회" } });
    showToast("기준을 철회했습니다.");
    await refreshAll(true);
  } catch (err) {
    showToast(`철회 오류: ${err.message}`);
  }
}

async function handleUndo(undoId) {
  try {
    const res = await api(`/api/undo/${encodeURIComponent(undoId)}`, { method: "POST", body: {} });
    showToast(res.message || "되돌리기 완료");
    await refreshAll(true);
  } catch (err) {
    showToast(`되돌리기 실패: ${err.message}`);
  }
}

async function runDryPreview(botId) {
  try {
    showToast(`${botId} Dry-Run 실행 중...`);
    const res = await api(`/api/bots/${encodeURIComponent(botId)}/dry-run`, { method: "POST", body: {} });
    const run = res.run || {};
    const previews = run.previewActions || [];
    els.detailModalBody.replaceChildren(
      el("div", { class: "modal-head" }, [
        el("h2", { text: `Dry-Run 미리보기: ${botId}` }),
        el("button", { class: "btn btn-ghost btn-sm", text: "닫기", onClick: () => { els.detailModal.hidden = true; } }),
      ]),
      el("p", { class: "muted", text: run.summary || "실제 외부 변경 0건으로 예상 동작만 시뮬레이션했습니다." }),
      el("div", { class: "stack mt-sm" },
        previews.length
          ? previews.map((p) =>
              el("div", { class: "payload-editor" }, [
                el("div", { class: "pill-row" }, [
                  el("span", { class: p.level === "L2" ? "badge badge-amber" : "badge badge-blue", text: p.level }),
                  el("strong", { text: p.title || p.capability }),
                ]),
                el("div", { class: "evidence-box", text: JSON.stringify(p.rawPayload, null, 2) }),
              ]),
            )
          : [el("div", { class: "muted", text: "1차 필터 결과 이상 없음(NO_REPLY) 또는 예상 변경 0건입니다." })],
      ),
    );
    els.detailModal.hidden = false;
    await refreshAll(true);
  } catch (err) {
    showToast(`Dry-Run 오류: ${err.message}`);
  }
}

async function toggleBot(botId, enabled) {
  await api(`/api/bots/${encodeURIComponent(botId)}/toggle`, { method: "POST", body: { enabled } });
  showToast(`${botId}: ${enabled ? "활성화됨" : "중지됨"}`);
  await refreshAll(true);
}

async function reviveBot(botId) {
  await api(`/api/bots/${encodeURIComponent(botId)}/revive`, { method: "POST", body: { enabled: true } });
  showToast(`${botId} 정지 해제 및 활성화 완료`);
  await refreshAll(true);
}

async function killBot(botId) {
  await api(`/api/bots/${encodeURIComponent(botId)}/kill`, { method: "POST", body: {} });
  showToast(`${botId} 킬스위치 작동 완료`);
  await refreshAll(true);
}

function openCmdPalette() {
  els.cmdModal.hidden = false;
  els.cmdInput.focus();
}

function closeCmdPalette() {
  els.cmdModal.hidden = true;
}

function scheduleSseReconnect() {
  clearTimeout(state.sseReconnectTimer);
  if (!state.authHeader && els.loginModal.hidden === false) return;
  const delay = state.sseRetryMs;
  state.sseRetryMs = Math.min(15000, state.sseRetryMs * 2);
  state.sseReconnectTimer = setTimeout(() => connectSse(), delay);
}

async function connectSse() {
  if (state.sseAbort) state.sseAbort.abort();
  state.sseAbort = new AbortController();
  clearTimeout(state.sseReconnectTimer);
  try {
    const resp = await fetch("/events", {
      headers: state.authHeader ? { Authorization: state.authHeader } : {},
      signal: state.sseAbort.signal,
    });
    if (resp.status === 401) {
      state.sseOnline = false;
      updateChrome();
      return;
    }
    if (!resp.ok || !resp.body) {
      state.sseOnline = false;
      updateChrome();
      scheduleSseReconnect();
      return;
    }
    state.sseOnline = true;
    state.sseRetryMs = 1000;
    updateChrome();
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      if (buf.includes("\n\n")) {
        const blocks = buf.split("\n\n");
        buf = blocks.pop() || "";
        const hasRealEvent = blocks.some((b) => b.includes("event:"));
        if (hasRealEvent) refreshAll(false).catch(() => {});
      }
    }
    state.sseOnline = false;
    updateChrome();
    scheduleSseReconnect();
  } catch (err) {
    if (err?.name === "AbortError") return;
    state.sseOnline = false;
    updateChrome();
    scheduleSseReconnect();
  }
}

function formatTime(iso) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleTimeString("ko-KR", { hour: "2-digit", minute: "2-digit" });
  } catch {
    return iso;
  }
}

// Event bindings
document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});
els.cmdBtn.addEventListener("click", openCmdPalette);
els.cmdClose.addEventListener("click", closeCmdPalette);
document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => {
    closeCmdPalette();
    switchTab(btn.dataset.jump);
  });
});

els.cmdForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const instruction = els.cmdInput.value.trim();
  if (!instruction) return;
  try {
    const res = await api("/api/command", {
      method: "POST",
      body: {
        botId: els.cmdBotSelect.value,
        dryRun: els.cmdDryRun.checked,
        instruction,
      },
    });
    els.cmdInput.value = "";
    closeCmdPalette();
    showToast(res.run?.summary || "요청 완료");
    await refreshAll(true);
  } catch (err) {
    showToast(`요청 실패: ${err.message}`);
  }
});

els.loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.loginError.hidden = true;
  const directAuth = makeDirectAuthHeader(els.loginUser.value.trim(), els.loginPass.value);
  try {
    const resp = await fetch("/api/auth/login", {
      method: "POST",
      headers: { Authorization: directAuth, "Content-Type": "application/json" },
      body: "{}",
    });
    if (resp.status === 401) throw new Error("아이디 또는 비밀번호가 올바르지 않습니다.");
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !data.sessionToken) throw new Error(data.error || `HTTP ${resp.status}`);
    sessionStorage.setItem("ak_session", data.sessionToken);
    state.authHeader = `Bearer ${data.sessionToken}`;
    await refreshAll(true);
    els.loginModal.hidden = true;
    els.loginPass.value = "";
    connectSse();
  } catch (err) {
    state.authHeader = "";
    sessionStorage.removeItem("ak_session");
    els.loginError.textContent = err.message || "인증 실패";
    els.loginError.hidden = false;
  }
});

els.logoutBtn.addEventListener("click", async () => {
  const curAuth = state.authHeader;
  sessionStorage.removeItem("ak_session");
  sessionStorage.removeItem("ak_auth");
  state.authHeader = "";
  state.sseOnline = false;
  clearTimeout(state.sseReconnectTimer);
  if (state.sseAbort) state.sseAbort.abort();
  state.overview = null;
  state.inbox = [];
  state.digest = { digests: [], activity: [], runs: [] };
  state.botsData = { bots: [], capabilities: [] };
  state.memories = [];
  state.editedDrafts.clear();
  state.promoteChecked.clear();
  els.main.replaceChildren();
  els.logoutBtn.hidden = true;
  if (curAuth) {
    fetch("/api/auth/logout", { method: "POST", headers: { Authorization: curAuth } }).catch(() => {});
  }
  els.loginModal.hidden = false;
});

function hasOpenModal() {
  return !els.cmdModal.hidden || !els.detailModal.hidden || !els.loginModal.hidden;
}

document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    if (!els.loginModal.hidden) return;
    e.preventDefault();
    if (els.cmdModal.hidden) openCmdPalette();
    else closeCmdPalette();
    return;
  }
  if (e.key === "Escape") {
    closeCmdPalette();
    els.detailModal.hidden = true;
    return;
  }
  if (hasOpenModal()) return;

  const activeTag = document.activeElement?.tagName;
  const inInput = activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT";
  const focusedTicket =
    (state.focusedTicketId && state.inbox.find((x) => x.id === state.focusedTicketId)) ||
    state.inbox[state.focusedIdx] ||
    null;

  if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && state.tab === "inbox" && focusedTicket) {
    e.preventDefault();
    if (focusedTicket.status === "pending") handleApprove(focusedTicket);
    return;
  }
  if (inInput) return;

  if (e.key === "1") switchTab("inbox");
  else if (e.key === "2") switchTab("digest");
  else if (e.key === "3") switchTab("bots");
  else if (e.key === "4") switchTab("memory");
  else if (e.key.toLowerCase() === "z" && state.tab === "digest") {
    const firstUndo = (state.digest.activity || []).find((a) => !a.reverted_at);
    if (firstUndo) handleUndo(firstUndo.id);
  } else if (state.tab === "inbox" && state.inbox.length > 0) {
    if (e.key.toLowerCase() === "j") {
      state.focusedIdx = Math.min(state.inbox.length - 1, state.focusedIdx + 1);
      state.focusedTicketId = state.inbox[state.focusedIdx]?.id || null;
      renderCurrentTab();
    } else if (e.key.toLowerCase() === "k") {
      state.focusedIdx = Math.max(0, state.focusedIdx - 1);
      state.focusedTicketId = state.inbox[state.focusedIdx]?.id || null;
      renderCurrentTab();
    } else if (e.key.toLowerCase() === "e" && focusedTicket) {
      const inp = document.querySelector(`[data-edit-focus="${CSS.escape(focusedTicket.id)}"]`);
      if (inp) { e.preventDefault(); inp.focus(); }
    } else if (e.key.toLowerCase() === "x" && focusedTicket) {
      openRejectDialog(focusedTicket);
    }
  }
});

// Lightweight in-place countdown progress updates (never wipes inline edits or open drawers)
state.countdownTicker = setInterval(() => {
  if (state.tab !== "inbox") return;
  for (const t of state.inbox) {
    if (t.status !== "countdown" || !t.countdownUntil) continue;
    const secs = Math.max(0, Math.ceil((new Date(t.countdownUntil).getTime() - Date.now()) / 1000));
    const titleEl = document.getElementById(`cd-title-${t.id}`);
    const progEl = document.getElementById(`cd-prog-${t.id}`);
    if (titleEl) titleEl.textContent = `LLM 재호출 없이 확정 내용 실행 중... (${secs}초 후 확정)`;
    if (progEl) progEl.value = Math.min(100, secs * 20);
  }
}, 1000);

refreshAll(true)
  .then(() => connectSse())
  .catch(() => {
    els.loginModal.hidden = false;
  });
