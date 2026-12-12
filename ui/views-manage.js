// Routines (Bot Governance) & Memory (GMA Console) Views for MyBee (Zero-XSS DOM only).
import { el } from "/icons.js";
import {
  api,
  fmtIsoShort,
  isImeEvent,
  LEVELS,
  openConfirmModal,
  openModal,
  openSettingsModal,
  openWorkspaceForRun,
  refreshAll,
  reloadMemories,
  runSafe,
  showToast,
  state,
  triggerRender,
  withBusy,
} from "/state.js";

export function renderRoutinesView() {
  const bots = state.botsData.bots || [];
  const capMap = new Map((state.botsData.capabilities || []).map((c) => [c.name, c]));
  const rules = state.botsData.policyRules || [];

  const botCards = bots.map((b) => {
    const recentRuns = b.recentRuns || [];
    const paddedRuns = [...Array(Math.max(0, 7 - recentRuns.length)).fill(null), ...recentRuns.slice(-7)];
    const steps = b.stepsSummary || [];
    const capLevels = b.config?.capabilityLevels || {};
    const foldKey = `bot-cap:${b.id}`;
    const foldOpen = Boolean(state.foldOpen.get(foldKey));
    const tripped = (b.todayUsage?.consecutiveErrors || 0) >= (b.maxConsecutiveErrors || 3);
    const botBusy = state.busyActions.has(`bot:${b.id}`);

    return el("div", { className: "lib-row" }, [
      el("div", { className: "lib-row-head" }, [
        el("div", { className: "lib-row-body" }, [
          el("div", { className: "lib-row-title" }, [
            el("span", { textContent: b.name }),
            el("span", { className: "tag", textContent: b.id }),
            b.killed
              ? el("span", { className: "tag tag-danger", textContent: "비상 정지됨" })
              : tripped
                ? el("span", { className: "tag tag-danger", textContent: `서킷 브레이커 작동 (${b.todayUsage?.consecutiveErrors || 0}/${b.maxConsecutiveErrors || 3})` })
                : b.enabled
                  ? el("span", { className: "tag tag-ok", textContent: "자동 가동 중" })
                  : el("span", { className: "tag", textContent: "일시 정지" }),
          ]),
          el("div", {
            className: "lib-row-meta",
            textContent: `${b.role || ""} · 스케줄: ${b.schedule || "수동"} · 주력: ${b.cliPrimary} (예비: ${b.cliFallback})`,
          }),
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
            disabled: b.killed || botBusy,
            onClick: () =>
              withBusy(`bot:${b.id}`, () =>
                runSafe(async () => {
                  await api(`/api/bots/${encodeURIComponent(b.id)}/toggle`, {
                    method: "POST",
                    body: { enabled: !b.enabled },
                  });
                  showToast(`${b.name} ${!b.enabled ? "켜짐" : "꺼짐"}`);
                  await refreshAll(true);
                }),
              ),
          }),
          el("button", {
            id: `botDryRun-${b.id}`,
            type: "button",
            className: "btn btn-sm",
            disabled: botBusy,
            textContent: "Dry-Run",
            onClick: () =>
              withBusy(`bot:${b.id}`, () =>
                runSafe(async () => {
                  const res = await api(`/api/bots/${encodeURIComponent(b.id)}/dry-run`, { method: "POST", body: {} });
                  state.lastDryRunResult = { botId: b.id, run: res.run };
                  await refreshAll(false);
                  openModal("dryrun");
                }, "Dry-Run 오류"),
              ),
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm btn-primary",
            disabled: b.killed || tripped || botBusy,
            textContent: botBusy ? "실행 중..." : "지금 실행",
            onClick: () =>
              withBusy(`bot:${b.id}`, () =>
                runSafe(async () => {
                  const res = await api(`/api/bots/${encodeURIComponent(b.id)}/run`, { method: "POST", body: {} });
                  showToast(`${b.name} 실행 완료`);
                  await refreshAll(false);
                  if (res.run?.id) await openWorkspaceForRun(res.run.id);
                  else triggerRender();
                }, "실행 오류"),
              ),
          }),
          b.killed || tripped
            ? el("button", {
                type: "button",
                className: "btn btn-sm btn-warn",
                disabled: botBusy,
                textContent: b.killed ? "정지 해제" : "오류 초기화 · 복구",
                onClick: () =>
                  withBusy(`bot:${b.id}`, () =>
                    runSafe(async () => {
                      await api(`/api/bots/${encodeURIComponent(b.id)}/revive`, { method: "POST", body: { enabled: true } });
                      showToast(`${b.name} 재가동 완료`);
                      await refreshAll(true);
                    }),
                  ),
              })
            : el("button", {
                type: "button",
                className: "btn btn-sm btn-danger",
                disabled: botBusy,
                textContent: "정지",
                onClick: () =>
                  withBusy(`bot:${b.id}`, () =>
                    runSafe(async () => {
                      await api(`/api/bots/${encodeURIComponent(b.id)}/kill`, { method: "POST", body: {} });
                      showToast(`${b.name} 즉시 정지됨`);
                      await refreshAll(true);
                    }),
                  ),
              }),
        ]),
      ]),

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
              if (!r) {
                return el("span", { className: "outcome-dot", title: "이력 없음" }, el("span", { className: "outcome-dot-core is-empty" }));
              }
              const dotCls =
                r.status === "waiting_approval" || r.status === "deferred"
                  ? "is-human"
                  : r.status === "failed" || r.status === "budget_halted"
                    ? "is-fail"
                    : r.status === "filtered_noop"
                      ? "is-filtered"
                      : "is-ok";
              const statusLabel = r.status === "deferred" ? "보류됨(상태 저장 대기)" : r.status;
              const desc = `${statusLabel} · ${r.summary || fmtIsoShort(r.startedAt)}`;
              return el(
                "button",
                {
                  type: "button",
                  className: "outcome-dot",
                  title: desc,
                  "aria-label": `${b.name} 실행 보기: ${desc}`,
                  onClick: () => openWorkspaceForRun(r.id),
                },
                el("span", { className: `outcome-dot-core ${dotCls}` }),
              );
            }),
          ),
          el("span", { className: "muted tabular", textContent: `오늘 ${b.todayUsage?.cliRuns || 0}/${b.dailyRunCap}` }),
        ]),
      ]),

      el(
        "details",
        {
          className: "ws-fold",
          open: foldOpen,
          onToggle: (e) => {
            if (e.currentTarget.isConnected) {
              state.foldOpen.set(foldKey, e.currentTarget.open);
            }
          },
        },
        [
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
                        disabled: state.busyActions.has(`bot-cap:${b.id}:${capName}`),
                        "aria-label": `${b.name} ${capName} 권한 수준`,
                        value: curLvl,
                        onChange: (e) => {
                          const nextVal = e.target.value;
                          withBusy(`bot-cap:${b.id}:${capName}`, async () => {
                            try {
                              await api(`/api/bots/${encodeURIComponent(b.id)}/capability-level`, {
                                method: "POST",
                                body: { capability: capName, level: nextVal },
                              });
                              showToast(`${capName} 권한을 ${nextVal}로 변경했습니다.`);
                              await refreshAll(true);
                            } catch (err) {
                              showToast(err.message);
                            }
                          });
                        },
                      },
                      LEVELS.map((lv) =>
                        el("option", {
                          value: lv,
                          disabled: LEVELS.indexOf(lv) < LEVELS.indexOf(minLvl),
                          textContent: lv,
                        }),
                      ),
                    ),
              ]);
            }),
          ),
        ],
      ),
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
          id: "routinesSafetyBtn",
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
                  disabled: state.busyActions.has("policy:revoke-all"),
                  textContent: "모두 즉시 회수",
                  onClick: () =>
                    openConfirmModal({
                      title: "L1 승격 규칙 전체 회수",
                      message: `활성화된 L1 신뢰 승격 규칙 ${rules.length}건을 모두 즉시 회수할까요?`,
                      confirmLabel: "모두 회수",
                      danger: true,
                      onConfirm: () =>
                        withBusy("policy:revoke-all", () =>
                          runSafe(async () => {
                            await api("/api/policy/revoke-all", { method: "POST", body: {} });
                            showToast("승격된 L1 규칙을 모두 회수했습니다.");
                            await refreshAll(true);
                          }),
                        ),
                    }),
                }),
              ]),
              ...rules.map((r) =>
                el("div", { className: "between step-trace-row" }, [
                  el("span", { textContent: `${r.botId} · ${r.capability} · ${JSON.stringify(r.condition)} (만료: ${fmtIsoShort(r.expiresAt)})` }),
                  el("button", {
                    type: "button",
                    className: "btn btn-sm",
                    disabled: state.busyActions.has(`policy:${r.id}`),
                    textContent: "회수",
                    onClick: () =>
                      withBusy(`policy:${r.id}`, () =>
                        runSafe(async () => {
                          await api(`/api/policy/rules/${encodeURIComponent(r.id)}`, { method: "DELETE" });
                          showToast("규칙을 회수했습니다.");
                          await refreshAll(true);
                        }),
                      ),
                  }),
                ]),
              ),
            ]),
          ])
        : null,
    ]),
  ]);
}

export function renderMemoryView() {
  const f = state.memoryFilter;
  const counts = state.memoryCounts || {};
  const tabDef = [
    { id: "all", label: "전체", count: counts.total ?? 0 },
    { id: "active", label: "사용 중", count: counts.active ?? 0 },
    { id: "candidate", label: "새로 확인", count: counts.candidate ?? 0 },
    { id: "conflict", label: "충돌", count: counts.conflict ?? 0 },
  ];

  const conflictSection =
    state.memoryConflicts.length > 0 && (f.state === "conflict" || f.state === "all" || f.state === "active")
      ? el(
          "div",
          { className: "col" },
          state.memoryConflicts.map((c) => {
            const pairKey = `conflict:${[c.aId, c.bId].sort().join(":")}`;
            const pairBusy =
              state.busyActions.has(pairKey) ||
              state.busyActions.has(`mem:${c.aId}`) ||
              state.busyActions.has(`mem:${c.bId}`);
            return el("div", { className: "lib-card" }, [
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
                      disabled: pairBusy,
                      textContent: "규칙 A 유지 (B 철회)",
                      onClick: () =>
                        withBusy(pairKey, () =>
                          runSafe(async () => {
                            await api("/api/memory/withdraw", {
                              method: "POST",
                              body: { id: c.bId, keepId: c.aId, reason: "충돌 해소: 규칙 A 선택" },
                            });
                            showToast("규칙 B를 철회하고 A를 유지했습니다.");
                            await refreshAll(true);
                          }),
                        ),
                    }),
                  ]),
                  el("div", { className: "conflict-col" }, [
                    el("span", { className: "tag", textContent: `규칙 B · ${c.b?.scope || ""}` }),
                    el("div", { className: "bold", textContent: c.bText }),
                    el("button", {
                      type: "button",
                      className: "btn btn-sm btn-primary",
                      disabled: pairBusy,
                      textContent: "규칙 B 유지 (A 철회)",
                      onClick: () =>
                        withBusy(pairKey, () =>
                          runSafe(async () => {
                            await api("/api/memory/withdraw", {
                              method: "POST",
                              body: { id: c.aId, keepId: c.bId, reason: "충돌 해소: 규칙 B 선택" },
                            });
                            showToast("규칙 A를 철회하고 B를 유지했습니다.");
                            await refreshAll(true);
                          }),
                        ),
                    }),
                  ]),
                ]),
              ]),
            ]);
          }),
        )
      : null;

  const memCards = state.memories.map((m) => {
    const isEditing = state.editingMemoryId === m.id;
    const isCandEdit = Boolean(isEditing && state.editingMemoryDraft?.adoptingCandidate);
    const memBusy = state.busyActions.has(`mem:${m.id}`);
    const draft = isEditing
      ? state.editingMemoryDraft
      : { text: m.text, condition: m.condition || "", kind: m.kind || "rule", adoptingCandidate: false };

    return el("div", { className: "lib-row" }, [
      el("div", { className: "between" }, [
        el("div", { className: "row" }, [
          el("span", { className: `tag ${m.kind === "counterexample" ? "tag-danger" : m.state === "candidate" ? "tag-warn" : "tag-info"}`, textContent: m.kind }),
          el("span", { className: "tag", textContent: m.scope }),
          m.originActor && m.originActor.startsWith("ext_bot:")
            ? el("span", { className: "tag tag-info", textContent: `외부 봇 제안 (${m.originActor.slice(8)})` })
            : null,
          el("span", { className: "tag", textContent: m.origin === "gma-hub" ? "gma-hub" : m.state }),
        ]),
        m.usageStats
          ? el("span", { className: "muted tabular", textContent: `주입 ${m.usageStats.injected} · 승인 ${m.usageStats.approved} · 수정 ${m.usageStats.edited} · 거절 ${m.usageStats.rejected}` })
          : null,
      ]),
      isEditing
        ? el("div", { className: "inline-edit-box" }, [
            (String(draft.text || "").includes("[REDACTED_LEGACY_UNVERIFIED]") || String(draft.condition || "").includes("[REDACTED_LEGACY_UNVERIFIED]"))
              ? el("div", {
                  className: "muted",
                  textContent: "이전 버전에서 저장된 레거시 항목([REDACTED_LEGACY_UNVERIFIED])은 부분 편집할 수 없습니다. 전체 문장을 새로 입력해 저장하세요.",
                })
              : (String(draft.text || "").includes("[REDACTED") || String(draft.condition || "").includes("[REDACTED"))
                ? el("div", {
                    className: "muted",
                    textContent: "비밀 값은 [REDACTED_SECRET] 표기로 보존됩니다. 앞뒤 문장만 수정하거나 전체를 새 값으로 바꿔 저장하세요.",
                  })
                : null,
            isCandEdit
              ? el(
                  "select",
                  {
                    className: "select-inline",
                    "aria-label": "후보 채택 종류",
                    value: draft.kind || "rule",
                    onChange: (e) => {
                      state.editingMemoryDraft.kind = e.target.value;
                    },
                  },
                  [
                    el("option", { value: "rule", textContent: "규칙" }),
                    el("option", { value: "preference", textContent: "선호" }),
                    el("option", { value: "counterexample", textContent: "금지/반례" }),
                    el("option", { value: "observation", textContent: "관찰" }),
                  ],
                )
              : null,
            el("input", {
              type: "text",
              className: "input",
              "aria-label": isCandEdit ? "채택할 기억 내용" : "수정할 기억 내용",
              value: draft.text,
              onInput: (e) => {
                state.editingMemoryDraft.text = e.target.value;
              },
            }),
            el("input", {
              type: "text",
              className: "input",
              "aria-label": isCandEdit ? "채택할 기억 조건" : "수정할 기억 조건",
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
                disabled: memBusy,
                textContent: isCandEdit ? "수정 내용으로 채택" : "정정 저장",
                onClick: () =>
                  withBusy(`mem:${m.id}`, () =>
                    runSafe(async () => {
                      if (isCandEdit) {
                        const d = state.editingMemoryDraft;
                        const adoptBody = { id: m.id };
                        if (d.text !== d.origText) adoptBody.text = d.text;
                        if (d.condition !== d.origCondition) adoptBody.condition = d.condition;
                        if (d.kind !== d.origKind) adoptBody.kind = d.kind;
                        await api("/api/memory/adopt", {
                          method: "POST",
                          body: adoptBody,
                        });
                        showToast("편집된 내용으로 후보 기억을 채택했습니다.");
                      } else {
                        const d = state.editingMemoryDraft;
                        const correctBody = { id: m.id };
                        if (d.text !== d.origText) correctBody.text = d.text;
                        if (d.condition !== d.origCondition) correctBody.condition = d.condition;
                        if (correctBody.text === undefined && correctBody.condition === undefined) {
                          showToast("변경된 내용이 없습니다.");
                          state.editingMemoryId = null;
                          triggerRender();
                          return;
                        }
                        await api("/api/memory/correct", {
                          method: "POST",
                          body: correctBody,
                        });
                        showToast("기억을 정정했습니다.");
                      }
                      state.editingMemoryId = null;
                      await refreshAll(true);
                    }),
                  ),
              }),
              el("button", {
                type: "button",
                className: "btn btn-sm",
                textContent: "취소",
                onClick: () => {
                  state.editingMemoryId = null;
                  triggerRender();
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
                        disabled: memBusy,
                        textContent: "채택",
                        onClick: () =>
                          withBusy(`mem:${m.id}`, () =>
                            runSafe(async () => {
                              await api("/api/memory/adopt", { method: "POST", body: { id: m.id } });
                              showToast("후보 기억을 활성 규칙으로 채택했습니다.");
                              await refreshAll(true);
                            }),
                          ),
                      })
                    : null,
                  m.state === "candidate"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm",
                        disabled: memBusy,
                        textContent: "편집 후 채택",
                        onClick: () => {
                          state.editingMemoryId = m.id;
                          state.editingMemoryDraft = {
                            origText: m.text,
                            origCondition: m.condition || "",
                            origKind: m.kind || "rule",
                            text: m.text,
                            condition: m.condition || "",
                            kind: m.kind || "rule",
                            adoptingCandidate: true,
                          };
                          triggerRender();
                        },
                      })
                    : null,
                  m.state === "candidate"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        disabled: memBusy,
                        textContent: "반려",
                        onClick: () =>
                          withBusy(`mem:${m.id}`, () =>
                            runSafe(async () => {
                              await api("/api/memory/reject-candidate", { method: "POST", body: { id: m.id } });
                              showToast("후보를 반려했습니다.");
                              await refreshAll(true);
                            }),
                          ),
                      })
                    : null,
                  m.state === "active"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm",
                        disabled: memBusy,
                        textContent: "수정",
                        onClick: () => {
                          state.editingMemoryId = m.id;
                          state.editingMemoryDraft = {
                            origText: m.text,
                            origCondition: m.condition || "",
                            origKind: m.kind || "rule",
                            text: m.text,
                            condition: m.condition || "",
                            kind: m.kind || "rule",
                            adoptingCandidate: false,
                          };
                          triggerRender();
                        },
                      })
                    : null,
                  m.state === "active"
                    ? el("button", {
                        type: "button",
                        className: "btn btn-sm btn-danger",
                        disabled: memBusy,
                        textContent: "철회",
                        onClick: () =>
                          withBusy(`mem:${m.id}`, () =>
                            runSafe(async () => {
                              await api("/api/memory/withdraw", { method: "POST", body: { id: m.id } });
                              showToast("기억을 철회했습니다.");
                              await refreshAll(true);
                            }),
                          ),
                      })
                    : null,
                ])
              : null,
          ]),
    ]);
  });

  const canRecallToggle = Boolean(f.query.trim()) && (f.state === "active" || f.state === "");
  const totalCount = Math.max(state.memoryTotal || 0, state.memories.length);
  const extBots = state.externalBotsData?.bots || [];
  const scopeOptions = [
    el("option", { value: "global", textContent: "전체(global)" }),
    ...(state.botsData.bots || []).map((b) => el("option", { value: `bot:${b.id}`, textContent: `봇: ${b.id}` })),
    ...extBots.map((eb) => el("option", { value: `ext:${eb.id}`, textContent: `외부: ext:${eb.id}` })),
  ];
  const activeRulesPool = state.activeGmaRules?.length > 0 ? state.activeGmaRules : state.memories.filter((m) => m.state === "active");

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
            id: "memCopyContextPackBtn",
            type: "button",
            className: "btn btn-sm",
            textContent: "맥락 팩 복사",
            onClick: async () => {
              const lines = activeRulesPool.slice(0, 6).map((m) => `- (${m.scope}) ${m.text}`);
              const pack = `[내 MyBee 판단 기준]\n${lines.join("\n") || "- (등록된 기준 없음)"}\n\n중요 발송/실행이 필요하면 직접 실행하지 말고 결론·초안만 정리해 주세요.`;
              try {
                await navigator.clipboard.writeText(pack);
                showToast("활성 GMA 판단 기준 맥락 팩을 복사했습니다.");
              } catch {
                showToast("클립보드 복사를 사용할 수 없습니다.");
              }
            },
          }),
          el("button", {
            id: "memUndoLearnedBtn",
            type: "button",
            className: "btn btn-sm",
            disabled: !state.lastAutoLearned,
            textContent: "직전 학습 되돌리기",
            onClick: () => openModal("undo-learned"),
          }),
        ]),
      ]),

      el("div", { className: "between" }, [
        el(
          "div",
          { className: "seg", role: "tablist", "aria-label": "기억 상태 필터" },
          tabDef.map((t) =>
            el("button", {
              type: "button",
              role: "tab",
              "aria-selected": String(f.state === t.id),
              className: `seg-btn ${f.state === t.id ? "is-active" : ""}`,
              textContent: `${t.label} (${t.count})`,
              onClick: () => {
                f.state = t.id;
                f.offset = 0;
                reloadMemories();
              },
            }),
          ),
        ),
        el("div", { className: "row-nowrap" }, [
          el(
            "select",
            {
              id: "memScopeFilterSelect",
              className: "select-inline",
              "aria-label": "범위 필터",
              value: f.scope,
              onChange: (e) => {
                f.scope = e.target.value;
                f.offset = 0;
                reloadMemories();
              },
            },
            [el("option", { value: "", textContent: "모든 범위" }), ...scopeOptions],
          ),
          canRecallToggle
            ? el("button", {
                type: "button",
                className: "btn btn-sm",
                title: "목록 검색과 GMA 그래프 연관 회상 전환",
                textContent: f.mode === "recall" ? "방식: 연관 회상" : "방식: 목록 검색",
                onClick: () => {
                  f.mode = f.mode === "recall" ? "list" : "recall";
                  f.offset = 0;
                  reloadMemories();
                },
              })
            : null,
          el("input", {
            id: "memSearchInput",
            type: "search",
            className: "input",
            "aria-label": "기억 검색어 입력",
            placeholder: "기억 검색...",
            value: f.query,
            onInput: (e) => {
              f.query = e.target.value;
            },
            onKeydown: (e) => {
              if (isImeEvent(e)) return;
              if (e.key === "Enter") {
                f.offset = 0;
                reloadMemories();
              }
            },
          }),
          el("button", {
            type: "button",
            className: "btn btn-sm",
            textContent: "검색",
            onClick: () => {
              f.offset = 0;
              reloadMemories();
            },
          }),
        ]),
      ]),

      el("form", {
        className: "prompt-card",
        onSubmit: (e) => {
          e.preventDefault();
          if (!state.newMemText.trim()) return;
          withBusy("mem:create", () =>
            runSafe(async () => {
              await api("/api/memory/record", {
                method: "POST",
                body: { text: state.newMemText.trim(), scope: state.newMemScope, kind: state.newMemKind },
              });
              state.newMemText = "";
              showToast("새 판단 기준을 저장했습니다.");
              await refreshAll(true);
            }),
          );
        },
      }, [
        el("div", { className: "row" }, [
          el("input", {
            id: "newMemTextInput",
            type: "text",
            className: "input flex-1",
            "aria-label": "새 판단 기준 입력",
            placeholder: "새 규칙/반례 추가 (예: 견적 요청 메일에는 승인 전 할인율을 기재하지 말 것)",
            value: state.newMemText,
            onKeydown: (e) => {
              if (e.key === "Enter" && isImeEvent(e)) e.preventDefault();
            },
            onInput: (e) => {
              state.newMemText = e.target.value;
            },
          }),
          el(
            "select",
            {
              id: "newMemScopeSelect",
              className: "select-inline",
              "aria-label": "새 기억 적용 범위",
              value: state.newMemScope,
              onChange: (e) => {
                state.newMemScope = e.target.value;
              },
            },
            [
              el("option", { value: "global", textContent: "전체(global)" }),
              ...(state.botsData.bots || []).map((b) => el("option", { value: `bot:${b.id}`, textContent: `봇: ${b.id}` })),
              ...extBots.map((eb) => el("option", { value: `ext:${eb.id}`, textContent: `외부: ext:${eb.id}` })),
            ],
          ),
          el(
            "select",
            {
              id: "newMemKindSelect",
              className: "select-inline",
              "aria-label": "새 기억 종류",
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
          el("button", { type: "submit", className: "btn btn-primary btn-sm", disabled: state.busyActions.has("mem:create"), textContent: "저장" }),
        ]),
      ]),

      conflictSection,
      el("div", { className: "lib-card" }, memCards.length ? memCards : [el("div", { className: "lib-row muted", textContent: "해당 조건의 기억이 없습니다." })]),
      state.memories.length > 0
        ? el("div", { className: "mem-more-bar" }, [
            el("span", {
              className: "muted tabular",
              textContent: `표시 중 ${state.memories.length} / 전체 ${totalCount}건`,
            }),
            state.memoryTruncated
              ? el("button", {
                  id: "memLoadMoreBtn",
                  type: "button",
                  className: "btn btn-sm",
                  disabled: state.busyActions.has("memory-more"),
                  textContent: state.busyActions.has("memory-more") ? "불러오는 중..." : `더 보기 (+${f.limit})`,
                  onClick: () =>
                    withBusy("memory-more", async () => {
                      await reloadMemories({ append: true, nextOffset: state.memories.length });
                    }),
                })
              : null,
          ])
        : null,
    ]),
  ]);
}
