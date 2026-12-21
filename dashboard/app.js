"use strict";

const VIEWS = {
  overview: { title: "Overview", subtitle: "Data-first engineering telemetry, quality gate verdicts, and session progress.", panelId: "view-overview" },
  agents: { title: "Agent Network", subtitle: "Omega workflow observability, deterministic execution, and approval boundaries.", panelId: "view-agents" },
  tasks: { title: "Engineering Tasks", subtitle: "Kanban board and table workspace with approved scopes and verification outcomes.", panelId: "view-tasks" },
  security: { title: "SonarQube & Quality", subtitle: "Local vs. Cloud quality gates, MQR vs. legacy classifications, and coverage gaps.", panelId: "view-security" },
  recovery: { title: "Recovery Center", subtitle: "Durable checkpoints, transaction journal integrity, and observed interruptions.", panelId: "view-recovery" },
  "morning-report": { title: "Morning Report", subtitle: "Executive overnight engineering report generated deterministically without AI calls.", panelId: "view-morning-report" },
  logs: { title: "Activity Explorer", subtitle: "Searchable, paginated audit timeline rendered strictly as sanitized plain text.", panelId: "view-logs" },
  budget: { title: "AI Budget & Host", subtitle: "Application invocation counters, allowance limits, and read-only host resource health.", panelId: "view-budget" },
};

const STATE_TONE = {
  not_started: "neutral", not_configured: "neutral", unavailable: "neutral", skipped: "neutral", idle: "neutral",
  running: "accent", queued: "accent", info: "accent", passed: "success", ok: "success", completed: "success", applied: "success",
  completed_investigation: "success", review_passed: "success",
  waiting: "warning", recovery_required: "warning", degraded_deterministic: "warning", verification_pending: "warning",
  awaiting_human_approval: "warning", awaiting_approval: "warning", rolled_back: "warning", warning: "warning", stale: "warning",
  failed: "critical", cancelled: "critical", error: "critical", blocked: "critical", verification_failed: "critical", critical: "critical",
};

const HUMAN_LABELS = {
  waiting: "Approval Pending (Idle)",
  offline_deterministic: "Offline Deterministic",
  degraded_deterministic: "Deterministic Only (AI Cap)",
  authorized_live: "Authorized Live Mode",
  not_initialized: "Not Initialized",
  awaiting_human_approval: "Waiting Review",
  awaiting_approval: "Waiting Review",
  completed_investigation: "Investigation Done",
  review_passed: "Security Gate Passed",
  verified_isolated_subprocess_recovery: "Subprocess Kill Recovery (Verified)",
  verified_unit_recovery_suite: "Unit Recovery Suite (Verified)",
  verified_offline_omega_sdk: "Native Omega SDK Resume (Verified)",
  pending_ubuntu_integration: "Pending Verification",
  unexpected_interruption: "Interrupted (Recovered State)",
  execution_window_elapsed: "Completed Bounded Window",
};

const humanLabel = (raw) => HUMAN_LABELS[String(raw || "").toLowerCase()] || String(raw ?? "unavailable").replaceAll("_", " ");

function buildSvgStackedBar(segments, ariaLabel) {
  const total = Math.max(1, segments.reduce((acc, s) => acc + Math.max(0, Number(s.value) || 0), 0));
  const svg = svgEl("svg", { class: "svg-bar-track", viewBox: "0 0 100 12", preserveAspectRatio: "none", role: "img", "aria-label": ariaLabel });
  svg.append(svgEl("rect", { x: 0, y: 0, width: 100, height: 12, rx: 6, fill: "#1d293e" }));
  let x = 0;
  for (const seg of segments) {
    const val = Math.max(0, Number(seg.value) || 0);
    if (!val) continue;
    const w = Math.min(100 - x, (val / total) * 100);
    svg.append(svgEl("rect", { x: x.toFixed(2), y: 0, width: w.toFixed(2), height: 12, fill: seg.color }));
    x += w;
  }
  return svg;
}

function buildSvgMeter(pct, toneColor, ariaLabel) {
  const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
  const svg = svgEl("svg", { class: "svg-meter", viewBox: "0 0 100 10", preserveAspectRatio: "none", role: "img", "aria-label": ariaLabel });
  svg.append(svgEl("rect", { x: 0, y: 0, width: 100, height: 10, rx: 5, fill: "#1d293e" }));
  if (clamped > 0) svg.append(svgEl("rect", { x: 0, y: 0, width: clamped, height: 10, rx: 5, fill: toneColor }));
  return svg;
}

const RANGE_MS = { "15m": 9e5, "1h": 36e5, "6h": 216e5, "24h": 864e5 };

const state = {
  activeView: "overview", selectedAgentId: "orchestrator", chartMetric: "coverage_percent",
  tasksLayout: "table", selectedSessionKey: "all", timeRange: "all", logsPage: 0,
  expandedLogKeys: new Set(), sonarEnvTab: "local", sonarIssueSearch: "", sonarSeverityFilter: "all",
  snapshot: null, activityPayload: null, autoRefresh: true, pollTimer: null, inFlight: null,
  previewQuery: new URLSearchParams(window.location.search).get("preview") === "demo" ? "?preview=demo" : "",
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "text") node.textContent = String(v);
    else if (k === "class") node.className = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child !== null && child !== undefined) node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined) node.setAttribute(k, String(v));
  for (const child of children) if (child) node.append(child);
  return node;
}

const clearNode = (n) => n && n.replaceChildren();
const badgeFor = (label, tone) => {
  const raw = String(label ?? "unavailable");
  return el("span", { class: `badge badge-${tone || STATE_TONE[raw.toLowerCase()] || "neutral"}`, text: humanLabel(raw) });
};
function replaceBadge(id, label, tone) {
  const cur = document.getElementById(id);
  const next = badgeFor(label, tone);
  next.id = id;
  if (cur) cur.replaceWith(next);
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return "Unavailable";
  const s = Math.max(0, Math.floor(Number(seconds)));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), rem = s % 60;
  return h > 0 ? `${h}h ${m}m ${rem}s` : m > 0 ? `${m}m ${rem}s` : `${rem}s`;
}

function formatShortTime(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : `${d.toISOString().slice(11, 19)}Z`;
}

function kvList(pairs) {
  const dl = el("dl", { class: "kv-list" });
  for (const [term, val] of pairs) {
    dl.append(el("dt", { text: term }), el("dd", {}, val instanceof Node ? [val] : [String(val ?? "Unavailable")]));
  }
  return dl;
}

function renderTableRegion(label, headers, rows) {
  return el("div", { role: "region", "aria-label": label, class: "table-wrapper" }, [
    el("table", { class: "data-table" }, [
      el("thead", {}, [el("tr", {}, headers.map((h) => el("th", { scope: "col", text: h })))]),
      el("tbody", {}, rows),
    ]),
  ]);
}

function csvSafeCell(value) {
  let text = value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
  text = text.replaceAll("\r\n", " ").replaceAll("\n", " ").replaceAll("\r", " ");
  if (text && ["=", "+", "-", "@", "\t"].includes(text[0])) text = "'" + text;
  return text.includes(",") || text.includes('"') ? `"${text.replaceAll('"', '""')}"` : text;
}

const announce = (msg) => { const n = document.getElementById("live-status"); if (n) n.textContent = msg; };
function showAlert(msg) {
  const a = document.getElementById("live-alert");
  if (a) { a.hidden = !msg; a.textContent = msg || ""; }
}

function applyThemePreference(pref, { persist = true } = {}) {
  const value = pref === "light" || pref === "dark" || pref === "system" ? pref : "dark";
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) meta.content = value === "system" ? "light dark" : value;
  if (value === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = value;
  const sel = document.getElementById("theme-select");
  if (sel && sel.value !== value) sel.value = value;
  if (persist) { try { localStorage.setItem("nightops-color-scheme", value); } catch (_e) { /* storage disabled */ } }
}

function setMobileNavOpen(open) {
  const sidebar = document.getElementById("app-sidebar"), backdrop = document.getElementById("mobile-backdrop"), btn = document.getElementById("mobile-nav-btn");
  if (!sidebar || !backdrop || !btn) return;
  sidebar.classList.toggle("is-open", open);
  backdrop.hidden = !open;
  btn.setAttribute("aria-expanded", open ? "true" : "false");
}

function switchView(viewKey, { updateHash = true } = {}) {
  if (!VIEWS[viewKey]) return;
  state.activeView = viewKey;
  const meta = VIEWS[viewKey];
  document.title = `${meta.title} | NIGHTOPS AI Command Center`;
  document.getElementById("main-heading").textContent = meta.title;
  document.getElementById("view-subtitle").textContent = meta.subtitle;
  for (const btn of document.querySelectorAll("#nav-buttons .nav-btn")) {
    if (btn.dataset.view === viewKey) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  }
  for (const [k, cfg] of Object.entries(VIEWS)) { const p = document.getElementById(cfg.panelId); if (p) p.hidden = k !== viewKey; }
  if (updateHash) history.replaceState(null, "", `#${viewKey}${state.previewQuery}`);
  window.scrollTo({ top: 0, behavior: "auto" });
  setMobileNavOpen(false);
  announce(`${meta.title} view loaded.`);
}

function filterBySessionAndRange(items, timestampField = "timestamp") {
  const list = Array.isArray(items) ? items : [];
  const snap = state.snapshot;
  let winStart = null, winEnd = null, rangeStart = null;
  if (state.selectedSessionKey !== "all" && snap?.sessions_catalog) {
    const match = snap.sessions_catalog.find((s) => s.session_key === state.selectedSessionKey);
    if (match) {
      winStart = match.started_at ? new Date(match.started_at).getTime() : null;
      winEnd = match.ended_at ? new Date(match.ended_at).getTime() + 1000 : null;
    }
  }
  if (state.timeRange !== "all" && RANGE_MS[state.timeRange]) {
    rangeStart = (snap?.generated_at ? new Date(snap.generated_at).getTime() : Date.now()) - RANGE_MS[state.timeRange];
  }
  return list.filter((item) => {
    const rawTs = item?.[timestampField];
    if (!rawTs) return winStart === null && rangeStart === null;
    const ms = new Date(rawTs).getTime();
    if (Number.isNaN(ms)) return true;
    return (winStart === null || ms >= winStart) && (winEnd === null || ms <= winEnd) && (rangeStart === null || ms >= rangeStart);
  });
}

function populateSessionSelector(snap) {
  const sel = document.getElementById("session-select");
  if (!sel) return;
  const cur = state.selectedSessionKey, catalog = snap.sessions_catalog || [];
  clearNode(sel);
  sel.append(el("option", { value: "all", text: `All recorded (${catalog.length || 1})` }));
  for (const s of catalog.slice().reverse()) {
    sel.append(el("option", { value: s.session_key, text: `${s.session_key} · ${formatShortTime(s.started_at)} (${s.interrupted ? "interrupted" : s.mode})` }));
  }
  sel.value = Array.from(sel.options).some((o) => o.value === cur) ? cur : "all";
  state.selectedSessionKey = sel.value;
}

function renderAll(snap) {
  state.snapshot = snap;
  populateSessionSelector(snap);
  replaceBadge("global-state-pill", snap.overall_state);
  replaceBadge("connection-status-pill", "connected", "success");
  const schedRun = Boolean(snap.session?.scheduler_running);
  replaceBadge("scheduler-status-pill", schedRun ? "running" : (snap.session?.process_state || "idle"), schedRun ? "accent" : "neutral");
  replaceBadge("mode-status-pill", snap.ai_budget?.operating_mode || "not_initialized");

  const repoEl = document.getElementById("repo-context-label");
  if (repoEl && snap.workspace_context?.name) repoEl.textContent = `${snap.workspace_context.name} · read-only`;

  const stopActive = Boolean(snap.emergency_control?.stop_active);
  document.getElementById("stop-btn-label").textContent = stopActive ? "STOP ACTIVE" : "STOP Ready";
  document.querySelector("#stop-info-btn .dot").classList.toggle("dot-critical", stopActive);
  document.getElementById("demo-preview-banner").hidden = !snap.is_demo_preview;
  document.getElementById("empty-evidence-banner").hidden = snap.runtime_evidence_available || snap.is_demo_preview;
  document.getElementById("last-synced").textContent = `Synced ${snap.generated_at ? formatShortTime(snap.generated_at) : "now"}`;

  renderOverview(snap); renderAgents(snap); renderTasks(snap);
  renderSecurity(snap); renderRecovery(snap); renderMorningReport(snap.morning_report);
  renderBudget(snap.ai_budget);
  renderLogs(state.activityPayload || { events: snap.recent_activity || [], truncated: false, corrupt_lines_skipped: 0 });
  if ((document.getElementById("global-search").value || "").trim()) renderGlobalSearch();
}

function buildMetricChart(points, metricKey) {
  const valid = points.map((p) => ({ ts: p.timestamp, val: p[metricKey] })).filter((p) => typeof p.val === "number" && !Number.isNaN(p.val));
  if (!valid.length) return el("p", { class: "meta-text", text: "No timestamped telemetry observations available in selected window." });

  const w = 520, h = 160, padL = 38, padR = 14, padT = 14, padB = 26;
  const vals = valid.map((p) => p.val);
  const minV = metricKey === "coverage_percent" ? Math.max(0, Math.floor(Math.min(...vals) - 5)) : 0;
  const maxV = metricKey === "coverage_percent" ? Math.min(100, Math.ceil(Math.max(...vals) + 5)) : Math.max(1, Math.max(...vals) * 1.15);
  const spanV = Math.max(1, maxV - minV);
  const svg = svgEl("svg", { class: "chart-svg", viewBox: `0 0 ${w} ${h}`, role: "img", "aria-label": `${metricKey} observation chart` });

  for (let i = 0; i <= 2; i += 1) {
    const frac = i / 2, y = padT + (h - padT - padB) * (1 - frac);
    svg.append(svgEl("line", { class: "chart-grid", x1: padL, y1: y, x2: w - padR, y2: y }));
    svg.append(svgEl("text", { class: "chart-label", x: 4, y: y + 4 }, [document.createTextNode(String(Math.round((minV + spanV * frac) * 10) / 10))]));
  }
  svg.append(svgEl("line", { class: "chart-axis", x1: padL, y1: h - padB, x2: w - padR, y2: h - padB }));

  const coords = valid.map((pt, idx) => ({
    x: valid.length === 1 ? (padL + w - padR) / 2 : padL + (idx / (valid.length - 1)) * (w - padL - padR),
    y: padT + ((maxV - pt.val) / spanV) * (h - padT - padB), val: pt.val, ts: pt.ts,
  }));
  if (coords.length > 1) {
    const linePts = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
    svg.append(svgEl("polygon", { class: "chart-area", points: `${coords[0].x.toFixed(1)},${h - padB} ${linePts} ${coords.at(-1).x.toFixed(1)},${h - padB}` }));
    svg.append(svgEl("polyline", { class: "chart-line", points: linePts }));
  }
  for (const c of coords) {
    svg.append(svgEl("circle", { class: "chart-dot", cx: c.x, cy: c.y, r: valid.length === 1 ? 5 : 3.5 }, [svgEl("title", {}, [document.createTextNode(`${formatShortTime(c.ts)}: ${c.val}`)])]));
  }
  svg.append(svgEl("text", { class: "chart-label", x: padL, y: h - 6 }, [document.createTextNode(formatShortTime(coords[0].ts))]));
  if (coords.length > 1) svg.append(svgEl("text", { class: "chart-label", x: w - 62, y: h - 6 }, [document.createTextNode(formatShortTime(coords.at(-1).ts))]));

  return el("div", {}, [svg, el("p", { class: "meta-text", text: valid.length === 1 ? `Single verified observation at ${formatShortTime(valid[0].ts)}: ${valid[0].val}.` : `${valid.length} timestamped observations shown.` })]);
}

function renderOverview(snap) {
  const m = snap.overview_metrics || {}, gateLocal = snap.security_and_quality?.sonar_local || {}, gateCloud = snap.security_and_quality?.sonar_cloud || {};
  const omega = snap.ai_budget?.providers?.omega || {}, tirion = snap.ai_budget?.providers?.tirion || {}, s = snap.session || {};
  const prov = m.telemetry_provenance || {};
  const isAllSess = state.selectedSessionKey === "all";
  const runtimeLabel = isAllSess && s.aggregate_elapsed_seconds !== undefined
    ? `${formatDuration(s.aggregate_elapsed_seconds)} total (${s.session_count ?? 1} runs)`
    : `${formatDuration(s.elapsed_seconds)} / ${formatDuration(s.configured_window_seconds || 21600)}`;
  const kpis = [
    ["Scheduler & Runtime", s.scheduler_running ? "Running" : humanLabel(s.process_state || "idle"), `${runtimeLabel} · Latest: ${formatDuration(s.elapsed_seconds)}`, () => switchView("agents")],
    ["Unit Tests", m.tests_total !== null && m.tests_total !== undefined ? `${m.tests_passed ?? 0} / ${m.tests_total}` : String(m.tests_status || "unavailable"), m.tests_failed ? `${m.tests_failed} failed, ${m.tests_skipped ?? 0} skipped` : `Verified: ${prov.freshness_status || "recorded"} · ${prov.source_commit || "untracked"}`, () => switchView("security")],
    ["Code Coverage", m.overall_coverage_percent !== null && m.overall_coverage_percent !== undefined ? `${m.overall_coverage_percent}%` : "Unavailable", m.sonar_new_coverage_percent !== null && m.sonar_new_coverage_percent !== undefined ? `Sonar new: ${m.sonar_new_coverage_percent}% · Gaps: ${m.coverage_gaps_count ?? 0}` : `Gaps: ${m.coverage_gaps_count ?? 0}`, () => switchView("security")],
    ["SonarQube Gates", `Local: ${gateLocal.status || "unavailable"}`, `Cloud: ${gateCloud.status || "not_configured"}`, () => switchView("security")],
    ["Engineering Tasks", `${m.completed_tasks ?? 0} done · ${m.pending_tasks ?? 0} pending`, `Approvals: ${m.pending_human_approvals ?? 0} · Blocked: ${(m.failed_tasks ?? 0) + (m.blocked_tasks ?? 0)}`, () => { document.getElementById("task-status-filter").value = (m.pending_human_approvals ?? 0) > 0 ? "awaiting_human_approval" : "all"; switchView("tasks"); renderTasks(snap); }],
    ["AI Budget & Recovery", `Used O ${omega.used ?? 0}/${omega.effective_limit ?? 12} · T ${tirion.used ?? 0}/${tirion.effective_limit ?? 12}`, `Remaining: O ${omega.remaining ?? 0} · T ${tirion.remaining ?? 0} · Recoveries: ${m.recovery_count ?? 0}`, () => switchView("budget")],
  ];
  const kpiHost = document.getElementById("overview-kpis");
  clearNode(kpiHost);
  for (const [label, value, note, action] of kpis) {
    kpiHost.append(el("button", { type: "button", class: "card kpi-card is-clickable", onclick: action }, [el("p", { class: "kpi-label", text: label }), el("p", { class: "kpi-value", text: value }), el("p", { class: "kpi-note", text: note })]));
  }

  const chartCard = document.getElementById("overview-chart-card");
  clearNode(chartCard);
  const obs = filterBySessionAndRange(snap.telemetry_history || [], "timestamp");
  chartCard.append(
    el("div", { class: "card-head" }, [
      el("h2", { text: "Telemetry Observations" }),
      el("div", { class: "segmented", role: "group", "aria-label": "Select telemetry metric" }, [["coverage_percent", "Coverage %"], ["tests_passed", "Tests Passed"], ["ruff_findings", "Ruff Findings"]].map(([k, lbl]) =>
        el("button", { type: "button", class: "seg-btn", "aria-pressed": state.chartMetric === k ? "true" : "false", text: lbl, onclick: () => { state.chartMetric = k; renderOverview(snap); } })
      )),
    ]),
    buildMetricChart(obs, state.chartMetric)
  );

  const qualCard = document.getElementById("overview-quality-card");
  clearNode(qualCard);
  const conds = gateLocal.quality_gate?.conditions || [];
  qualCard.append(
    el("h2", { text: "Test & Quality Gate Breakdown" }),
    buildSvgStackedBar(
      m.tests_total
        ? [{ value: m.tests_passed || 0, color: "#34d399" }, { value: m.tests_failed || 0, color: "#f87171" }, { value: m.tests_skipped || 0, color: "#fbbf24" }]
        : [{ value: 1, color: "#334155" }],
      "Test breakdown bar"
    ),
    kvList([
      ["Passed / Failed / Skipped", m.tests_total !== null && m.tests_total !== undefined ? `${m.tests_passed ?? 0} / ${m.tests_failed ?? 0} / ${m.tests_skipped ?? 0}` : "Unavailable"],
      ["Local SonarQube Gate", badgeFor(gateLocal.status || "unavailable")],
      ["Cloud SonarQube Gate", badgeFor(gateCloud.status || "not_configured")],
      ["MQR Sec / Rel / Maint", `${m.security_findings_count ?? "—"} / ${m.reliability_findings_count ?? "—"} / ${m.maintainability_findings_count ?? "—"}`],
    ]),
    conds.length
      ? el("ul", { class: "timeline" }, conds.slice(0, 4).map((c) => el("li", { class: "timeline-item" }, [el("strong", { text: c.metric }), ` ${c.actual || "—"} (${c.comparator || ""} ${c.threshold || ""}) `, badgeFor(c.status)])))
      : el("p", { class: "meta-text", text: "No active local quality gate condition details captured." })
  );

  const repoCard = document.getElementById("overview-repo-card"), repo = snap.repository_workspace;
  clearNode(repoCard);
  repoCard.append(
    el("h2", { text: "Repository Workspace" }),
    repo
      ? kvList([
          ["Repository", `${repo.repo_id} (${repo.adapter})`],
          ["Branch / Commit", `${repo.git?.branch || "—"} · ${String(repo.git?.commit || "").slice(0, 10) || "unborn"}`],
          ["Working Tree", repo.git?.is_git ? (repo.git?.dirty ? "Dirty working tree" : "Clean") : "Non-Git snapshot"],
          ["Tests / Languages", `${repo.test_framework || "none"} · ${(repo.languages || []).join(", ")}`],
          ["Write Boundaries", (repo.write_boundaries || []).join(", ") || "Restricted"],
        ])
      : el("p", { class: "meta-text", text: "No repository formally onboarded yet. Run: python run_onboarding.py --path ." })
  );

  const funnelCard = document.getElementById("overview-funnel-card"), fn = snap.engineering_intelligence?.outcomes_funnel || {};
  clearNode(funnelCard);
  funnelCard.append(
    el("h2", { text: "Autonomous Engineering Funnel" }),
    el("div", { class: "funnel-row" }, [
      ["Discovered", fn.discovered ?? 0],
      ["Investigated", fn.investigated ?? 0],
      ["Proposed", fn.proposed ?? 0],
      ["Verified", fn.verified ?? 0],
      ["Awaiting Review", fn.awaiting_approval ?? 0],
      ["Applied", fn.applied ?? 0],
    ].map(([lbl, cnt]) => el("div", { class: "funnel-step" }, [el("span", { class: "meta-text", text: lbl }), el("strong", { text: String(cnt) })])))
  );

  const sessionCard = document.getElementById("overview-session-card");
  clearNode(sessionCard);
  sessionCard.append(el("h2", { text: "Session & Metric Provenance" }), kvList([
    ["Session ID", el("span", { class: "mono", text: s.session_id || "Not started" })],
    ["Latest Run Duration", `${formatDuration(s.elapsed_seconds)} (${humanLabel(s.completion_reason || "recorded")})`],
    ["All Recorded Runs", `${formatDuration(s.aggregate_elapsed_seconds ?? s.elapsed_seconds)} across ${s.session_count ?? 1} session(s)`],
    ["Telemetry Commit", `${prov.source_commit || "Unavailable"} (${prov.freshness_status || "unknown"})`],
    ["Measurement Source", prov.measurement_source || "telemetry_store"],
  ]));

  const taskDistCard = document.getElementById("overview-tasks-dist-card");
  clearNode(taskDistCard);
  const waitCnt = (snap.tasks || []).filter((t) => String(t.human_approval_status || "").includes("awaiting")).length;
  const doneCnt = (snap.tasks || []).filter((t) => t.verification_status === "completed").length;
  const otherCnt = Math.max(0, (snap.tasks || []).length - doneCnt - waitCnt);
  taskDistCard.append(
    el("h2", { text: "Task Lifecycle Distribution" }),
    buildSvgStackedBar(
      (snap.tasks || []).length
        ? [{ value: doneCnt, color: "#34d399" }, { value: waitCnt, color: "#fbbf24" }, { value: otherCnt, color: "#38bdf8" }]
        : [{ value: 1, color: "#334155" }],
      "Task lifecycle distribution bar"
    ),
    kvList([["Total Tracked", String((snap.tasks || []).length)], ["Completed", String(doneCnt)], ["Awaiting Approval", String(waitCnt)], ["Queued / Other", String(otherCnt)]])
  );

  const evCard = document.getElementById("overview-events-card");
  clearNode(evCard);
  const sig = filterBySessionAndRange(snap.recent_activity || [], "timestamp").filter((e) => e.event !== "queue_validated_offline").slice(-5).reverse();
  evCard.append(el("h2", { text: "Significant Events" }), sig.length ? el("ul", { class: "timeline" }, sig.map((e) => el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: formatShortTime(e.timestamp) }), " · ", el("strong", { text: e.event }), ` (${e.agent || "system"})`]))) : el("p", { class: "meta-text", text: "No significant non-queue events in selected filter." }));
}

function renderAgents(snap) {
  const agents = snap.agents || [], track = document.getElementById("agent-pipeline-nodes"), flowHost = document.getElementById("agent-flow-diagram");
  if (flowHost) {
    clearNode(flowHost);
    const steps = ["Orchestrator", "Investigator", "Developer", "Tester", "Reviewer", "Human Gate"];
    const flowSvg = svgEl("svg", { class: "pipeline-flow-svg", viewBox: "0 0 720 52", role: "img", "aria-label": "Connected multi-agent workflow edges" });
    steps.forEach((lbl, idx) => {
      const x = 10 + idx * 120;
      flowSvg.append(svgEl("rect", { x, y: 10, width: 96, height: 30, rx: 6, fill: "#162032", stroke: "#2dd4bf", "stroke-width": 1.2 }));
      flowSvg.append(svgEl("text", { x: x + 48, y: 29, "text-anchor": "middle", fill: "#f1f5f9", "font-size": 10.5 }, [document.createTextNode(lbl)]));
      if (idx < steps.length - 1) {
        flowSvg.append(svgEl("line", { x1: x + 96, y1: 25, x2: x + 118, y2: 25, stroke: "#38bdf8", "stroke-width": 1.8 }));
        flowSvg.append(svgEl("polygon", { points: `${x + 114},21 ${x + 120},25 ${x + 114},29`, fill: "#38bdf8" }));
      }
    });
    flowHost.append(flowSvg);
  }
  clearNode(track);
  for (const ag of agents) {
    track.append(el("button", {
      type: "button", class: `agent-node${ag.status === "running" ? " is-running" : ""}`,
      "aria-pressed": state.selectedAgentId === ag.id ? "true" : "false",
      onclick: () => { state.selectedAgentId = ag.id; renderAgents(snap); },
    }, [el("div", { class: "agent-node-head" }, [el("strong", { text: ag.name }), el("span", { class: "status-dot", "aria-hidden": "true" })]), el("span", { class: "meta-text", text: ag.runtime }), badgeFor(ag.status)]));
  }
  track.append(el("div", { class: "agent-node" }, [el("div", { class: "agent-node-head" }, [el("strong", { text: "Human Approval" })]), el("span", { class: "meta-text", text: "Mandatory Operator Gate" }), badgeFor(`${(snap.human_approval_requirements || []).length} waiting`, "warning")]));

  const selected = agents.find((a) => a.id === state.selectedAgentId) || agents[0], detailCard = document.getElementById("agent-detail-card");
  clearNode(detailCard);
  if (selected) {
    const latest = selected.latest_outcome;
    detailCard.append(
      el("h2", { text: `${selected.name} Workflow Inspector` }),
      el("p", { class: "meta-text", text: selected.responsibility }),
      kvList([
        ["Runtime Owner", selected.runtime], ["Current State", badgeFor(selected.status)],
        ["Execution Mode", selected.execution_mode || "offline_deterministic"], ["Assigned Task", selected.sanitized_task || "None"],
        ["Workflow Run ID", el("span", { class: "mono", text: selected.workflow_run_id || "Unavailable" })],
        ["Checkpoint Sequence", String(selected.checkpoint_sequence ?? 0)], ["Stage Duration", formatDuration(selected.stage_duration_seconds)],
        ["Last Activity", selected.last_activity || "Unavailable"],
        ["Latest Outcome", latest ? `${latest.event} (${formatShortTime(latest.timestamp)})` : "None recorded"],
        ...(selected.historical_reference ? [["Historical Reference", selected.historical_reference]] : []),
      ]),
      el("h3", { text: "Agent Execution History" }),
      (selected.history || []).length ? el("ul", { class: "timeline" }, selected.history.slice().reverse().map((h) => el("li", { class: "timeline-item", text: `${formatShortTime(h.timestamp)} · ${h.event} [${h.task_id || "SYSTEM"}]` }))) : el("p", { class: "meta-text", text: "No agent execution history recorded." })
    );
  }
  const layersCard = document.getElementById("runtime-layers-card");
  clearNode(layersCard);
  layersCard.append(el("h2", { text: "Runtime Execution Distinction" }), kvList([
    ["Native Omega SDK", "Multi-agent graph orchestration, durable checkpoints, and resume"],
    ["Offline Deterministic", "Repo integrity, pytest, Ruff, coverage, and security checks without live AI"],
    ["Live Model-Assisted", "Requires explicit operator authorization and available provider allowance"],
    ["Human Approval Gate", "Mandatory local review before patch application or merge"],
  ]));
}

function renderTasks(snap) {
  const search = (document.getElementById("task-search").value || "").trim().toLowerCase();
  const statusFilter = document.getElementById("task-status-filter").value, riskFilter = document.getElementById("task-priority-filter").value;
  const filtered = (snap.tasks || []).filter((t) => {
    const vst = String(t.verification_status || "").toLowerCase();
    if (statusFilter !== "all" && vst !== statusFilter && String(t.human_approval_status || "").toLowerCase() !== statusFilter) return false;
    if (riskFilter !== "all" && !`${t.priority || ""} ${t.risk_classification || ""}`.toLowerCase().includes(riskFilter)) return false;
    if (search && ![t.task_id, t.source, t.risk_classification, t.blocking_reason, (t.approved_scope || []).join(" "), t.current_stage].join(" ").toLowerCase().includes(search)) return false;
    return true;
  });

  document.getElementById("tasks-table-wrap").hidden = state.tasksLayout !== "table";
  document.getElementById("tasks-board-wrap").hidden = state.tasksLayout !== "board";

  const tbody = document.getElementById("tasks-tbody");
  clearNode(tbody);
  if (!filtered.length) tbody.append(el("tr", {}, [el("td", { colspan: "9", text: "No engineering tasks match current filters." })]));
  else {
    for (const t of filtered) {
      const scopeTxt = (t.approved_scope || []).join(", ") || "Read-only";
      const srcCompact = String(t.source || "unknown").replace("discovery_backlog ", "");
      const prioTxt = t.priority_score !== undefined && t.priority_score !== null ? `${t.priority} · ${t.priority_score}` : (t.risk_classification || "unclassified");
      tbody.append(el("tr", {}, [
        el("th", { scope: "row", class: "nowrap" }, [el("button", { type: "button", class: "btn btn-ghost mono", text: t.task_id, onclick: () => openTaskDialog(t) })]),
        el("td", { "data-label": "Source", class: "nowrap", text: srcCompact }),
        el("td", { "data-label": "Risk", class: "nowrap", text: prioTxt }),
        el("td", { "data-label": "Agent", class: "nowrap", text: t.assigned_agent || "orchestrator" }),
        el("td", { "data-label": "Scope" }, [el("span", { class: "mono cell-ellipsis", title: scopeTxt, text: scopeTxt })]),
        el("td", { "data-label": "Stage", class: "nowrap", text: humanLabel(t.current_stage || "pending") }),
        el("td", { "data-label": "Status", class: "nowrap" }, [badgeFor(t.verification_status)]),
        el("td", { "data-label": "Approval", class: "nowrap", text: humanLabel(t.human_approval_status || "pending") }),
        el("td", { "data-label": "Updated", class: "mono nowrap", text: formatShortTime(t.updated_at) }),
      ]));
    }
  }

  const boardWrap = document.getElementById("tasks-board-wrap");
  clearNode(boardWrap);
  const cols = [
    ["Queued / Pending", (t) => ["queued", "verification_pending", "pending"].includes(t.verification_status)],
    ["In Pipeline", (t) => ["investigating", "implementing", "testing", "reviewing", "running"].includes(t.verification_status)],
    ["Awaiting Approval", (t) => ["awaiting_approval", "awaiting_human_approval"].includes(t.verification_status)],
    ["Completed", (t) => t.verification_status === "completed"],
    ["Failed / Blocked / Skipped", (t) => ["failed", "blocked", "skipped", "verification_failed"].includes(t.verification_status)],
  ];
  for (const [title, match] of cols) {
    const items = filtered.filter(match);
    const colEl = el("div", { class: "kanban-col" }, [el("div", { class: "kanban-col-head" }, [el("span", { text: title }), badgeFor(String(items.length), "neutral")])]);
    if (!items.length) colEl.append(el("p", { class: "meta-text", text: "None" }));
    else for (const t of items) colEl.append(el("button", { type: "button", class: "kanban-card", onclick: () => openTaskDialog(t) }, [el("strong", { class: "mono", text: t.task_id }), el("span", { class: "meta-text", text: t.risk_classification || "unclassified" }), badgeFor(t.verification_status), el("span", { class: "meta-text", text: `Stage: ${t.current_stage || "pending"}` })]));
    boardWrap.append(colEl);
  }
}

function openTaskDialog(task) {
  document.getElementById("task-dialog-title").textContent = `Task ${task.task_id}`;
  const body = document.getElementById("task-dialog-body");
  clearNode(body);
  body.append(
    kvList([
      ["Source", task.source], ["Risk / Priority", task.risk_classification], ["Assigned Agent", task.assigned_agent],
      ["Approved Scope", (task.approved_scope || []).join(", ") || "None"], ["Changed Files", (task.changed_files || []).join(", ") || "None"],
      ["Status", badgeFor(task.verification_status)], ["Human Approval", task.human_approval_status], ["Blocking Reason", task.blocking_reason || "None"],
      ["Workflow Run ID", el("span", { class: "mono", text: task.workflow_run_id || "Unavailable" })],
      ["Checkpoint Seq", String(task.checkpoint_sequence ?? "—")], ["Updated At", task.updated_at || "Unavailable"], ["Rollback Info", task.rollback_info || "None recorded"],
    ]),
    el("h2", { text: "Issue / Scope Evidence" }), el("pre", { class: "mono", text: JSON.stringify(task.issue_info || "None", null, 2) }),
    ...(task.proposal_summary?.diff_preview
      ? [
          el("h2", { text: "Sanitized Unified Diff Preview (Change Inspector)" }),
          ...Object.entries(task.proposal_summary.diff_preview).map(([fname, diffTxt]) =>
            el("div", {}, [el("p", { class: "meta-text mono", text: fname }), el("pre", { class: "diff-pre mono", text: diffTxt })])
          ),
        ]
      : []),
    ...(task.proposal_summary?.proposal_id
      ? [el("p", { class: "meta-text mono", text: `Operator CLI Approval: python approve_proposal.py --proposal-id ${task.proposal_summary.proposal_id} --decision approve --actor <operator>` })]
      : []),
    el("h2", { text: "Local Change Proposal Summary (CLI Operator Approval Required)" }), el("pre", { class: "mono", text: JSON.stringify(task.proposal_summary || "No local proposal staged", null, 2) })
  );
  document.getElementById("task-dialog").showModal();
}

function renderSecurity(snap) {
  const sq = snap.security_and_quality || {}, loc = sq.sonar_local || {}, cld = sq.sonar_cloud || {};
  const activeSonar = state.sonarEnvTab === "cloud" ? cld : loc, activeGate = activeSonar.quality_gate || {}, hist = activeSonar.last_verified_historical;

  const envGrid = document.getElementById("sonar-env-grid");
  clearNode(envGrid);
  envGrid.append(
    el("article", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { text: "SonarQube Quality Intelligence" }),
        el("div", { class: "segmented", role: "group", "aria-label": "SonarQube environment" }, [["local", `Local (${loc.status || "unavailable"})`], ["cloud", `Cloud (${cld.status || "not_configured"})`]].map(([k, txt]) =>
          el("button", { type: "button", class: "seg-btn", "aria-pressed": state.sonarEnvTab === k ? "true" : "false", text: txt, onclick: () => { state.sonarEnvTab = k; renderSecurity(snap); } })
        )),
      ]),
      kvList([
        ["Selected Environment", state.sonarEnvTab === "cloud" ? "Official SonarQube Cloud" : "Local SonarQube Server"],
        ["Quality Gate", badgeFor(activeSonar.status || "unavailable")], ["Raw Status", activeGate.raw_status || "Unavailable"],
        ["Project Key", activeSonar.project_key || "nightops-ai"], ["Analyzed At", activeSonar.analyzed_at || "Unavailable"],
        ["Freshness", activeSonar.available ? "Verified snapshot" : (activeSonar.note || activeSonar.recovery_hint || "Disconnected")],
      ]),
      hist ? el("p", { class: "alert-banner alert-warning", text: `DISCONNECTED: Last verified HISTORICAL local scan (${formatShortTime(hist.analyzed_at)}): ${hist.quality_gate?.status || "unknown"}.` }) : el("p", { class: "meta-text", text: sq.local_vs_cloud_note || "" }),
    ]),
    el("article", { class: "card" }, [
      el("h2", { text: "Quality Gate Conditions & Measures" }),
      (activeGate.conditions || []).length
        ? el("ul", { class: "timeline" }, activeGate.conditions.map((c) => el("li", { class: "timeline-item" }, [el("strong", { text: c.metric }), ` = ${c.actual || "—"} (target ${c.comparator || ""} ${c.threshold || ""}) `, badgeFor(c.status)])))
        : el("p", { class: "meta-text", text: "No gate condition measurements returned for this environment." }),
      kvList([
        ["Overall Coverage", sq.coverage?.percent !== null && sq.coverage?.percent !== undefined ? `${sq.coverage.percent}%` : "Unavailable"],
        ["New-Code Coverage", activeSonar.new_measures?.new_coverage ? `${activeSonar.new_measures.new_coverage}%` : "Unavailable"],
        ["Duplication (New)", activeSonar.new_measures?.new_duplicated_lines_density !== undefined ? `${activeSonar.new_measures.new_duplicated_lines_density}%` : "Unavailable"],
      ]),
    ])
  );

  const classGrid = document.getElementById("sonar-classification-grid"), mqr = activeSonar.issues?.mqr_counts || {}, leg = activeSonar.issues?.legacy_counts || {};
  clearNode(classGrid);
  classGrid.append(
    el("article", { class: "card" }, [el("h2", { text: "MQR Impact Classification" }), kvList([
      ["Security Impacts", String(mqr.quality?.SECURITY ?? 0)], ["Reliability Impacts", String(mqr.quality?.RELIABILITY ?? 0)],
      ["Maintainability Impacts", String(mqr.quality?.MAINTAINABILITY ?? 0)], ["MQR Severity (H/M/L)", `${mqr.severity?.HIGH ?? 0} / ${mqr.severity?.MEDIUM ?? 0} / ${mqr.severity?.LOW ?? 0}`],
    ]), el("p", { class: "meta-text", text: sq.mqr_vs_legacy_note || "" })]),
    el("article", { class: "card" }, [el("h2", { text: "Legacy SonarQube Classification" }), kvList([
      ["Vulnerabilities", String(leg.type?.VULNERABILITY ?? 0)], ["Bugs", String(leg.type?.BUG ?? 0)],
      ["Code Smells", String(leg.type?.CODE_SMELL ?? 0)], ["Security Hotspots", String(leg.type?.SECURITY_HOTSPOT ?? 0)],
    ])])
  );

  const g1 = document.getElementById("security-primary-grid");
  clearNode(g1);
  g1.append(
    el("article", { class: "card" }, [el("h2", { text: "Deterministic Verification" }), kvList([
      ["Unit Tests", badgeFor(sq.tests?.status || "unavailable")],
      ["Counts (P/F/S)", sq.tests?.total !== null && sq.tests?.total !== undefined ? `${sq.tests.passed ?? 0}/${sq.tests.failed ?? 0}/${sq.tests.skipped ?? 0}` : "Unavailable"],
      ["Ruff Lint", badgeFor(sq.lint?.status || "unavailable")], ["Filesystem Checks", badgeFor(sq.filesystem_checks?.status || "verification_pending")],
    ])]),
    el("article", { class: "card" }, [el("h2", { text: "Security Policy & Rollback Guardrails" }), kvList([
      ["Reviewer Static Gate", badgeFor(sq.reviewer_findings?.status || "unavailable")], ["Rejected Changes", String(sq.rejected_unauthorized_changes ?? 0)],
      ["Protected Path Violations", String(sq.protected_path_violations ?? 0)], ["Unresolved TX Journal", sq.tx_journal_unresolved ? badgeFor("recovery_required") : badgeFor("clean", "success")],
    ]), el("p", { class: "meta-text", text: sq.reviewer_findings?.disclaimer || "" })])
  );

  const findingsCard = document.getElementById("discovered-findings-card"), findingsList = snap.engineering_intelligence?.findings || [];
  if (findingsCard) {
    clearNode(findingsCard);
    findingsCard.append(
      el("h2", { text: `Discovered Engineering Intelligence (${findingsList.length})` }),
      findingsList.length
        ? renderTableRegion("Discovered findings", ["Finding ID", "Classification", "Severity", "File / Target", "Recommended Action"], findingsList.slice(0, 20).map((f) =>
            el("tr", {}, [
              el("th", { scope: "row", class: "mono", text: f.finding_id }),
              el("td", { "data-label": "Classification" }, [badgeFor(f.classification)]),
              el("td", { "data-label": "Severity" }, [badgeFor(f.severity)]),
              el("td", { "data-label": "File", class: "mono", text: f.affected_file || "—" }),
              el("td", { "data-label": "Action", text: f.recommended_action || f.estimated_impact || "—" }),
            ])
          ))
        : el("p", { class: "meta-text", text: "No repository discovery scan recorded yet." })
    );
  }

  const issuesCard = document.getElementById("sonar-issues-card"), allIssues = activeSonar.issues?.items || [];
  const renderIssuesTable = () => {
    const host = document.getElementById("sonar-issues-table-host");
    if (!host) return;
    clearNode(host);
    const filtered = allIssues.filter((it) => (state.sonarSeverityFilter === "all" || String(it.severity || "").toUpperCase() === state.sonarSeverityFilter) && (!state.sonarIssueSearch || `${it.rule} ${it.file_path} ${it.description} ${it.category}`.toLowerCase().includes(state.sonarIssueSearch)));
    if (!filtered.length) host.append(el("p", { class: "meta-text", text: activeSonar.available ? "Zero open SonarQube issues match filters." : "SonarQube issues unavailable while disconnected." }));
    else host.append(renderTableRegion("SonarQube issues", ["Rule", "Severity", "File", "Line", "Message"], filtered.map((it) => el("tr", {}, [el("th", { scope: "row", class: "mono", text: it.rule }), el("td", { "data-label": "Severity" }, [badgeFor(it.severity)]), el("td", { "data-label": "File", class: "mono", text: it.file_path || "—" }), el("td", { "data-label": "Line", text: it.line ?? "—" }), el("td", { "data-label": "Message", text: it.description || "—" })]))));
  };
  if (!document.getElementById("sonar-issues-table-host") || issuesCard.dataset.envRendered !== state.sonarEnvTab) {
    clearNode(issuesCard);
    issuesCard.dataset.envRendered = state.sonarEnvTab;
    issuesCard.append(el("div", { class: "toolbar" }, [
      el("h2", { text: `SonarQube Issues (${activeSonar.issues?.total ?? 0})` }),
      el("div", { class: "field-group grow" }, [el("label", { for: "sonar-issue-search", text: "Search issues" }), el("input", { id: "sonar-issue-search", type: "search", value: state.sonarIssueSearch, placeholder: "Rule, file path, message", oninput: (e) => { state.sonarIssueSearch = e.target.value.trim().toLowerCase(); renderIssuesTable(); } })]),
      el("div", { class: "field-group" }, [el("label", { for: "sonar-sev-filter", text: "Severity" }), el("select", { id: "sonar-sev-filter", onchange: (e) => { state.sonarSeverityFilter = e.target.value; renderIssuesTable(); } }, ["all", "BLOCKER", "CRITICAL", "HIGH", "MAJOR", "MEDIUM", "MINOR", "LOW", "INFO"].map((opt) => el("option", { value: opt, text: opt === "all" ? "All severities" : opt, selected: state.sonarSeverityFilter === opt })))]),
    ]), el("div", { id: "sonar-issues-table-host" }));
  }
  renderIssuesTable();

  const gapsCard = document.getElementById("coverage-gaps-card"), gaps = sq.coverage_gaps || [];
  clearNode(gapsCard);
  gapsCard.append(el("h2", { text: `File-Level Coverage Gaps (${gaps.length})` }), gaps.length ? renderTableRegion("File coverage gaps", ["Module", "Coverage %", "Missed Lines", "Valid Lines"], gaps.slice(0, 20).map((g) => el("tr", {}, [el("th", { scope: "row", class: "mono", text: g.file }), el("td", { "data-label": "Coverage", text: `${g.coverage}%` }), el("td", { "data-label": "Missed", text: String(g.lines_missed ?? 0) }), el("td", { "data-label": "Valid", text: String(g.lines_valid ?? 0) })]))) : el("p", { class: "meta-text", text: "No file-level coverage gap data recorded yet." }));
}

function renderRecovery(snap) {
  const rc = snap.recovery_center || {}, tx = rc.transaction_status || {}, kpiHost = document.getElementById("recovery-kpis");
  clearNode(kpiHost);
  for (const [label, val] of [["Completed Stages", String((rc.completed_stages || []).length)], ["Interrupted Stage", rc.interrupted_stage || "None"], ["Observed Interruptions", String((rc.observed_interruptions || []).length)], ["Duplicates Prevented", String(rc.duplicate_execution_prevented_count ?? 0)]]) {
    kpiHost.append(el("article", { class: "card kpi-card" }, [el("p", { class: "kpi-label", text: label }), el("p", { class: "kpi-value", text: val })]));
  }
  const cp = rc.latest_checkpoint, cpCard = document.getElementById("recovery-checkpoint-card"), tiers = rc.verification_tiers || {}, tiersCard = document.getElementById("recovery-tiers-card");
  clearNode(cpCard); clearNode(tiersCard);
  cpCard.append(el("h2", { text: "Checkpoint & Transaction Journal Status" }), kvList([
    ["Checkpoint File", el("span", { class: "mono", text: cp?.file || "None persisted" })], ["Checkpoint Sequence", String(cp?.checkpoint_sequence ?? 0)],
    ["Workflow Run ID", el("span", { class: "mono", text: cp?.workflow_run_id || "None" })],
    ["TX Journal State", tx.tx_journal_present ? badgeFor("recovery_required") : badgeFor("clean", "success")],
    ["Preserved Restart Backup", el("span", { class: "mono", text: rc.preserved_interruption_backup || "None referenced" })],
  ]));
  tiersCard.append(el("h2", { text: "Recovery Verification Classification" }), kvList([
    ["Omega Offline Resume", badgeFor(tiers.live_omega_native_recovery || "pending")],
    ["Python Subprocess Kill", badgeFor(tiers.python_subprocess_recovery || "unknown", "accent")],
    ["Mocked Unit Tests", badgeFor(tiers.mocked_unit_recovery_tests || "unknown", "accent")],
  ]), el("p", { class: "meta-text", text: rc.safety_note || "" }));

  const tlCard = document.getElementById("recovery-timeline-card"), events = filterBySessionAndRange(rc.recovery_timeline || [], "timestamp"), interrupts = rc.observed_interruptions || [];
  clearNode(tlCard);
  tlCard.append(el("h2", { text: "Recovery & Interruption Timeline" }));
  if (!events.length && !interrupts.length) { tlCard.append(el("p", { class: "meta-text", text: "No recovery events recorded in selected window." })); return; }
  const tl = el("ul", { class: "timeline" });
  for (const intr of interrupts) tl.append(el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: intr.ended_at || intr.started_at || "—" }), " · ", badgeFor("observed_interruption", "warning"), ` ${intr.session_key}: ended unexpectedly (${intr.event_count} events).`]));
  for (const ev of events.slice().reverse()) tl.append(el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: formatShortTime(ev.timestamp) }), " · ", el("strong", { text: ev.event || "event" }), ` [${ev.task_id || "SYSTEM"}] ${ev.details || ""}`]));
  tlCard.append(tl);
}

function renderMorningReport(report) {
  if (!report) return;
  const ov = report.session_overview || {}, dur = report.execution_duration || {}, backlog = report.remaining_backlog || {}, refs = report.evidence_references || {};
  document.getElementById("report-meta").textContent = `Generated: ${report.generated_at || "unavailable"} | Session: ${ov.session_id || "unavailable"} | Full 6h: ${ov.full_six_hour_completed ? "Yes" : "No"}`;
  const body = document.getElementById("morning-report-body");
  clearNode(body);
  for (const [heading, content] of [
    ["Session & Execution Summary", kvList([["Overall State", badgeFor(ov.overall_state || "unavailable")], ["Started", dur.started_at || "Unavailable"], ["Elapsed", formatDuration(dur.elapsed_seconds)], ["6-Hour Completion", ov.full_six_hour_completed ? "Completed >= 6h" : "Incomplete / Bounded Smoke"], ["Operating Mode", report.operating_mode || "unavailable"]])],
    ["Work Outcomes & Approvals", kvList([["Investigations Completed", (report.investigations_completed || []).join(", ") || "None"], ["Applied Changes", (report.applied_changes || []).join(", ") || "None (proposed only)"], ["Rejected Proposals", (report.rejected_proposals || []).join(", ") || "None"], ["Pending Approvals", (report.pending_approvals || []).join(", ") || "None"], ["Findings / Proposals", `${report.findings_discovered_count ?? 0} discovered · ${(report.changes_proposed || []).length} staged`]])],
    ["Quality, Security & AI Usage", kvList([["Tests", badgeFor(report.tests_executed?.status || "unavailable")], ["Coverage", report.coverage_summary?.percent !== null && report.coverage_summary?.percent !== undefined ? `${report.coverage_summary.percent}%` : "Unavailable"], ["Local SonarQube", badgeFor(report.quality_gate_results?.status || "unavailable")], ["Cloud SonarQube", badgeFor(report.sonar_cloud_status?.status || "not_configured")], ["Recovery Events", String((report.recovery_events || []).length)]])],
    ["Backlog, Evidence References & Next Actions", el("div", {}, [kvList([["Latest Checkpoint", refs.latest_checkpoint || "None"], ["Restart Backup", refs.preserved_interruption_backup || "None"], ["Workload Findings", String((backlog.workload_findings || []).length)]]), el("h3", { text: "Recommended Next Actions" }), el("ul", {}, (report.recommended_next_actions || []).map((a) => el("li", { text: a }))), el("h3", { text: "Known Limitations" }), el("ul", { class: "meta-text" }, (report.known_limitations || []).map((l) => el("li", { text: l })))])],
  ]) body.append(el("section", { class: "report-section" }, [el("h2", { text: heading }), content]));
}

function getFilteredLogs(payload) {
  const events = filterBySessionAndRange(payload.events || [], "timestamp");
  const tf = (document.getElementById("log-task-filter").value || "").trim().toLowerCase(), df = (document.getElementById("log-date-from").value || "").trim();
  const sq = (document.getElementById("log-search").value || "").trim().toLowerCase(), ag = document.getElementById("log-agent-filter").value.toLowerCase(), sv = document.getElementById("log-severity-filter").value.toLowerCase();
  return events.filter((ev) => (!ag || String(ev.agent || "").toLowerCase() === ag) && (!sv || String(ev.severity || "").toLowerCase() === sv) && (!tf || String(ev.task_id || "").toLowerCase().includes(tf)) && (!df || String(ev.timestamp || "").slice(0, 10) >= df) && (!sq || `${ev.task_id} ${ev.event} ${ev.agent} ${ev.details || ""}`.toLowerCase().includes(sq)));
}

function renderLogs(payload) {
  const tbody = document.getElementById("logs-tbody");
  clearNode(tbody);
  const all = getFilteredLogs(payload).slice().reverse(), pageSize = 25, totalPages = Math.max(1, Math.ceil(all.length / pageSize));
  state.logsPage = Math.max(0, Math.min(state.logsPage, totalPages - 1));
  const slice = all.slice(state.logsPage * pageSize, (state.logsPage + 1) * pageSize);

  document.getElementById("logs-meta").textContent = `Showing ${slice.length} of ${all.length} matched events${payload.truncated ? " (capped at 200)" : ""}`;
  document.getElementById("logs-page-info").textContent = `Page ${state.logsPage + 1} / ${totalPages}`;
  document.getElementById("logs-prev-btn").disabled = state.logsPage === 0;
  document.getElementById("logs-next-btn").disabled = state.logsPage >= totalPages - 1;

  if (!slice.length) { tbody.append(el("tr", {}, [el("td", { colspan: "6", text: "No audit events match current filters." })])); return; }
  slice.forEach((ev, i) => {
    const key = `${ev.timestamp || ""}-${ev.task_id || ""}-${ev.event || ""}-${i}`, open = state.expandedLogKeys.has(key);
    const out = ev.details || ev.human_approval_status || ev.rollback_outcome || "—";
    tbody.append(el("tr", {}, [
      el("th", { scope: "row", class: "mono", text: formatShortTime(ev.timestamp) }),
      el("td", { "data-label": "Agent", text: ev.agent || "system" }),
      el("td", { "data-label": "Task ID", class: "mono", text: ev.task_id || "—" }),
      el("td", { "data-label": "Event", class: "mono", text: ev.event || "unknown" }),
      el("td", { "data-label": "Severity" }, [badgeFor(ev.severity || "info")]),
      el("td", { "data-label": "Outcome" }, [el("div", { class: "button-row" }, [
        el("span", { text: String(out).slice(0, 75) }),
        el("button", { type: "button", class: "btn btn-ghost", text: open ? "Hide" : "Inspect", "aria-expanded": open ? "true" : "false", onclick: () => { if (open) state.expandedLogKeys.delete(key); else state.expandedLogKeys.add(key); renderLogs(payload); } }),
        el("button", { type: "button", class: "btn btn-ghost", text: "Copy", onclick: async () => { try { await navigator.clipboard.writeText(JSON.stringify(ev, null, 2)); announce("Copied."); } catch (_e) { announce("Clipboard unavailable."); } } }),
      ])]),
    ]));
    if (open) tbody.append(el("tr", { class: "log-detail-row" }, [el("td", { colspan: "6" }, [el("pre", { class: "log-detail-pre mono", text: JSON.stringify(ev, null, 2) })])]));
  });
}

function renderBudget(b) {
  if (!b) return;
  const host = document.getElementById("budget-cards");
  clearNode(host);
  for (const [name, p] of Object.entries(b.providers || {})) {
    const eff = Math.max(1, p.effective_limit || 12), pct = Math.min(100, Math.round(((p.used || 0) / eff) * 100));
    const meterColor = pct >= 90 ? "#f87171" : pct >= 70 ? "#fbbf24" : "#2dd4bf";
    host.append(el("article", { class: "card" }, [
      el("h2", { text: `${name.toUpperCase()} Application Counter` }),
      el("p", { class: "kpi-value", text: `${p.used ?? 0} / ${eff} (${pct}%)` }),
      buildSvgMeter(pct, meterColor, `${name} invocation allowance ${pct}% consumed`),
      kvList([["Remaining Allowance", `${p.remaining ?? 0} remaining`], ["Consumed Invocations", `${p.used ?? 0} / ${eff}`], ["Base + Authorized Extra", `${p.base_limit ?? 12} + ${p.authorized_extra ?? 0}`], ["Model Requests", String(p.model_requests_display ?? p.model_requests ?? 0)], ["Provider Degraded", p.provider_degraded ? badgeFor("degraded", "critical") : badgeFor("normal", "success")]]),
    ]));
  }
  const details = document.getElementById("budget-details-card"), resCard = document.getElementById("host-resources-card"), res = b.host_resources || {};
  clearNode(details); clearNode(resCard);
  details.append(el("h2", { text: "Invocation vs. Provider Quota Boundaries" }), kvList([
    ["Operating Mode", badgeFor(b.operating_mode || "not_initialized")], ["Unsettled Reservations", String(b.unsettled_reservations ?? 0)],
    ["Historical Counters", `Omega ${b.historical_baseline?.omega || "12/12"}, Tirion ${b.historical_baseline?.tirion || "8/12"}`],
    ["Operator Boundary", "Budget resets/increases disabled in browser; require CLI authorization."],
  ]), el("p", { class: "meta-text", text: b.billing_disclaimer || "" }));
  const fsLabel = res.filesystem_label || "Workspace Filesystem";
  resCard.append(el("h2", { text: "Host Runtime Resources (Read-Only Stdlib)" }), kvList([
    ["Platform", res.is_wsl ? `${res.platform || "posix"} (WSL2 Container)` : (res.platform || "Unavailable")],
    [fsLabel, res.disk_used_percent !== null && res.disk_used_percent !== undefined ? `${res.disk_used_percent}% (${res.disk_free_gb} GiB free / ${res.disk_total_gb} GiB)` : "Unavailable"],
    ["Memory Used", res.memory_used_percent !== null && res.memory_used_percent !== undefined ? `${res.memory_used_percent}% (${res.memory_available_mb} MiB free)` : "Unavailable"],
    ["CPU Load (1m)", res.load_avg_1m !== null && res.load_avg_1m !== undefined ? String(res.load_avg_1m) : "Unavailable"],
    ["Scope Note", res.is_wsl ? "Virtual WSL rootfs capacity (not physical laptop SSD size)" : (res.source || "stdlib_readonly")],
  ]));
}

function renderGlobalSearch() {
  const q = (document.getElementById("global-search").value || "").trim().toLowerCase(), host = document.getElementById("global-search-results");
  if (!q || !state.snapshot) { host.hidden = true; clearNode(host); return; }
  const matches = [];
  for (const t of state.snapshot.tasks || []) if (`${t.task_id} ${t.risk_classification} ${(t.approved_scope || []).join(" ")}`.toLowerCase().includes(q)) matches.push({ kind: "Task", label: `${t.task_id} (${t.verification_status})`, view: "tasks", run: () => openTaskDialog(t) });
  for (const iss of state.snapshot.security_and_quality?.sonar_local?.issues?.items || []) if (`${iss.rule} ${iss.file_path} ${iss.description}`.toLowerCase().includes(q)) matches.push({ kind: "SonarQube", label: `${iss.rule} · ${iss.file_path}`, view: "security" });
  for (const ev of state.snapshot.recent_activity || []) if (`${ev.task_id} ${ev.event} ${ev.details || ""}`.toLowerCase().includes(q)) matches.push({ kind: "Event", label: `${ev.event} [${ev.task_id || "SYSTEM"}]`, view: "logs" });

  clearNode(host);
  host.hidden = false;
  host.append(
    el("div", { class: "card-head" }, [el("strong", { text: `Matches for "${q}" (${matches.length})` }), el("button", { type: "button", class: "btn btn-ghost", text: "Clear", onclick: () => { document.getElementById("global-search").value = ""; renderGlobalSearch(); } })]),
    matches.length ? el("ul", { class: "search-results-list" }, matches.slice(0, 6).map((m) => el("li", {}, [el("button", { type: "button", class: "btn btn-ghost", text: `[${m.kind}] ${m.label}`, onclick: () => { switchView(m.view); if (m.run) m.run(); } })]))) : el("p", { class: "meta-text", text: "No matching tasks, issues, or events." })
  );
}

async function fetchJson(path, signal) {
  const res = await fetch(path, { headers: { Accept: "application/json" }, cache: "no-store", signal });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function refreshData() {
  if (state.inFlight) state.inFlight.abort();
  state.inFlight = new AbortController();
  try {
    const snap = await fetchJson(`/api/snapshot${state.previewQuery}`, state.inFlight.signal);
    showAlert(""); renderAll(snap);
  } catch (err) {
    if (err.name !== "AbortError") { replaceBadge("connection-status-pill", "disconnected", "critical"); showAlert(`Unable to load live telemetry (${err.message}).`); }
  } finally { state.inFlight = null; }
}

async function refreshActivity() {
  const q = new URLSearchParams({ limit: "200" });
  if (state.previewQuery) q.set("preview", "demo");
  for (const [param, id] of [["agent", "log-agent-filter"], ["severity", "log-severity-filter"], ["task", "log-task-filter"], ["q", "log-search"]]) {
    const val = document.getElementById(id).value.trim(); if (val) q.set(param, val);
  }
  try { const payload = await fetchJson(`/api/activity?${q.toString()}`); state.activityPayload = payload; renderLogs(payload); }
  catch (err) { showAlert(`Unable to load activity logs (${err.message}).`); }
}

function downloadBlob(filename, content, mimeType) {
  const url = URL.createObjectURL(new Blob([content], { type: mimeType })), a = el("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}

async function exportReportFormat(fmt, filename, mime) {
  const q = `?format=${fmt}${state.previewQuery ? "&preview=demo" : ""}`;
  const res = await fetch(`/api/morning-report${q}`, { cache: "no-store" });
  if (res.ok) downloadBlob(filename, await res.text(), mime);
}

function setupDialogs() {
  document.getElementById("stop-info-btn").addEventListener("click", () => {
    const ec = state.snapshot?.emergency_control || {}, body = document.getElementById("stop-dialog-body");
    clearNode(body);
    body.append(kvList([
      ["Emergency STOP Active", ec.stop_active ? badgeFor("cancelled") : badgeFor("inactive", "neutral")],
      ["Control File", el("span", { class: "mono", text: ec.stop_file || "logs/STOP" })],
      ["Ubuntu Command", el("span", { class: "mono", text: "touch logs/STOP" })],
      ["Windows PowerShell", el("span", { class: "mono", text: "New-Item logs\\STOP -ItemType File" })],
    ]), el("p", { class: "meta-text", text: "Dashboard is strictly read-only and never modifies or clears STOP files." }));
    document.getElementById("stop-dialog").showModal();
  });
  for (const closeBtn of document.querySelectorAll("[data-close-dialog]")) closeBtn.addEventListener("click", () => document.getElementById(closeBtn.dataset.closeDialog).close());
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e, d) => { const r = d.getBoundingClientRect(); return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom; };
    for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
      let downOut = false;
      dialog.addEventListener("pointerdown", (e) => { downOut = outside(e, dialog); });
      dialog.addEventListener("pointerup", (e) => { if (downOut && outside(e, dialog)) dialog.close(); });
    }
  }
}

function setupPolling() {
  const stop = () => { if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; } };
  const start = () => { stop(); if (state.autoRefresh && !document.hidden) state.pollTimer = setInterval(refreshData, 15000); };
  document.getElementById("polling-toggle-btn").addEventListener("click", (e) => {
    state.autoRefresh = !state.autoRefresh;
    e.currentTarget.textContent = state.autoRefresh ? "Auto-Refresh: On" : "Auto-Refresh: Off";
    e.currentTarget.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");
    start();
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); else { void refreshData(); start(); } });
  start();
}

function init() {
  const frame = document.getElementById("app-frame"), collapseBtn = document.getElementById("sidebar-collapse-btn");
  try { if (localStorage.getItem("nightops-sidebar-collapsed") === "true") { frame.classList.add("is-collapsed"); collapseBtn.setAttribute("aria-expanded", "false"); } } catch (_e) { /* storage disabled */ }
  collapseBtn.addEventListener("click", () => {
    const collapsed = frame.classList.toggle("is-collapsed");
    collapseBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
    try { localStorage.setItem("nightops-sidebar-collapsed", String(collapsed)); } catch (_e) { /* storage disabled */ }
  });
  document.getElementById("mobile-nav-btn").addEventListener("click", () => setMobileNavOpen(!document.getElementById("app-sidebar").classList.contains("is-open")));
  document.getElementById("mobile-backdrop").addEventListener("click", () => setMobileNavOpen(false));

  let savedTheme = "dark";
  try { savedTheme = localStorage.getItem("nightops-color-scheme") || "dark"; } catch (_e) { savedTheme = "dark"; }
  applyThemePreference(savedTheme, { persist: false });
  document.getElementById("theme-select").addEventListener("change", (e) => applyThemePreference(e.target.value, { persist: true }));
  window.addEventListener("storage", (e) => { if (e.key === "nightops-color-scheme") applyThemePreference(e.newValue || "dark", { persist: false }); });

  const navButtons = Array.from(document.querySelectorAll("#nav-buttons .nav-btn"));
  navButtons.forEach((btn, idx) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowRight") { e.preventDefault(); navButtons[(idx + 1) % navButtons.length].focus(); }
      else if (e.key === "ArrowUp" || e.key === "ArrowLeft") { e.preventDefault(); navButtons[(idx - 1 + navButtons.length) % navButtons.length].focus(); }
    });
  });

  document.getElementById("manual-refresh-btn").addEventListener("click", refreshData);
  document.getElementById("session-select").addEventListener("change", (e) => { state.selectedSessionKey = e.target.value; if (state.snapshot) renderAll(state.snapshot); });
  document.getElementById("time-range-select").addEventListener("change", (e) => { state.timeRange = e.target.value; if (state.snapshot) renderAll(state.snapshot); });
  document.getElementById("global-search").addEventListener("input", renderGlobalSearch);

  for (const [btnId, layout] of [["tasks-view-table-btn", "table"], ["tasks-view-board-btn", "board"]]) {
    document.getElementById(btnId).addEventListener("click", () => {
      state.tasksLayout = layout;
      document.getElementById("tasks-view-table-btn").setAttribute("aria-pressed", layout === "table" ? "true" : "false");
      document.getElementById("tasks-view-board-btn").setAttribute("aria-pressed", layout === "board" ? "true" : "false");
      if (state.snapshot) renderTasks(state.snapshot);
    });
  }
  for (const id of ["task-search", "task-status-filter", "task-priority-filter"]) document.getElementById(id).addEventListener("input", () => state.snapshot && renderTasks(state.snapshot));
  for (const id of ["log-search", "log-agent-filter", "log-severity-filter", "log-task-filter", "log-date-from"]) document.getElementById(id).addEventListener("input", () => { state.logsPage = 0; void refreshActivity(); });
  document.getElementById("logs-prev-btn").addEventListener("click", () => { if (state.logsPage > 0) { state.logsPage -= 1; renderLogs(state.activityPayload || { events: state.snapshot?.recent_activity || [] }); } });
  document.getElementById("logs-next-btn").addEventListener("click", () => { state.logsPage += 1; renderLogs(state.activityPayload || { events: state.snapshot?.recent_activity || [] }); });
  document.getElementById("export-logs-json-btn").addEventListener("click", () => downloadBlob("nightops-activity-sanitized.json", JSON.stringify(getFilteredLogs(state.activityPayload || { events: state.snapshot?.recent_activity || [] }), null, 2), "application/json;charset=utf-8"));
  document.getElementById("export-logs-csv-btn").addEventListener("click", () => {
    const rows = [["timestamp", "agent", "task_id", "event", "severity", "details"], ...getFilteredLogs(state.activityPayload || { events: state.snapshot?.recent_activity || [] }).map((ev) => [ev.timestamp, ev.agent, ev.task_id, ev.event, ev.severity, ev.details || ev.human_approval_status || ""])];
    downloadBlob("nightops-activity-sanitized.csv", rows.map((r) => r.map(csvSafeCell).join(",")).join("\n") + "\n", "text/csv;charset=utf-8");
  });

  document.getElementById("copy-report-btn").addEventListener("click", async () => {
    if (!state.snapshot?.morning_report) return;
    const r = state.snapshot.morning_report;
    try { await navigator.clipboard.writeText(`NIGHTOPS AI Morning Report | State: ${r.session_overview?.overall_state} | Elapsed: ${formatDuration(r.execution_duration?.elapsed_seconds)} | Tests: ${r.tests_executed?.status} | Local SonarQube: ${r.quality_gate_results?.status}`); announce("Summary copied."); } catch (_e) { announce("Clipboard unavailable."); }
  });
  document.getElementById("export-json-btn").addEventListener("click", () => state.snapshot?.morning_report && downloadBlob("nightops-morning-report.json", JSON.stringify(state.snapshot.morning_report, null, 2), "application/json;charset=utf-8"));
  document.getElementById("export-md-btn").addEventListener("click", () => void exportReportFormat("markdown", "nightops-morning-report.md", "text/markdown;charset=utf-8"));
  document.getElementById("export-csv-btn").addEventListener("click", () => void exportReportFormat("csv", "nightops-morning-report.csv", "text/csv;charset=utf-8"));
  document.getElementById("print-report-btn").addEventListener("click", () => { switchView("morning-report"); window.print(); });

  setupDialogs(); setupPolling();
  const initialHash = window.location.hash.replace(/^#/, "").split("?")[0];
  switchView(VIEWS[initialHash] ? initialHash : "overview", { updateHash: false });
  void refreshData();
}

init();
