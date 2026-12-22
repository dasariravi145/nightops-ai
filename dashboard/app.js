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
  not_started: "neutral", not_configured: "neutral", not_connected: "neutral", unavailable: "neutral", skipped: "neutral", skipped_offline: "neutral", skipped_live_tirion: "neutral", idle: "neutral", ready: "neutral", pending: "neutral", unknown_commit: "neutral",
  running: "accent", queued: "accent", info: "accent", checkpoint_saved: "accent", restarting: "accent", resuming: "accent", in_progress: "accent", current: "accent",
  passed: "success", ok: "success", completed: "success", applied: "success", verified: "success", connected: "success", verified_current: "success", completed_investigation: "success", review_passed: "success", verified_offline_omega_sdk: "success",
  waiting: "warning", recovery_required: "warning", degraded_deterministic: "warning", verification_pending: "warning", pending_ubuntu_integration: "warning",
  awaiting_human_approval: "warning", awaiting_approval: "warning", rolled_back: "warning", warning: "warning", stale: "warning", stale_revision: "warning", interrupted: "warning",
  failed: "critical", cancelled: "critical", error: "critical", blocked: "critical", disconnected: "critical", verification_failed: "critical", failed_verification: "critical", corrupt_recovery_telemetry: "critical", critical: "critical",
};

const HUMAN_LABELS = {
  waiting: "Approval Pending (Idle)",
  offline_deterministic: "Offline Deterministic",
  degraded_deterministic: "Deterministic Only (AI Cap)",
  authorized_live: "Authorized Live Mode",
  not_initialized: "Not Initialized",
  not_configured: "Not Configured",
  not_connected: "Not Connected",
  awaiting_human_approval: "Waiting Review",
  awaiting_approval: "Waiting Review",
  completed_investigation: "Investigation Done",
  review_passed: "Security Gate Passed",
  skipped_live_tirion: "Skipped (Offline Mode)",
  skipped_offline: "Skipped (Offline Mode)",
  ready: "Ready",
  pending: "Pending",
  checkpoint_saved: "Checkpoint Saved",
  interrupted: "Interrupted",
  restarting: "Restarting",
  resuming: "Resuming",
  verified: "Verified",
  verified_current: "Current",
  stale_revision: "Stale Revision",
  unknown_commit: "Commit Unknown",
  in_progress: "In Progress",
  failed_verification: "Verification Failed",
  corrupt_recovery_telemetry: "Corrupt Recovery Telemetry",
  verified_isolated_subprocess_recovery: "Subprocess Kill Recovery (Verified)",
  verified_unit_recovery_suite: "Unit Recovery Suite (Verified)",
  verified_offline_omega_sdk: "Native Omega SDK Resume (Verified)",
  pending_ubuntu_integration: "Pending Verification",
  unexpected_interruption: "Interrupted (Recovered State)",
  execution_window_elapsed: "Completed Bounded Window",
};

const CHART_METRICS = {
  coverage_percent: {
    label: "Python Statement Coverage",
    tab: "Coverage %",
    unit: "%",
    formatValue: (v) => `${Number(v).toFixed(2)}%`,
    formatTick: (v) => `${Math.round(v * 10) / 10}%`,
    isPercent: true,
  },
  tests_passed: {
    label: "Tests Passed (Count)",
    tab: "Tests Passed",
    unit: "tests",
    formatValue: (v) => `${Math.round(Number(v))} passed`,
    formatTick: (v) => `${Math.round(v)}`,
    isPercent: false,
  },
  ruff_findings: {
    label: "Ruff Findings (Count)",
    tab: "Ruff Findings",
    unit: "findings",
    formatValue: (v) => `${Math.round(Number(v))} findings`,
    formatTick: (v) => `${Math.round(v)}`,
    isPercent: false,
  },
};

const METRIC_LABELS = {
  new_coverage: "New-Code Coverage",
  coverage: "Overall Coverage",
  new_duplicated_lines_density: "New-Code Duplication",
  duplicated_lines_density: "Overall Duplication",
  new_violations: "New Violations",
  new_security_rating: "New Security Rating",
  new_reliability_rating: "New Reliability Rating",
  new_maintainability_rating: "New Maintainability Rating",
  new_security_hotspots_reviewed: "New Hotspots Reviewed",
};

function formatSonarRating(raw) {
  if (raw === null || raw === undefined || raw === "") return "Unavailable";
  const txt = String(raw).trim().toUpperCase();
  if (["A", "B", "C", "D", "E"].includes(txt)) return txt;
  const n = Math.round(Number(txt));
  return ({ 1: "A", 2: "B", 3: "C", 4: "D", 5: "E" })[n] || txt;
}

function formatMetricConditionValue(metric, raw) {
  if (raw === null || raw === undefined || raw === "") return "—";
  const m = String(metric || "");
  if (m.includes("rating")) return formatSonarRating(raw);
  if (m.includes("coverage") || m.includes("density") || m.includes("reviewed")) return `${Number(raw)}%`;
  return String(raw);
}

function formatMetricThreshold(metric, comparator, threshold) {
  if (threshold === null || threshold === undefined || threshold === "") return "";
  const cmpMap = { LT: ">=", GT: "<=" };
  const cmp = cmpMap[String(comparator || "").toUpperCase()] || String(comparator || "");
  const formatted = formatMetricConditionValue(metric, threshold);
  return `${cmp} ${formatted}`.trim();
}

function safeExternalCloudUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    if (!["sonarqube.us", "sonarcloud.io", "api.sonarqube.us", "api.sonarcloud.io"].includes(parsed.hostname.toLowerCase())) {
      return null;
    }
    return parsed.toString();
  } catch (_e) {
    return null;
  }
}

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
  snapshot: null, selectedSessionReport: null, selectedReportSessionKey: "all",
  activityPayload: null, autoRefresh: true, pollTimer: null, inFlight: null, reportInFlight: null, activityInFlight: null,
  requestGen: 0, activityRequestGen: 0, reportRequestGen: 0,
  lastSyncedAt: null, lastSyncFailed: false, lastSyncError: "", sessionCatalogSignature: "",
  lastPollIntervalMs: 15000, pollFailures: 0,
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

function formatUtcTimestamp(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return `${d.toISOString().slice(0, 19).replace("T", " ")} UTC`;
}

function formatIstTimestamp(ts) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const ist = new Date(d.getTime() + 19800000);
  return `${ist.toISOString().slice(0, 19).replace("T", " ")} IST`;
}

function formatShortTime(ts) {
  return formatIstTimestamp(ts);
}

function formatDualTimeText(ts) {
  if (!ts) return "Unavailable";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return `${formatIstTimestamp(ts)} (${d.toISOString().slice(11, 19)}Z)`;
}

function dualTimeNode(ts) {
  if (!ts) return el("span", { class: "mono", text: "Unavailable" });
  return el("span", { class: "mono", title: formatUtcTimestamp(ts), text: formatIstTimestamp(ts) });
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
  if (viewKey === "logs") void refreshActivity();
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
  const sig = catalog.map((s) => `${s.session_key}:${s.session_id || ""}:${s.interrupted ? 1 : 0}:${s.mode || ""}`).join("|");
  if (sig !== state.sessionCatalogSignature || sel.options.length === 0) {
    state.sessionCatalogSignature = sig;
    clearNode(sel);
    sel.append(el("option", { value: "all", text: `All recorded (${catalog.length || 1})` }));
    for (const s of catalog.slice().reverse()) {
      const sidHint = s.session_id ? ` · ${s.session_id}` : "";
      sel.append(el("option", { value: s.session_key, title: s.session_id || s.session_key, text: `${s.session_key} · ${formatShortTime(s.started_at)} (${s.interrupted ? "interrupted" : s.mode})${sidHint}` }));
    }
  }
  sel.value = Array.from(sel.options).some((o) => o.value === cur) ? cur : "all";
  state.selectedSessionKey = sel.value;
}

function dedupeEvents(events) {
  const seen = new Set();
  const out = [];
  for (const ev of Array.isArray(events) ? events : []) {
    if (!ev || typeof ev !== "object") continue;
    const key = `${ev.timestamp || ""}|${ev.task_id || ""}|${ev.event || ""}|${ev.agent || ""}|${ev.outcome || ""}|${ev.details || ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(ev);
  }
  return out;
}

function updateSyncStamp() {
  const elStamp = document.getElementById("last-synced");
  if (!elStamp) return;
  elStamp.classList.remove("is-stale", "is-error");
  if (state.lastSyncFailed) {
    elStamp.classList.add(state.pollFailures > 1 ? "is-error" : "is-stale");
    const lastTxt = state.lastSyncedAt ? formatIstTimestamp(state.lastSyncedAt) : "never";
    elStamp.textContent = `Stale · synced ${lastTxt}`;
    elStamp.title = `Last refresh failed (${state.lastSyncError || "network error"}). Preserving last valid snapshot.`;
    return;
  }
  const syncLabel = state.lastSyncedAt ? formatIstTimestamp(state.lastSyncedAt) : "Waiting";
  const pollLabel = state.autoRefresh ? `${Math.round(state.lastPollIntervalMs / 1000)}s` : "manual";
  elStamp.textContent = state.lastSyncedAt ? `Synced ${syncLabel} (${pollLabel})` : "Waiting";
  elStamp.title = state.lastSyncedAt ? formatUtcTimestamp(state.lastSyncedAt) : "";
}

function activeMorningReport() {
  if (state.selectedSessionKey === "all") return state.snapshot?.morning_report || null;
  if (state.selectedReportSessionKey === state.selectedSessionKey && state.selectedSessionReport) {
    return state.selectedSessionReport;
  }
  const snapReport = state.snapshot?.morning_report;
  if (snapReport && (snapReport.selected_session_key === state.selectedSessionKey || snapReport.session_overview?.session_id === state.selectedSessionKey)) {
    return snapReport;
  }
  return null;
}

function renderAll(snap) {
  state.snapshot = snap;
  populateSessionSelector(snap);
  if (state.selectedSessionKey === "all") {
    state.selectedSessionReport = snap.morning_report || null;
    state.selectedReportSessionKey = "all";
  } else if (snap.morning_report && (snap.morning_report.selected_session_key === state.selectedSessionKey || snap.morning_report.session_overview?.session_id === state.selectedSessionKey)) {
    state.selectedSessionReport = snap.morning_report;
    state.selectedReportSessionKey = state.selectedSessionKey;
  }
  replaceBadge("global-state-pill", snap.overall_state);
  replaceBadge("connection-status-pill", state.lastSyncFailed ? (state.pollFailures > 1 ? "stale" : "disconnected") : "connected", state.lastSyncFailed ? "critical" : "success");
  const schedRun = Boolean(snap.session?.scheduler_running || snap.session?.worker_running);
  replaceBadge("scheduler-status-pill", schedRun ? "running" : (snap.session?.process_state || "idle"), schedRun ? "accent" : "neutral");
  replaceBadge("mode-status-pill", snap.ai_budget?.operating_mode || "not_initialized");

  const repoEl = document.getElementById("repo-context-label");
  if (repoEl && snap.workspace_context?.name) repoEl.textContent = `${snap.workspace_context.name} · read-only`;

  const stopActive = Boolean(snap.emergency_control?.stop_active);
  document.getElementById("stop-btn-label").textContent = stopActive ? "STOP ACTIVE" : "STOP Ready";
  document.querySelector("#stop-info-btn .dot").classList.toggle("dot-critical", stopActive);
  document.getElementById("demo-preview-banner").hidden = !snap.is_demo_preview;
  document.getElementById("empty-evidence-banner").hidden = snap.runtime_evidence_available || snap.is_demo_preview;
  updateSyncStamp();

  renderOverview(snap); renderAgents(snap); renderTasks(snap);
  renderSecurity(snap); renderRecovery(snap); renderMorningReport(activeMorningReport());
  renderBudget(snap.ai_budget);
  renderLogs(state.activityPayload || { events: snap.recent_activity || [], truncated: false, corrupt_lines_skipped: 0 });
  if ((document.getElementById("global-search").value || "").trim()) renderGlobalSearch();
}

function buildMetricChart(points, metricKey, latestSummary) {
  const cfg = CHART_METRICS[metricKey] || CHART_METRICS.coverage_percent;
  const series = (Array.isArray(points) ? points : []).map((p) => {
    const raw = p?.[metricKey];
    const num = (typeof raw === "number" && !Number.isNaN(raw)) ? raw : null;
    return { ts: p?.timestamp || null, val: num, rawObs: p || null };
  });
  const valid = series.filter((p) => p.val !== null);
  const missingCount = series.length - valid.length;
  if (!valid.length) {
    return el("p", { class: "meta-text", text: missingCount ? `${missingCount} observation(s) present, but ${cfg.label} is unavailable (missing values are not plotted as zero).` : "No timestamped telemetry observations available in selected window." });
  }

  const w = 560, h = 176, padL = 52, padR = 20, padT = 18, padB = 28;
  const vals = valid.map((p) => p.val);
  let minV, maxV, ticks;
  if (cfg.isPercent) {
    minV = Math.max(0, Math.floor(Math.min(...vals) - 2));
    maxV = Math.min(100, Math.ceil(Math.max(...vals) + 2));
    if (maxV - minV < 4) {
      minV = Math.max(0, minV - 2);
      maxV = Math.min(100, maxV + 2);
    }
    ticks = [minV, minV + (maxV - minV) / 2, maxV];
  } else {
    minV = 0;
    const rawMax = Math.max(1, ...vals);
    maxV = Math.max(2, Math.ceil(rawMax * 1.15));
    const mid = Math.round(maxV / 2);
    ticks = Array.from(new Set([0, mid, maxV]));
  }
  const spanV = Math.max(1, maxV - minV);
  const isZoomed = cfg.isPercent && (minV > 0 || maxV < 100);
  const svg = svgEl("svg", { class: "chart-svg", viewBox: `0 0 ${w} ${h}`, role: "img", "aria-label": `${cfg.label} observation chart (${isZoomed ? `zoomed ${minV}% to ${maxV}%` : `scale ${minV} to ${maxV}`})` });

  for (const tv of ticks) {
    const frac = (tv - minV) / spanV;
    const y = padT + (h - padT - padB) * (1 - frac);
    svg.append(svgEl("line", { class: "chart-grid", x1: padL, y1: y, x2: w - padR, y2: y }));
    svg.append(svgEl("text", { class: "chart-label", x: padL - 6, y: y + 4, "text-anchor": "end" }, [document.createTextNode(cfg.formatTick(tv))]));
  }
  svg.append(svgEl("line", { class: "chart-axis", x1: padL, y1: h - padB, x2: w - padR, y2: h - padB }));

  const positioned = series.map((pt, idx) => ({
    ...pt,
    x: series.length === 1 ? (padL + w - padR) / 2 : padL + (idx / (series.length - 1)) * (w - padL - padR),
    y: pt.val === null ? null : padT + ((maxV - pt.val) / spanV) * (h - padT - padB),
  }));

  // Draw contiguous segments only; never bridge/interpolate across missing values!
  const segments = [];
  let curSeg = [];
  for (const pt of positioned) {
    if (pt.val === null) {
      if (curSeg.length) { segments.push(curSeg); curSeg = []; }
    } else {
      curSeg.push(pt);
    }
  }
  if (curSeg.length) segments.push(curSeg);

  for (const seg of segments) {
    if (seg.length > 1) {
      const linePts = seg.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
      svg.append(svgEl("polygon", { class: "chart-area", points: `${seg[0].x.toFixed(1)},${h - padB} ${linePts} ${seg.at(-1).x.toFixed(1)},${h - padB}` }));
      svg.append(svgEl("polyline", { class: "chart-line", points: linePts }));
    }
  }

  const latestValid = valid.at(-1);
  const latestPos = positioned.filter((p) => p.val !== null).at(-1);
  const defaultReadout = () => {
    const obs = latestValid.rawObs || {};
    const extra = metricKey === "tests_passed" && (obs.tests_failed !== undefined || obs.tests_skipped !== undefined)
      ? ` · ${obs.tests_failed ?? 0} failed · ${obs.tests_skipped ?? 0} skipped`
      : "";
    return `Latest: ${cfg.formatValue(latestValid.val)}${extra} at ${formatDualTimeText(latestValid.ts)}`;
  };
  const readoutBar = el("div", { class: "chart-tooltip-bar", role: "status", "aria-live": "polite", text: defaultReadout() });
  const describePoint = (pt) => {
    const obs = pt.rawObs || {};
    const extra = metricKey === "tests_passed" && (obs.tests_failed !== undefined || obs.tests_skipped !== undefined)
      ? ` (${obs.tests_failed ?? 0} failed, ${obs.tests_skipped ?? 0} skipped)`
      : "";
    return `${cfg.formatValue(pt.val)}${extra} · ${formatDualTimeText(pt.ts)}${pt === latestPos ? " [Latest]" : ""}`;
  };

  for (const c of positioned) {
    if (c.val === null) continue;
    const isLatest = c === latestPos;
    if (isLatest) {
      svg.append(svgEl("circle", { class: "chart-dot-ring", cx: c.x, cy: c.y, r: 9 }));
    }
    const dot = svgEl("circle", {
      class: `chart-dot${isLatest ? " chart-dot-latest" : ""}`,
      cx: c.x, cy: c.y, r: isLatest ? 5.5 : (valid.length === 1 ? 5 : 3.8),
      tabindex: "0", role: "button",
      "aria-label": describePoint(c),
    }, [svgEl("title", {}, [document.createTextNode(describePoint(c))])]);
    const show = () => { readoutBar.textContent = describePoint(c); };
    dot.addEventListener("mouseenter", show);
    dot.addEventListener("focus", show);
    dot.addEventListener("click", show);
    dot.addEventListener("mouseleave", () => { readoutBar.textContent = defaultReadout(); });
    dot.addEventListener("blur", () => { readoutBar.textContent = defaultReadout(); });
    svg.append(dot);
  }

  const firstPos = positioned.find((p) => p.ts);
  const lastPos = positioned.slice().reverse().find((p) => p.ts);
  if (firstPos) svg.append(svgEl("text", { class: "chart-label", x: padL, y: h - 7 }, [document.createTextNode(formatShortTime(firstPos.ts))]));
  if (lastPos && lastPos !== firstPos) svg.append(svgEl("text", { class: "chart-label", x: w - padR, y: h - 7, "text-anchor": "end" }, [document.createTextNode(formatShortTime(lastPos.ts))]));

  const summaryBadge = isZoomed
    ? badgeFor(`Zoomed scale: ${minV}%–${maxV}% (not 0%–100%)`, "warning")
    : badgeFor(`Scale: ${minV}${cfg.isPercent ? "%" : ""}–${maxV}${cfg.isPercent ? "%" : ""}`, "neutral");

  const currentDisplay = latestSummary || cfg.formatValue(latestValid.val);
  const metaParts = [
    valid.length === 1 ? "Single verified observation" : `${valid.length} valid observation(s)`,
    isZoomed ? "Zoomed percentage range" : "Zero-based scale",
  ];
  if (missingCount > 0) metaParts.push(`${missingCount} missing observation(s) omitted (not zero/interpolated)`);

  return el("div", {}, [
    el("div", { class: "chart-summary-row" }, [
      el("span", { class: "chart-current-value", text: currentDisplay }),
      summaryBadge,
    ]),
    svg,
    readoutBar,
    el("p", { class: "meta-text", text: metaParts.join(" · ") }),
  ]);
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
  const latestChartSummary = state.chartMetric === "coverage_percent"
    ? (m.overall_coverage_percent !== null && m.overall_coverage_percent !== undefined ? `${Number(m.overall_coverage_percent).toFixed(2)}%` : null)
    : (state.chartMetric === "tests_passed" && m.tests_total !== null && m.tests_total !== undefined
      ? `${m.tests_passed ?? 0} passed (${m.tests_failed ?? 0} failed, ${m.tests_skipped ?? 0} skipped)`
      : (state.chartMetric === "ruff_findings" && snap.security_and_quality?.lint?.findings !== undefined && snap.security_and_quality?.lint?.findings !== null
        ? `${snap.security_and_quality.lint.findings} findings`
        : null));
  chartCard.append(
    el("div", { class: "card-head" }, [
      el("h2", { text: "Telemetry Observations" }),
      el("div", { class: "segmented", role: "group", "aria-label": "Select telemetry metric" }, Object.entries(CHART_METRICS).map(([k, cfg]) =>
        el("button", { type: "button", class: "seg-btn", "aria-pressed": state.chartMetric === k ? "true" : "false", text: cfg.tab, onclick: () => { state.chartMetric = k; renderOverview(snap); } })
      )),
    ]),
    buildMetricChart(obs, state.chartMetric, latestChartSummary)
  );

  const qualCard = document.getElementById("overview-quality-card");
  clearNode(qualCard);
  const locConds = gateLocal.quality_gate?.conditions || [];
  const cloudConds = gateCloud.quality_gate?.conditions || [];
  const cloudUrl = safeExternalCloudUrl(gateCloud.project_url);
  const passRate = m.tests_total ? `${((Number(m.tests_passed || 0) / Number(m.tests_total)) * 100).toFixed(1)}%` : "Unavailable";
  const locNewCov = gateLocal.new_measures?.new_coverage;
  const locNewDup = gateLocal.new_measures?.new_duplicated_lines_density;
  const locNewViol = gateLocal.new_measures?.new_violations;
  const cloudNewCov = gateCloud.new_measures?.new_coverage;
  const cloudNewDup = gateCloud.new_measures?.new_duplicated_lines_density;
  const cloudSecRating = gateCloud.security_rating || formatSonarRating(gateCloud.measures?.security_rating);
  const cloudNewSecRating = gateCloud.new_security_rating || formatSonarRating(gateCloud.new_measures?.new_security_rating);
  qualCard.append(
    el("h2", { text: "Test & Quality Gate Breakdown" }),
    buildSvgStackedBar(
      m.tests_total
        ? [{ value: m.tests_passed || 0, color: "#34d399" }, { value: m.tests_failed || 0, color: "#f87171" }, { value: m.tests_skipped || 0, color: "#fbbf24" }]
        : [{ value: 1, color: "#334155" }],
      "Test breakdown bar"
    ),
    el("div", { class: "quality-group" }, [
      el("p", { class: "quality-group-title", text: "Pytest & Python Statement Coverage" }),
      kvList([
        ["Tests (P / F / S)", m.tests_total !== null && m.tests_total !== undefined ? `${m.tests_passed ?? 0} / ${m.tests_failed ?? 0} / ${m.tests_skipped ?? 0} (${passRate})` : "Unavailable"],
        ["Python Statement Cov.", m.overall_coverage_percent !== null && m.overall_coverage_percent !== undefined ? `${Number(m.overall_coverage_percent).toFixed(2)}% (coverage.xml)` : "Unavailable"],
        ["Ruff Findings", snap.security_and_quality?.lint?.findings !== undefined && snap.security_and_quality?.lint?.findings !== null ? `${snap.security_and_quality.lint.findings} findings` : "Unavailable"],
      ]),
    ]),
    el("div", { class: "quality-group" }, [
      el("p", { class: "quality-group-title", text: "Local SonarQube Server" }),
      kvList([
        ["Local Gate", badgeFor(gateLocal.status || "unavailable")],
        ["Overall / New Cov.", `${gateLocal.measures?.coverage !== undefined ? `${gateLocal.measures.coverage}%` : "—"} / ${locNewCov !== undefined && locNewCov !== null ? `${locNewCov}%` : "—"}`],
        ["New Dup. / New Viol.", `${locNewDup !== undefined && locNewDup !== null ? `${locNewDup}%` : "—"} / ${locNewViol !== undefined && locNewViol !== null ? String(locNewViol) : "—"}`],
        ["Analyzed Commit", el("span", {}, [el("span", { class: "mono", text: prov.local_sonar_commit || "unknown" }), " ", badgeFor(prov.local_sonar_freshness || "unavailable")])],
      ]),
    ]),
    el("div", { class: "quality-group" }, [
      el("p", { class: "quality-group-title", text: "Official SonarQube Cloud" }),
      kvList([
        ["Cloud Gate", el("span", {}, [badgeFor(gateCloud.status || "not_configured"), ...(cloudUrl ? [" ", el("a", { class: "ext-link", href: cloudUrl, target: "_blank", rel: "noopener noreferrer", text: "Open Cloud ↗" })] : [])])],
        ["Cloud New Cov. / Dup.", `${cloudNewCov !== undefined && cloudNewCov !== null ? `${Number(cloudNewCov).toFixed(2)}%` : "—"} / ${cloudNewDup !== undefined && cloudNewDup !== null ? `${Number(cloudNewDup).toFixed(2)}%` : "—"}`],
        ["Security Rating (New/All)", `${cloudNewSecRating || "—"} / ${cloudSecRating || "—"}`],
        ["Analyzed Commit", el("span", {}, [el("span", { class: "mono", text: prov.cloud_sonar_commit || "unknown" }), " ", badgeFor(prov.cloud_sonar_freshness || "unavailable")])],
      ]),
    ]),
    (locConds.length || cloudConds.length)
      ? el("ul", { class: "timeline" }, [
          ...locConds.slice(0, 3).map((c) => el("li", { class: "timeline-item" }, [el("strong", { text: `Local · ${METRIC_LABELS[c.metric] || c.metric}` }), ` ${formatMetricConditionValue(c.metric, c.actual)} (target ${formatMetricThreshold(c.metric, c.comparator, c.threshold)}) `, badgeFor(c.status)])),
          ...cloudConds.slice(0, 2).map((c) => el("li", { class: "timeline-item" }, [el("strong", { text: `Cloud · ${METRIC_LABELS[c.metric] || c.metric}` }), ` ${formatMetricConditionValue(c.metric, c.actual)} (target ${formatMetricThreshold(c.metric, c.comparator, c.threshold)}) `, badgeFor(c.status)])),
        ])
      : el("p", { class: "meta-text", text: "No quality gate condition measurements captured yet." })
  );

  const repoCard = document.getElementById("overview-repo-card"), repo = snap.repository_workspace;
  clearNode(repoCard);
  repoCard.append(
    el("h2", { text: "Repository Workspace & Revision Provenance" }),
    repo
      ? kvList([
          ["Repository", `${repo.repo_id} (${repo.adapter})`],
          ["Live Git HEAD", el("span", { class: "mono", text: `${repo.git?.branch || "—"} · ${prov.current_git_head || String(repo.git?.commit || "").slice(0, 12) || "unborn"}` })],
          ["Registry Commit", el("span", {}, [el("span", { class: "mono", text: prov.repo_commit || "unavailable" }), " ", badgeFor(prov.repo_registry_freshness || "unavailable")])],
          ["Tests Observation", el("span", {}, [el("span", { class: "mono", text: prov.source_commit || "unavailable" }), " ", badgeFor(prov.freshness_status || "unavailable")])],
          ["Working Tree", repo.git?.is_git ? (repo.git?.dirty ? "Dirty working tree" : "Clean") : "Non-Git snapshot"],
          ["Tests / Languages", `${repo.test_framework || "none"} · ${(repo.languages || []).join(", ")}`],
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
  sessionCard.append(el("h2", { text: "Session & Live Execution State" }), kvList([
    ["Session ID", el("span", { class: "mono", text: s.session_id || "Not started" })],
    ["Active Task / Agent", `${s.current_task_id || "Idle"} · ${s.current_agent || "none"}`],
    ["Execution Mode", s.execution_mode || snap.ai_budget?.operating_mode || "offline_deterministic"],
    ["Current Operation", s.current_operation || humanLabel(s.process_state || "idle")],
    ["Started", dualTimeNode(s.started_at)],
    ["Last Heartbeat", dualTimeNode(s.last_heartbeat || s.updated_at)],
    ["Latest Run Duration", `${formatDuration(s.elapsed_seconds)} (${humanLabel(s.completion_reason || "recorded")})`],
    ["All Recorded Runs", `${formatDuration(s.aggregate_elapsed_seconds ?? s.elapsed_seconds)} across ${s.session_count ?? 1} session(s)`],
    ["Telemetry Commit", `${prov.source_commit || "Unavailable"} (${prov.freshness_status || "unknown"})`],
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
        ["Current Stage", humanLabel(selected.current_stage || "idle")],
        ["Worker PID", selected.worker_pid ? String(selected.worker_pid) : "Unavailable"],
        ["Execution Mode", selected.execution_mode || "offline_deterministic"], ["Assigned Task", selected.sanitized_task || "None"],
        ["Workflow Run ID", el("span", { class: "mono", text: selected.workflow_run_id || "Unavailable" })],
        ["Checkpoint Sequence", String(selected.checkpoint_sequence ?? 0)],
        ["Stage Started", dualTimeNode(selected.started_at)],
        ["Stage Completed", dualTimeNode(selected.completed_at)],
        ["Stage Duration", formatDuration(selected.stage_duration_seconds)],
        ["Last Activity", dualTimeNode(selected.last_activity)],
        ["Latest Outcome", latest ? `${latest.event} (${formatDualTimeText(latest.timestamp)})` : "None recorded"],
        ...(selected.tirion_telemetry
          ? [
              ["Tirion Runtime Status", selected.tirion_telemetry.message || humanLabel(selected.tirion_telemetry.status)],
              ["Tirion Live Invoked", selected.tirion_telemetry.invoked_live ? "Yes (Isolated)" : "No (Offline Skipped)"],
            ]
          : []),
        ...(selected.historical_reference ? [["Historical Reference", selected.historical_reference]] : []),
      ]),
      el("h3", { text: "Agent Execution History" }),
      (selected.history || []).length ? el("ul", { class: "timeline" }, selected.history.slice().reverse().map((h) => el("li", { class: "timeline-item", text: `${formatDualTimeText(h.timestamp)} · ${h.event} (${h.stage || "—"}: ${h.outcome || "recorded"}) [${h.task_id || "SYSTEM"}]` }))) : el("p", { class: "meta-text", text: "No agent execution history recorded." })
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
  const tir = task.tirion_outcome || null;
  const psum = task.proposal_summary || null;
  clearNode(body);
  body.append(
    kvList([
      ["Source", task.source], ["Repository", task.repo_id || psum?.repo_id || "nightops-ai"],
      ["Finding ID", task.finding_id || psum?.finding_id || "None"],
      ["Remediation Source", task.remediation_source || psum?.remediation_source || psum?.generation_mode || "investigation_only"],
      ["Source Revision", task.source_revision || psum?.source_revision || "Unavailable"],
      ["Risk / Priority", task.risk_classification], ["Assigned Agent", task.assigned_agent],
      ["Execution Mode", task.execution_mode || "offline_deterministic"],
      ["Worker PID", task.worker_pid ? String(task.worker_pid) : "Unavailable"],
      ["Approved Scope", (task.approved_scope || []).join(", ") || "None"], ["Changed Files", (task.changed_files || []).join(", ") || "None"],
      ["Status", badgeFor(task.verification_status)], ["Human Approval", task.human_approval_status], ["Blocking Reason", task.blocking_reason || "None"],
      ["Workflow Run ID", el("span", { class: "mono", text: task.workflow_run_id || "Unavailable" })],
      ["Checkpoint Seq", String(task.checkpoint_sequence ?? "—")], ["Updated At", dualTimeNode(task.updated_at)], ["Rollback Info", task.rollback_info || "None recorded"],
      ["Validation Status", psum?.validation_results?.status ? badgeFor(psum.validation_results.status) : "Investigation Only"],
      ["Tirion Status", tir ? (tir.message || humanLabel(tir.status || "recorded")) : "Not invoked in current snapshot"],
      ...(tir ? [["Tirion Diff / Validation", `diff=${tir.diff_available ? "yes" : "no"} · validation=${tir.validation_outcome || "n/a"} · invoked_live=${tir.invoked_live ? "yes" : "no"}`]] : []),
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
  const prov = snap.overview_metrics?.telemetry_provenance || {};
  const activeCloudUrl = safeExternalCloudUrl(cld.project_url);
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
        ["Quality Gate", badgeFor(activeSonar.status || "unavailable")],
        ["Raw / Connection", `${activeGate.raw_status || "Unavailable"} · ${activeSonar.connection_status || (activeSonar.available ? "connected" : "not_connected")}`],
        ["Project Key", activeSonar.project_key || "nightops-ai"],
        ["Analyzed Commit", el("span", {}, [el("span", { class: "mono", text: state.sonarEnvTab === "cloud" ? (prov.cloud_sonar_commit || activeSonar.analyzed_commit || "unknown") : (prov.local_sonar_commit || activeSonar.analyzed_commit || "unknown") }), " ", badgeFor(state.sonarEnvTab === "cloud" ? (prov.cloud_sonar_freshness || "unavailable") : (prov.local_sonar_freshness || "unavailable"))])],
        ["Analyzed At", activeSonar.analyzed_at ? formatDualTimeText(activeSonar.analyzed_at) : "Unavailable"],
        ["Freshness / Note", activeSonar.available ? "Verified snapshot" : (activeSonar.note || activeSonar.recovery_hint || "Disconnected")],
        ...(state.sonarEnvTab === "cloud" && activeCloudUrl ? [["Official Project", el("a", { class: "ext-link", href: activeCloudUrl, target: "_blank", rel: "noopener noreferrer", text: "Open SonarQube Cloud ↗" })]] : []),
      ]),
      hist ? el("p", { class: "alert-banner alert-warning", text: `DISCONNECTED: Last verified HISTORICAL local scan (${formatShortTime(hist.analyzed_at)}): ${hist.quality_gate?.status || "unknown"}.` }) : el("p", { class: "meta-text", text: sq.local_vs_cloud_note || "" }),
    ]),
    el("article", { class: "card" }, [
      el("h2", { text: `${state.sonarEnvTab === "cloud" ? "Cloud" : "Local"} Quality Gate Conditions & Measures` }),
      (activeGate.conditions || []).length
        ? el("ul", { class: "timeline" }, activeGate.conditions.map((c) => el("li", { class: "timeline-item" }, [el("strong", { text: METRIC_LABELS[c.metric] || c.metric }), ` = ${formatMetricConditionValue(c.metric, c.actual)} (target ${formatMetricThreshold(c.metric, c.comparator, c.threshold)}) `, badgeFor(c.status)])))
        : el("p", { class: "meta-text", text: "No gate condition measurements returned for this environment." }),
      kvList([
        ["Python Statement Cov.", sq.coverage?.percent !== null && sq.coverage?.percent !== undefined ? `${Number(sq.coverage.percent).toFixed(2)}% (coverage.xml)` : "Unavailable"],
        ["Sonar Overall Cov.", activeSonar.measures?.coverage !== undefined ? `${activeSonar.measures.coverage}%` : "Unavailable"],
        ["New-Code Coverage", activeSonar.new_measures?.new_coverage !== undefined && activeSonar.new_measures?.new_coverage !== null ? `${Number(activeSonar.new_measures.new_coverage).toFixed(2)}%` : "Unavailable"],
        ["New-Code Duplication", activeSonar.new_measures?.new_duplicated_lines_density !== undefined && activeSonar.new_measures?.new_duplicated_lines_density !== null ? `${Number(activeSonar.new_measures.new_duplicated_lines_density).toFixed(3)}%` : "Unavailable"],
        ...(state.sonarEnvTab === "cloud" ? [["Security Rating (New/All)", `${activeSonar.new_security_rating || formatSonarRating(activeSonar.new_measures?.new_security_rating)} / ${activeSonar.security_rating || formatSonarRating(activeSonar.measures?.security_rating)}`]] : [["New Violations", activeSonar.new_measures?.new_violations !== undefined ? String(activeSonar.new_measures.new_violations) : "—"]]),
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
    el("article", { class: "card" }, [el("h2", { text: "Security Policy & Custom Checks" }), kvList([
      ["Reviewer Static Gate", badgeFor(sq.reviewer_findings?.status || "unavailable")],
      ["Custom DevOps/Sec Checks", badgeFor(sq.custom_security_checks?.status || "unavailable")],
      ["DevOps/Sec Findings", `${sq.custom_security_checks?.devops_and_security_count ?? 0} total (${sq.custom_security_checks?.confirmed_count ?? 0} confirmed)`],
      ["Rejected Changes", String(sq.rejected_unauthorized_changes ?? 0)],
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
      el("h2", { id: "sonar-issues-heading", text: `SonarQube Issues (${activeSonar.issues?.total ?? 0})` }),
      el("div", { class: "field-group grow" }, [el("label", { for: "sonar-issue-search", text: "Search issues" }), el("input", { id: "sonar-issue-search", type: "search", value: state.sonarIssueSearch, placeholder: "Rule, file path, message", oninput: (e) => { state.sonarIssueSearch = e.target.value.trim().toLowerCase(); renderIssuesTable(); } })]),
      el("div", { class: "field-group" }, [el("label", { for: "sonar-sev-filter", text: "Severity" }), el("select", { id: "sonar-sev-filter", onchange: (e) => { state.sonarSeverityFilter = e.target.value; renderIssuesTable(); } }, ["all", "BLOCKER", "CRITICAL", "HIGH", "MAJOR", "MEDIUM", "MINOR", "LOW", "INFO"].map((opt) => el("option", { value: opt, text: opt === "all" ? "All severities" : opt, selected: state.sonarSeverityFilter === opt })))]),
    ]), el("div", { id: "sonar-issues-table-host" }));
  }
  const headingEl = document.getElementById("sonar-issues-heading");
  if (headingEl) headingEl.textContent = `SonarQube Issues (${activeSonar.issues?.total ?? 0})`;
  renderIssuesTable();

  const gapsCard = document.getElementById("coverage-gaps-card"), gaps = sq.coverage_gaps || [];
  clearNode(gapsCard);
  gapsCard.append(el("h2", { text: `File-Level Coverage Gaps (${gaps.length})` }), gaps.length ? renderTableRegion("File coverage gaps", ["Module", "Coverage %", "Missed Lines", "Valid Lines"], gaps.slice(0, 20).map((g) => el("tr", {}, [el("th", { scope: "row", class: "mono", text: g.file }), el("td", { "data-label": "Coverage", text: `${g.coverage}%` }), el("td", { "data-label": "Missed", text: String(g.lines_missed ?? 0) }), el("td", { "data-label": "Valid", text: String(g.lines_valid ?? 0) })]))) : el("p", { class: "meta-text", text: "No file-level coverage gap data recorded yet." }));
}

function renderRecovery(snap) {
  const rc = snap.recovery_center || {}, tx = rc.transaction_status || {}, kpiHost = document.getElementById("recovery-kpis");
  const isActiveDemo = Boolean(rc.is_active_demo);
  const cur = rc.active_recovery_demonstration || rc.current_recovery_demonstration || rc.verified_recovery_record || null;
  const histVer = rc.historical_verified_recovery || rc.verified_recovery_record || null;
  const counts = cur?.stage_execution_counts || {};
  clearNode(kpiHost);
  for (const [label, val] of [
    [isActiveDemo ? "Active Recovery Stage" : "Recovery State", humanLabel(cur?.lifecycle_state || rc.verification_tiers?.live_omega_native_recovery || "ready")],
    ["Interrupted Stage", rc.interrupted_stage || cur?.interrupted_stage || "None"],
    ["Original / Restart PID", cur ? `${cur.original_pid ?? "—"} → ${cur.restarted_pid ?? "—"}` : "—"],
    ["Recovery Duration", cur?.recovery_duration_seconds !== undefined ? `${cur.recovery_duration_seconds}s` : (isActiveDemo ? "In progress" : `${(rc.completed_stages || []).length} stages`)],
  ]) {
    kpiHost.append(el("article", { class: "card kpi-card" }, [el("p", { class: "kpi-label", text: label }), el("p", { class: "kpi-value", text: val })]));
  }
  const cp = rc.latest_checkpoint, cpCard = document.getElementById("recovery-checkpoint-card"), tiers = rc.verification_tiers || {}, tiersCard = document.getElementById("recovery-tiers-card");
  clearNode(cpCard); clearNode(tiersCard);
  const steps = rc.lifecycle_steps || [];
  cpCard.append(
    el("div", { class: "card-head" }, [
      el("h2", { text: isActiveDemo ? "Active Native Omega Recovery Lifecycle (Live)" : "Native Omega Recovery Lifecycle" }),
      badgeFor(isActiveDemo ? (cur?.lifecycle_state || "running") : (cur?.lifecycle_state === "verified" ? "verified" : (cur?.lifecycle_state || "ready"))),
    ]),
    steps.length
      ? el("div", { class: "lifecycle-stepper", role: "list", "aria-label": "Native Omega recovery lifecycle stages" }, steps.map((st) => {
          const isCur = st.status === "current";
          const stClass = isCur
            ? (cur?.lifecycle_state === "interrupted" ? "is-interrupted" : "is-current")
            : (st.status === "completed" ? "is-completed" : (st.status === "failed" ? "is-failed" : ""));
          const badgeKey = isCur ? (cur?.lifecycle_state || "running") : st.status;
          const stepTs = rc.lifecycle_step_timestamps?.[st.key] || st.timestamp;
          return el("div", { class: `lifecycle-step ${stClass}`, role: "listitem", "aria-current": isCur ? "step" : false }, [
            el("span", { class: "lifecycle-step-label", text: st.label }),
            badgeFor(badgeKey),
            el("span", { class: "lifecycle-step-ts", text: stepTs && st.status !== "pending" ? formatShortTime(stepTs) : (st.status === "pending" ? "Pending" : "—") }),
          ]);
        }))
      : el("p", { class: "meta-text", text: "No lifecycle state recorded." }),
    kvList([
      ["Mode Classification", isActiveDemo ? "Active isolated demonstration" : (cur?.lifecycle_state === "verified" ? "Last verified isolated run (separate from scheduler)" : "No active run")],
      ["Recovery Task / Workflow", cur ? `${cur.task_id} · ${cur.workflow_run_id || "—"}` : "No recovery demo recorded"],
      ["PID Transition", cur ? `Original PID ${cur.original_pid ?? "—"} → Restarted PID ${cur.restarted_pid ?? "—"} (${cur.termination_confirmed ? "kill confirmed" : "pending/running"})` : "Unavailable"],
      ["Checkpoint Progression", cur ? `Seq ${cur.pre_checkpoint_sequence ?? 0} → ${cur.post_checkpoint_sequence ?? "pending"}` : `Latest seq ${cp?.checkpoint_sequence ?? 0}`],
      ["Last Completed Checkpoint", cur ? `${(cur.completed_nodes_after_resume || cur.completed_nodes_before_crash || []).at(-1) || "—"} (seq ${cur.post_checkpoint_sequence ?? cur.pre_checkpoint_sequence ?? 0})` : (cp?.file || "None persisted")],
      ["Worker Startup / Interrupted", cur ? `${formatShortTime(cur.worker_startup_at)} / ${formatShortTime(cur.interrupted_at)}` : "Unavailable"],
      ["Restarted / Resumed / Done", cur ? `${formatShortTime(cur.restarted_at)} / ${formatShortTime(cur.resumed_at)} / ${formatShortTime(cur.recovery_completed_at)}` : "Unavailable"],
      ["Duplicate Stage Prevention", Object.keys(counts).length ? `inspect=${counts.inspect ?? 0}, tirion=${counts.tirion ?? 0}, test=${counts.test ?? 0}, review=${counts.review ?? 0} · prevented=${cur?.no_duplicate_stage_execution ? "yes" : "no"}` : "Pending verification"],
      ["TX Journal State", tx.tx_journal_present ? badgeFor("recovery_required") : badgeFor("clean", "success")],
    ])
  );
  const showSeparateHistorical = Boolean(isActiveDemo && histVer && histVer.recovery_id !== cur?.recovery_id);
  tiersCard.append(
    el("h2", { text: "Recovery Verification Classification" }),
    kvList([
      ["Native Omega SDK Offline", badgeFor(tiers.live_omega_native_recovery || "pending_ubuntu_integration")],
      ["Python Subprocess Recovery", badgeFor(tiers.python_subprocess_recovery || "unknown", "accent")],
      ["Mocked Unit Recovery Tests", badgeFor(tiers.mocked_unit_recovery_tests || "unknown", "accent")],
      ["Historical Scheduler Resumes", String(rc.historical_scheduler_resume_count ?? (rc.historical_recovery_evidence || []).length)],
      ["Telemetry Integrity", rc.telemetry_corrupt ? badgeFor("corrupt_recovery_telemetry") : badgeFor(cur ? "verified" : "unavailable", cur ? "success" : "neutral")],
      ["Preserved Restart Backup", el("span", { class: "mono", text: rc.preserved_interruption_backup || "None referenced" })],
    ]),
    ...(showSeparateHistorical ? [
      el("div", { class: "quality-group" }, [
        el("p", { class: "quality-group-title", text: "Last Verified Recovery (Historical — Unchanged)" }),
        kvList([
          ["Task / Recovery ID", `${histVer.task_id} · ${histVer.recovery_id || "—"}`],
          ["PID Transition", `${histVer.original_pid ?? "—"} → ${histVer.restarted_pid ?? "—"}`],
          ["Duration / Seq", `${histVer.recovery_duration_seconds ?? "—"}s · seq ${histVer.pre_checkpoint_sequence ?? 0} → ${histVer.post_checkpoint_sequence ?? "—"}`],
          ["Verified At", dualTimeNode(histVer.recovery_completed_at)],
        ]),
      ]),
    ] : []),
    el("p", { class: "meta-text", text: rc.safety_note || "" })
  );

  const tlCard = document.getElementById("recovery-timeline-card"), events = filterBySessionAndRange(rc.recovery_timeline || [], "timestamp"), interrupts = rc.observed_interruptions || [], histRes = rc.historical_recovery_evidence || [];
  clearNode(tlCard);
  tlCard.append(el("h2", { text: "Recovery & Interruption Timeline" }));
  if (!cur && !events.length && !interrupts.length && !histRes.length) { tlCard.append(el("p", { class: "meta-text", text: "No recovery events recorded in selected window." })); return; }
  const tl = el("ul", { class: "timeline" });
  if (cur) tl.append(el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: formatDualTimeText(cur.recovery_completed_at || cur.interrupted_at || cur.worker_startup_at) }), " · ", badgeFor(cur.lifecycle_state), ` ${cur.task_id}: orig_pid=${cur.original_pid ?? "—"} -> restarted_pid=${cur.restarted_pid ?? "—"}, seq ${cur.pre_checkpoint_sequence ?? 0}->${cur.post_checkpoint_sequence ?? "—"}`]));
  for (const intr of interrupts) tl.append(el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: formatDualTimeText(intr.ended_at || intr.started_at) }), " · ", badgeFor("observed_interruption", "warning"), ` ${intr.session_key}: ended unexpectedly (${intr.event_count} events).`]));
  for (const ev of events.slice().reverse()) tl.append(el("li", { class: "timeline-item" }, [el("span", { class: "mono", text: formatDualTimeText(ev.timestamp) }), " · ", el("strong", { text: ev.event || "event" }), ` [${ev.task_id || "SYSTEM"}] ${ev.details || ""}`]));
  tlCard.append(tl);
}

function renderMorningReport(report) {
  const body = document.getElementById("morning-report-body");
  if (!report) {
    document.getElementById("report-meta").textContent = state.selectedSessionKey === "all" ? "No Morning Report loaded." : `Loading Morning Report for ${state.selectedSessionKey}…`;
    clearNode(body);
    return;
  }
  const ov = report.session_overview || {}, dur = report.execution_duration || {}, backlog = report.remaining_backlog || {}, refs = report.evidence_references || {};
  const counters = report.selected_session_counters || {}, curQual = report.current_quality_metrics || {};
  const scopeLabel = report.report_scope === "session" ? `Session (${ov.session_id || state.selectedSessionKey})` : "All recorded (latest summary)";
  const completedCount = counters.tasks_completed ?? (report.work_completed || []).length;
  const invCount = counters.investigations_completed ?? (report.investigations_completed || []).length;
  const appliedCount = counters.applied_changes ?? (report.applied_changes || []).length;
  const histTag = report.tests_executed?.is_historical ? "Historical (Session)" : "Current Baseline";
  const testsVal = report.tests_executed?.available ? `${report.tests_executed.status} (${report.tests_executed.passed ?? 0} passed)` : (report.tests_executed?.status || "unavailable");
  const curCovPct = curQual.coverage?.percent;
  const curTestsVal = curQual.tests?.available ? `${curQual.tests.status} (${curQual.tests.passed ?? 0} passed)` : (curQual.tests?.status || "unavailable");
  document.getElementById("report-meta").textContent = `Generated: ${formatDualTimeText(report.generated_at)} | Scope: ${scopeLabel} | Session: ${ov.session_id || "unavailable"} | Full 6h: ${ov.full_six_hour_completed ? "Yes" : "No"}`;
  clearNode(body);
  for (const [heading, content] of [
    ["Session & Execution Summary", kvList([["Report Scope", scopeLabel], ["Session ID", el("span", { class: "mono", text: ov.session_id || "unavailable" })], ["Overall State", badgeFor(ov.overall_state || "unavailable")], ["Started", dualTimeNode(dur.started_at)], ["Measured Duration", formatDuration(dur.elapsed_seconds)], ["Configured Duration", dur.configured_window_seconds ? `${formatDuration(dur.configured_window_seconds)} (${dur.configured_window_seconds}s)` : "Unavailable"], ["6-Hour Completion", ov.full_six_hour_completed ? "Completed >= 6h (true)" : "false"], ["Operating Mode", report.operating_mode || "unavailable"]])],
    ["Work Outcomes & Approvals", kvList([["Completed Tasks", `${completedCount}${(report.work_completed || []).length ? ` (${(report.work_completed || []).slice(0, 6).join(", ")}${(report.work_completed || []).length > 6 ? "…" : ""})` : ""}`], ["Completed Investigations", `${invCount}`], ["Applied Changes", `${appliedCount} (${(report.applied_changes || []).join(", ") || "None"})`], ["Rejected Proposals", (report.rejected_proposals || []).join(", ") || "None"], ["Pending Approvals", (report.pending_approvals || []).join(", ") || "None"], ["Failed Validations", (report.failed_validations || []).join(", ") || "None"], ["DevOps & Sec Findings", String((report.devops_findings || []).length)], ["Findings / Proposals", `${report.findings_discovered_count ?? 0} discovered · ${(report.changes_proposed || []).length} staged`]])],
    ["Quality, Security & AI Usage", kvList([["Quality Scope", histTag], ["Session Tests", testsVal], ["Session Coverage", report.coverage_summary?.percent !== null && report.coverage_summary?.percent !== undefined ? `${report.coverage_summary.percent}%` : "Unavailable"], ["Session Local SonarQube", badgeFor(report.quality_gate_results?.status || "unavailable")], ["Current Tests / Coverage", `${curTestsVal} · ${curCovPct !== null && curCovPct !== undefined ? `${curCovPct}%` : "Unavailable"}`], ["Current Local SonarQube", badgeFor(curQual.quality_gate?.status || report.quality_gate_results?.status || "unavailable")], ["Cloud SonarQube", badgeFor(report.sonar_cloud_status?.status || "not_configured")], ["Recovery Events", String((report.recovery_events || []).length)], ["Remaining Risks", (report.remaining_risks || []).join("; ") || "None"]])],
    ["Backlog, Evidence References & Next Actions", el("div", {}, [kvList([["Latest Checkpoint", refs.latest_checkpoint || "None"], ["Restart Backup", refs.preserved_interruption_backup || "None"], ["Audit Events in Scope", String(refs.audit_events_count ?? 0)], ["Workload Findings", String((backlog.workload_findings || []).length)]]), el("h3", { text: "Recommended Next Actions" }), el("ul", {}, (report.recommended_next_actions || []).map((a) => el("li", { text: a }))), el("h3", { text: "Known Limitations" }), el("ul", { class: "meta-text" }, (report.known_limitations || []).map((l) => el("li", { text: l })))])],
  ]) body.append(el("section", { class: "report-section" }, [el("h2", { text: heading }), content]));
}

function getFilteredLogs(payload) {
  const events = dedupeEvents(filterBySessionAndRange(payload.events || [], "timestamp"));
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
    const out = ev.details || ev.tirion_outcome?.message || ev.outcome || ev.human_approval_status || ev.rollback_outcome || "—";
    tbody.append(el("tr", {}, [
      el("th", { scope: "row", class: "mono", title: formatUtcTimestamp(ev.timestamp), text: formatShortTime(ev.timestamp) }),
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

function hasActiveActivityFilter() {
  return ["log-agent-filter", "log-severity-filter", "log-task-filter", "log-search", "log-date-from"].some(
    (id) => (document.getElementById(id)?.value || "").trim().length > 0
  );
}

function desiredPollIntervalMs(snap) {
  const rcState = snap?.recovery_center?.current_recovery_demonstration?.lifecycle_state;
  const active = Boolean(
    snap?.overall_state === "running"
    || snap?.session?.scheduler_running
    || snap?.session?.worker_running
    || snap?.recovery_center?.is_active_demo
    || ["ready", "running", "checkpoint_saved", "interrupted", "restarting", "resuming"].includes(rcState)
  );
  return active ? 5000 : 15000;
}

function buildApiQuery(extra = {}) {
  const q = new URLSearchParams();
  if (state.previewQuery) q.set("preview", "demo");
  if (state.selectedSessionKey && state.selectedSessionKey !== "all") q.set("session", state.selectedSessionKey);
  for (const [k, v] of Object.entries(extra)) if (v !== undefined && v !== null) q.set(k, String(v));
  const qs = q.toString();
  return qs ? `?${qs}` : "";
}

async function fetchSelectedMorningReport() {
  if (state.selectedSessionKey === "all") {
    state.selectedSessionReport = state.snapshot?.morning_report || null;
    state.selectedReportSessionKey = "all";
    renderMorningReport(state.selectedSessionReport);
    return state.selectedSessionReport;
  }
  if (state.reportInFlight) state.reportInFlight.abort();
  const gen = ++state.reportRequestGen;
  const requestedKey = state.selectedSessionKey;
  const controller = new AbortController();
  state.reportInFlight = controller;
  renderMorningReport(null);
  try {
    const report = await fetchJson(`/api/morning-report${buildApiQuery({ format: "json" })}`, controller.signal);
    if (gen === state.reportRequestGen && state.selectedSessionKey === requestedKey) {
      state.selectedSessionReport = report;
      state.selectedReportSessionKey = requestedKey;
      renderMorningReport(report);
    }
    return report;
  } catch (err) {
    if (err.name !== "AbortError") showAlert(`Unable to load session Morning Report (${err.message}).`);
    return null;
  } finally {
    if (state.reportInFlight === controller) state.reportInFlight = null;
  }
}

function captureScrollPositions() {
  const tableScrolls = [];
  document.querySelectorAll(".table-wrapper").forEach((node, idx) => {
    tableScrolls.push([idx, node.scrollTop, node.scrollLeft]);
  });
  return { x: window.scrollX, y: window.scrollY, tables: tableScrolls };
}

function restoreScrollPositions(saved) {
  if (!saved) return;
  const wrappers = document.querySelectorAll(".table-wrapper");
  for (const [idx, top, left] of saved.tables || []) {
    if (wrappers[idx]) { wrappers[idx].scrollTop = top; wrappers[idx].scrollLeft = left; }
  }
  window.scrollTo({ left: saved.x, top: saved.y, behavior: "auto" });
}

async function refreshData({ manual = false } = {}) {
  if (state.inFlight) {
    if (!manual) return;
    state.inFlight.abort();
  }
  const gen = ++state.requestGen;
  const requestedSession = state.selectedSessionKey;
  const controller = new AbortController();
  state.inFlight = controller;
  const savedScroll = captureScrollPositions();
  try {
    const snap = await fetchJson(`/api/snapshot${buildApiQuery()}`, controller.signal);
    if (gen !== state.requestGen) return;
    state.pollFailures = 0;
    state.lastSyncFailed = false;
    state.lastSyncError = "";
    state.lastSyncedAt = new Date().toISOString();
    state.lastPollIntervalMs = desiredPollIntervalMs(snap);
    showAlert("");
    if (state.activeView === "logs" || hasActiveActivityFilter()) {
      await refreshActivity();
    } else if (state.activityPayload) {
      state.activityPayload = null;
    }
    if (gen !== state.requestGen) return;
    if (requestedSession === state.selectedSessionKey) {
      renderAll(snap);
      if (state.activeView === "morning-report" && state.selectedSessionKey !== "all" && state.selectedReportSessionKey !== state.selectedSessionKey) {
        await fetchSelectedMorningReport();
      }
      restoreScrollPositions(savedScroll);
    }
  } catch (err) {
    if (err.name !== "AbortError" && gen === state.requestGen) {
      state.pollFailures += 1;
      state.lastSyncFailed = true;
      state.lastSyncError = err.message || "fetch_error";
      replaceBadge("connection-status-pill", state.pollFailures > 1 ? "stale" : "disconnected", "critical");
      updateSyncStamp();
      showAlert(`Synchronization degraded (${err.message}). Preserving last valid snapshot.`);
    }
  } finally {
    if (state.inFlight === controller) state.inFlight = null;
    if (gen === state.requestGen) scheduleNextPoll();
  }
}

async function refreshActivity() {
  if (state.activityInFlight) state.activityInFlight.abort();
  const gen = ++state.activityRequestGen;
  const controller = new AbortController();
  state.activityInFlight = controller;
  const q = new URLSearchParams({ limit: "200" });
  if (state.previewQuery) q.set("preview", "demo");
  for (const [param, id] of [["agent", "log-agent-filter"], ["severity", "log-severity-filter"], ["task", "log-task-filter"], ["q", "log-search"]]) {
    const val = document.getElementById(id).value.trim(); if (val) q.set(param, val);
  }
  const df = (document.getElementById("log-date-from")?.value || "").trim();
  if (df) q.set("from", `${df}T00:00:00`);
  try {
    const payload = await fetchJson(`/api/activity?${q.toString()}`, controller.signal);
    if (gen !== state.activityRequestGen) return;
    payload.events = dedupeEvents(payload.events || []);
    state.activityPayload = payload;
    renderLogs(payload);
  } catch (err) {
    if (err.name !== "AbortError" && gen === state.activityRequestGen) {
      showAlert(`Unable to load activity logs (${err.message}).`);
    }
  } finally {
    if (state.activityInFlight === controller) state.activityInFlight = null;
  }
}

function downloadBlob(filename, content, mimeType) {
  const url = URL.createObjectURL(new Blob([content], { type: mimeType })), a = el("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}

async function exportReportFormat(fmt, filename, mime) {
  const q = buildApiQuery({ format: fmt });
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

function scheduleNextPoll() {
  if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; }
  if (state.autoRefresh && !document.hidden) {
    state.pollTimer = setTimeout(() => { void refreshData(); }, state.lastPollIntervalMs);
  }
}

function setupPolling() {
  const stop = () => { if (state.pollTimer) { clearTimeout(state.pollTimer); state.pollTimer = null; } };
  document.getElementById("polling-toggle-btn").addEventListener("click", (e) => {
    state.autoRefresh = !state.autoRefresh;
    e.currentTarget.textContent = state.autoRefresh ? "Auto-Refresh: On" : "Auto-Refresh: Off";
    e.currentTarget.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");
    updateSyncStamp();
    if (state.autoRefresh) scheduleNextPoll(); else stop();
  });
  document.addEventListener("visibilitychange", () => { if (document.hidden) stop(); else if (state.autoRefresh) { void refreshData(); } });
  window.addEventListener("beforeunload", () => {
    stop();
    if (state.inFlight) state.inFlight.abort();
    if (state.reportInFlight) state.reportInFlight.abort();
    if (state.activityInFlight) state.activityInFlight.abort();
  });
  scheduleNextPoll();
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

  document.getElementById("manual-refresh-btn").addEventListener("click", () => { void refreshData({ manual: true }); });
  document.getElementById("session-select").addEventListener("change", (e) => {
    state.selectedSessionKey = e.target.value;
    if (state.selectedSessionKey === "all") {
      state.selectedSessionReport = state.snapshot?.morning_report || null;
      state.selectedReportSessionKey = "all";
    } else {
      state.selectedSessionReport = null;
      state.selectedReportSessionKey = "";
    }
    if (state.snapshot) renderAll(state.snapshot);
    if (state.selectedSessionKey !== "all") void fetchSelectedMorningReport();
  });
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
    const r = activeMorningReport() || (state.selectedSessionKey !== "all" ? await fetchSelectedMorningReport() : null);
    if (!r) return;
    try { await navigator.clipboard.writeText(`NIGHTOPS AI Morning Report | Session: ${r.session_overview?.session_id} | State: ${r.session_overview?.overall_state} | Elapsed: ${formatDuration(r.execution_duration?.elapsed_seconds)} | Tests: ${r.tests_executed?.status} | Local SonarQube: ${r.quality_gate_results?.status}`); announce("Summary copied."); } catch (_e) { announce("Clipboard unavailable."); }
  });
  document.getElementById("export-json-btn").addEventListener("click", async () => {
    const r = activeMorningReport() || (state.selectedSessionKey !== "all" ? await fetchSelectedMorningReport() : null);
    if (r) downloadBlob("nightops-morning-report.json", JSON.stringify(r, null, 2), "application/json;charset=utf-8");
  });
  document.getElementById("export-md-btn").addEventListener("click", () => void exportReportFormat("markdown", "nightops-morning-report.md", "text/markdown;charset=utf-8"));
  document.getElementById("export-csv-btn").addEventListener("click", () => void exportReportFormat("csv", "nightops-morning-report.csv", "text/csv;charset=utf-8"));
  document.getElementById("print-report-btn").addEventListener("click", () => { switchView("morning-report"); window.print(); });

  setupDialogs(); setupPolling();
  const initialHash = window.location.hash.replace(/^#/, "").split("?")[0];
  switchView(VIEWS[initialHash] ? initialHash : "overview", { updateHash: false });
  void refreshData();
}

init();
