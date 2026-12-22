"""Bounded, schema-validated engineering telemetry store for NIGHTOPS AI."""

from __future__ import annotations

import json
import os
import platform
import shutil
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.audit import sanitize_audit_value
from integrations.process import run_process
from integrations.sonar import (
    DEFAULT_PUBLIC_CLOUD_HOST,
    DEFAULT_PUBLIC_CLOUD_ORGANIZATION,
    DEFAULT_PUBLIC_CLOUD_PROJECT_KEY,
    SonarAdapter,
    SonarError,
    build_sonar_cloud_project_url,
    fetch_public_cloud_snapshot,
    format_sonar_rating,
    is_sonar_cloud_host,
    resolve_sonar_host,
    resolve_sonar_organization,
    resolve_sonar_project_key,
)
from integrations.sonar import HOST as DEFAULT_LOCAL_SONAR_HOST

TELEMETRY_SCHEMA_VERSION = 1
MAX_OBSERVATIONS = 120
MAX_COVERAGE_GAPS = 50
MAX_SONAR_ISSUES = 100
MAX_WORKLOAD_FINDINGS = 40

_PYTEST_STATUS_LABELS = frozenset(
    {"passed", "failed", "skipped", "error", "errors", "xfailed", "xpassed"}
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def telemetry_file_for(workspace: Path) -> Path:
    return workspace.resolve() / "logs" / "telemetry.json"


def _empty_telemetry(*, exists: bool = False, corrupt: bool = False, error: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "exists": exists,
        "corrupt": corrupt,
        "error": error,
        "last_updated": None,
        "observation_count": 0,
        "observations": [],
        "latest": {},
        "sonar_local": {
            "source_mode": "local",
            "status": "unavailable",
            "available": False,
            "quality_gate": {"status": "unavailable", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {},
            "new_measures": {},
            "analyzed_at": None,
            "recovery_hint": (
                "Start local nightops-sonarqube container and run a scan via SonarAdapter.analyze()."
            ),
        },
        "sonar_cloud": {
            "source_mode": "cloud",
            "configured": False,
            "status": "not_configured",
            "available": False,
            "quality_gate": {"status": "not_configured", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {},
            "new_measures": {},
            "analyzed_at": None,
            "note": (
                "Official SonarQube Cloud main-branch verification requires a public repository, "
                "SONAR_HOST_URL=https://sonarqube.us (or https://sonarcloud.io), and SONAR_ORGANIZATION."
            ),
        },
        "host_resources": {"available": False, "source": "stdlib_readonly"},
        "workload_findings": [],
        "scheduler_state": {
            "last_queue_hash": None,
            "last_task_cursor": 0,
            "task_runs": {},
        },
    }


def _extract_pytest_duration(text: str) -> float | None:
    tokens = text.split()
    for idx in range(len(tokens) - 1):
        if tokens[idx] == "in" and tokens[idx + 1].endswith("s"):
            raw_num = tokens[idx + 1][:-1].rstrip(".,;)")
            try:
                return float(raw_num)
            except ValueError:
                continue
    return None


def parse_pytest_counts(output: str) -> dict[str, Any]:
    """Extract structured test counts from pytest stdout/stderr."""
    text = str(output or "")
    counts = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "xfailed": 0, "xpassed": 0}
    matched_any = False
    tokens = text.split()
    for idx in range(len(tokens) - 1):
        num_tok = tokens[idx].lstrip("([")
        lbl_tok = tokens[idx + 1].rstrip(",;.)]").lower()
        if num_tok.isdigit() and lbl_tok in _PYTEST_STATUS_LABELS:
            matched_any = True
            key = "errors" if lbl_tok.startswith("error") else lbl_tok
            counts[key] = int(num_tok)
    if not matched_any:
        return {
            "available": False,
            "passed": None,
            "failed": None,
            "skipped": None,
            "errors": None,
            "total": None,
            "duration_seconds": None,
        }
    total = counts["passed"] + counts["failed"] + counts["skipped"] + counts["errors"]
    duration = _extract_pytest_duration(text)
    return {
        "available": True,
        "passed": counts["passed"],
        "failed": counts["failed"],
        "skipped": counts["skipped"],
        "errors": counts["errors"],
        "total": total,
        "duration_seconds": duration,
    }


def parse_ruff_findings(output: str, passed: bool) -> dict[str, Any]:
    """Parse Ruff output string cleanly into structured status and count."""
    tokens = str(output or "").split()
    findings: int | None = 0 if passed else None
    for idx in range(len(tokens) - 2):
        if (
            tokens[idx].lower() == "found"
            and tokens[idx + 1].isdigit()
            and tokens[idx + 2].lower().startswith("error")
        ):
            findings = int(tokens[idx + 1])
            break
    return {"passed": passed, "status": "passed" if passed else "failed", "findings": findings}


def read_coverage_summary(
    workspace: Path,
    *,
    max_files: int = MAX_COVERAGE_GAPS,
    report_path: Path | None = None,
) -> dict[str, Any]:
    """Read coverage.xml safely into aggregate and per-file coverage metrics."""
    ws = workspace.resolve()
    report = report_path.resolve() if report_path is not None else (ws / "coverage.xml")
    if not report.is_file():
        return {
            "available": False,
            "line_coverage": None,
            "lines_covered": None,
            "lines_valid": None,
            "files": [],
        }
    try:
        root = ET.parse(report).getroot()
        line_cov = round(float(root.attrib["line-rate"]) * 100, 2)
        lines_covered = int(root.attrib["lines-covered"])
        lines_valid = int(root.attrib["lines-valid"])
    except (ET.ParseError, KeyError, ValueError, OSError):
        return {
            "available": False,
            "line_coverage": None,
            "lines_covered": None,
            "lines_valid": None,
            "files": [],
        }

    sources = [Path(item.text) for item in root.findall("./sources/source") if item.text]
    per_file: list[dict[str, Any]] = []
    for cls in root.findall(".//class"):
        filename = cls.attrib.get("filename") or ""
        if not filename:
            continue
        lines = cls.findall("./lines/line")
        valid_cnt = len(lines)
        missed_nums = [int(ln.attrib["number"]) for ln in lines if ln.attrib.get("hits") == "0"]
        rel_name = filename.replace("\\", "/")
        for src in sources:
            cand = (src / filename).resolve()
            if cand.is_file() and cand.is_relative_to(ws):
                rel_name = cand.relative_to(ws).as_posix()
                break
        try:
            cov_pct = round(float(cls.attrib.get("line-rate", "0")) * 100, 2)
        except ValueError:
            cov_pct = 0.0
        per_file.append(
            {
                "file": rel_name,
                "coverage": cov_pct,
                "lines_valid": valid_cnt,
                "lines_missed": len(missed_nums),
                "missing_sample": missed_nums[:12],
            }
        )

    gaps_only = [item for item in per_file if item["lines_missed"] > 0]
    gaps_only.sort(key=lambda item: (-item["lines_missed"], item["coverage"], item["file"]))
    return {
        "available": True,
        "line_coverage": line_cov,
        "lines_covered": lines_covered,
        "lines_valid": lines_valid,
        "files_with_gaps_count": len(gaps_only),
        "files": gaps_only[:max_files],
    }


def _detect_wsl_environment() -> bool:
    if os.name != "posix":
        return False
    if "microsoft" in platform.release().lower():
        return True
    proc_ver = Path("/proc/version")
    if proc_ver.is_file():
        try:
            return "microsoft" in proc_ver.read_text(encoding="utf-8", errors="ignore").lower()
        except OSError:
            return False
    return False


def collect_host_resources(workspace: Path) -> dict[str, Any]:
    """Collect lightweight stdlib-only CPU/memory/disk health snapshot."""
    ws = workspace.resolve()
    is_wsl = _detect_wsl_environment()
    info: dict[str, Any] = {
        "available": True,
        "captured_at": _utc_now_iso(),
        "platform": os.name,
        "is_wsl": is_wsl,
        "filesystem_scope": "wsl_virtual_rootfs" if is_wsl else "host_workspace_fs",
        "filesystem_label": (
            "Workspace FS (WSL Virtual Disk)" if is_wsl else "Workspace Filesystem"
        ),
        "source": "stdlib_readonly",
        "disk_total_gb": None,
        "disk_used_gb": None,
        "disk_free_gb": None,
        "disk_used_percent": None,
        "load_avg_1m": None,
        "memory_total_mb": None,
        "memory_available_mb": None,
        "memory_used_percent": None,
    }
    try:
        usage = shutil.disk_usage(ws)
        gib = 1024**3
        info["disk_total_gb"] = round(usage.total / gib, 2)
        info["disk_used_gb"] = round(usage.used / gib, 2)
        info["disk_free_gb"] = round(usage.free / gib, 2)
        if usage.total > 0:
            info["disk_used_percent"] = round((usage.used / usage.total) * 100, 1)
    except OSError:
        pass

    if hasattr(os, "getloadavg"):
        try:
            info["load_avg_1m"] = round(float(os.getloadavg()[0]), 2)
        except OSError:
            pass

    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            parsed: dict[str, int] = {}
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if ":" not in line:
                    continue
                key, rest = line.split(":", 1)
                parts = rest.strip().split()
                if parts and parts[0].isdigit():
                    parsed[key] = int(parts[0])
            tot_kb = parsed.get("MemTotal")
            avail_kb = parsed.get("MemAvailable", parsed.get("MemFree"))
            if tot_kb and avail_kb is not None and tot_kb > 0:
                info["memory_total_mb"] = round(tot_kb / 1024, 1)
                info["memory_available_mb"] = round(avail_kb / 1024, 1)
                info["memory_used_percent"] = round(((tot_kb - avail_kb) / tot_kb) * 100, 1)
        except OSError:
            pass

    return info


def classify_sonar_issues(issues: list[dict[str, Any]]) -> dict[str, Any]:
    """Separate SonarQube MQR impact classifications from legacy issue classifications."""
    mqr_quality: dict[str, int] = {"SECURITY": 0, "RELIABILITY": 0, "MAINTAINABILITY": 0}
    mqr_severity: dict[str, int] = {"BLOCKER": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    legacy_type: dict[str, int] = {
        "VULNERABILITY": 0,
        "BUG": 0,
        "CODE_SMELL": 0,
        "SECURITY_HOTSPOT": 0,
    }
    legacy_severity: dict[str, int] = {
        "BLOCKER": 0,
        "CRITICAL": 0,
        "MAJOR": 0,
        "MINOR": 0,
        "INFO": 0,
    }

    for issue in issues:
        if not isinstance(issue, dict):
            continue
        impacts = issue.get("mqr_impacts") or issue.get("impacts") or []
        if isinstance(impacts, list) and impacts:
            for imp in impacts:
                if not isinstance(imp, dict):
                    continue
                qual = str(imp.get("softwareQuality") or "").upper()
                sev = str(imp.get("severity") or "").upper()
                if qual:
                    mqr_quality[qual] = mqr_quality.get(qual, 0) + 1
                if sev:
                    mqr_severity[sev] = mqr_severity.get(sev, 0) + 1

        ltype = str(issue.get("legacy_type") or "").upper()
        if not ltype and not impacts:
            ltype = str(issue.get("category") or "").upper()
        if ltype:
            legacy_type[ltype] = legacy_type.get(ltype, 0) + 1

        lsev = str(issue.get("legacy_severity") or issue.get("severity") or "").upper()
        if lsev:
            legacy_severity[lsev] = legacy_severity.get(lsev, 0) + 1

    return {
        "mqr_counts": {"quality": mqr_quality, "severity": mqr_severity},
        "legacy_counts": {"type": legacy_type, "severity": legacy_severity},
    }


def _probe_single_sonar_target(
    *,
    host_url: str,
    organization: str | None,
    project_key: str,
    token: str | None,
    source_mode: str,
) -> dict[str, Any]:
    adapter = SonarAdapter(
        host_url=host_url,
        organization=organization,
        project_key=project_key,
    )
    now = _utc_now_iso()
    try:
        gate = adapter.fetch_quality_gate(token=token, timeout=5)
        issues_res = adapter.fetch_issues(token=token, timeout=5)
    except (SonarError, RuntimeError, ValueError) as exc:
        return {
            "source_mode": source_mode,
            "configured": True,
            "available": False,
            "status": "unavailable",
            "error": type(exc).__name__,
            "project_key": project_key,
            "checked_at": now,
            "quality_gate": {"status": "unavailable", "source_mode": source_mode, "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {},
            "new_measures": {},
            "recovery_hint": (
                f"Verify {source_mode} SonarQube connectivity, service status, and server-side token."
            ),
        }

    measures_dict: dict[str, Any] = {}
    new_measures_dict: dict[str, Any] = {}
    try:
        mres = adapter.fetch_measures(token=token, timeout=5)
        measures_dict = mres.get("metrics") or {}
        new_measures_dict = mres.get("new_metrics") or {}
    except (SonarError, RuntimeError, ValueError):
        # Project-analysis tokens may allow qualitygate/issues while rejecting measures API (403).
        pass

    for cond in gate.get("conditions") or []:
        metric = str(cond.get("metric") or "")
        actual = cond.get("actual")
        if metric and actual not in (None, "") and metric not in new_measures_dict:
            new_measures_dict[metric] = actual

    classified = classify_sonar_issues(issues_res.get("issues") or [])
    compact_issues = [
        {
            "issue_id": item.get("issue_id"),
            "rule": item.get("rule"),
            "severity": item.get("severity"),
            "category": item.get("category"),
            "legacy_type": item.get("legacy_type"),
            "legacy_severity": item.get("legacy_severity"),
            "mqr_impacts": item.get("mqr_impacts") or [],
            "file_path": item.get("file_path"),
            "line": item.get("line"),
            "status": item.get("status"),
            "description": item.get("description"),
            "source_mode": source_mode,
        }
        for item in (issues_res.get("issues") or [])[:MAX_SONAR_ISSUES]
    ]

    return {
        "source_mode": source_mode,
        "configured": True,
        "available": True,
        "status": gate.get("status", "unavailable"),
        "project_key": project_key,
        "analyzed_at": now,
        "checked_at": now,
        "quality_gate": gate,
        "issues": {
            "total": issues_res.get("total", len(compact_issues)),
            "items": compact_issues,
            **classified,
        },
        "measures": measures_dict,
        "new_measures": new_measures_dict,
        "recovery_hint": None,
    }


def probe_sonarqube_telemetry(
    workspace: Path,
    *,
    token: str | None = None,
    probe_public_cloud: bool = False,
) -> dict[str, Any]:
    """Query local SonarQube and official SonarQube Cloud separately."""
    _ = workspace
    project_key = resolve_sonar_project_key()
    env_host = os.environ.get("SONAR_HOST_URL", "").strip()
    local_host = (
        env_host
        if env_host and not is_sonar_cloud_host(env_host)
        else DEFAULT_LOCAL_SONAR_HOST
    )

    local_result = _probe_single_sonar_target(
        host_url=local_host,
        organization=None,
        project_key=project_key,
        token=token,
        source_mode="local",
    )

    cloud_org = resolve_sonar_organization()
    cloud_configured = bool(is_sonar_cloud_host(resolve_sonar_host()) and cloud_org)
    public_cloud_key = (
        os.environ.get("SONAR_CLOUD_PROJECT_KEY", "").strip()
        or DEFAULT_PUBLIC_CLOUD_PROJECT_KEY
    )
    public_cloud_host = (
        resolve_sonar_host()
        if is_sonar_cloud_host(resolve_sonar_host())
        else DEFAULT_PUBLIC_CLOUD_HOST
    )
    public_cloud_org = cloud_org or DEFAULT_PUBLIC_CLOUD_ORGANIZATION
    project_url = build_sonar_cloud_project_url(
        project_key=public_cloud_key,
        host_url=public_cloud_host,
    )

    if cloud_configured:
        cloud_result = _probe_single_sonar_target(
            host_url=resolve_sonar_host(),
            organization=cloud_org,
            project_key=project_key,
            token=token,
            source_mode="cloud",
        )
        cloud_result["project_url"] = project_url
        cloud_result["connection_status"] = "connected" if cloud_result.get("available") else "unavailable"
        cloud_result["security_rating"] = format_sonar_rating(
            (cloud_result.get("measures") or {}).get("security_rating")
        )
        cloud_result["new_security_rating"] = format_sonar_rating(
            (cloud_result.get("new_measures") or {}).get("new_security_rating")
        )
    elif probe_public_cloud:
        checked_at = _utc_now_iso()
        try:
            pub = fetch_public_cloud_snapshot(
                host_url=public_cloud_host,
                project_key=public_cloud_key,
                organization=public_cloud_org,
                timeout=8,
            )
            classified = classify_sonar_issues(pub.get("issues_list") or [])
            compact_issues = [
                {
                    "issue_id": item.get("issue_id"),
                    "rule": item.get("rule"),
                    "severity": item.get("severity"),
                    "category": item.get("category"),
                    "legacy_type": item.get("legacy_type"),
                    "legacy_severity": item.get("legacy_severity"),
                    "mqr_impacts": item.get("mqr_impacts") or [],
                    "file_path": item.get("file_path"),
                    "line": item.get("line"),
                    "status": item.get("status"),
                    "description": item.get("description"),
                    "source_mode": "cloud",
                }
                for item in (pub.get("issues_list") or [])[:MAX_SONAR_ISSUES]
            ]
            cloud_result = {
                "source_mode": "cloud",
                "configured": True,
                "available": True,
                "connection_status": "connected",
                "status": pub["status"],
                "project_key": pub["project_key"],
                "project_url": pub["project_url"],
                "organization": pub["organization"],
                "analyzed_at": pub.get("analyzed_at"),
                "analyzed_commit": pub.get("analyzed_commit"),
                "checked_at": checked_at,
                "quality_gate": pub["quality_gate"],
                "issues": {
                    "total": pub.get("issues_total", len(compact_issues)),
                    "items": compact_issues,
                    **classified,
                },
                "measures": pub.get("measures") or {},
                "new_measures": pub.get("new_measures") or {},
                "security_rating": pub.get("security_rating"),
                "new_security_rating": pub.get("new_security_rating"),
                "recovery_hint": None,
            }
        except (SonarError, RuntimeError, ValueError) as exc:
            cloud_result = {
                "source_mode": "cloud",
                "configured": False,
                "available": False,
                "connection_status": "unavailable",
                "status": "unavailable",
                "error": type(exc).__name__,
                "project_key": public_cloud_key,
                "project_url": project_url,
                "analyzed_at": None,
                "analyzed_commit": None,
                "checked_at": checked_at,
                "quality_gate": {"status": "unavailable", "source_mode": "cloud", "conditions": []},
                "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
                "measures": {},
                "new_measures": {},
                "security_rating": None,
                "new_security_rating": None,
                "note": (
                    f"Unable to reach official SonarQube Cloud API right now ({type(exc).__name__}). "
                    "Inspect official results via the project link; no Cloud PASS is assumed."
                ),
            }
    else:
        cloud_result = {
            "source_mode": "cloud",
            "configured": False,
            "available": False,
            "connection_status": "not_connected",
            "status": "not_configured",
            "project_key": public_cloud_key,
            "project_url": project_url,
            "analyzed_at": None,
            "analyzed_commit": None,
            "checked_at": _utc_now_iso(),
            "quality_gate": {"status": "not_configured", "source_mode": "cloud", "conditions": []},
            "issues": {"total": 0, "items": [], "mqr_counts": {}, "legacy_counts": {}},
            "measures": {},
            "new_measures": {},
            "note": (
                "Local Cloud polling not configured in this offline call (no SONAR_ORGANIZATION "
                "env or public Cloud probe requested). Official Cloud results may still exist at "
                "the linked project overview."
            ),
        }

    return {"sonar_local": local_result, "sonar_cloud": cloud_result}


def load_telemetry(workspace: Path) -> dict[str, Any]:
    """Safely load and validate persisted bounded telemetry without mutating disk."""
    path = telemetry_file_for(workspace)
    if not path.is_file():
        return _empty_telemetry(exists=False, corrupt=False)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return _empty_telemetry(exists=True, corrupt=True, error=type(exc).__name__)

    if not isinstance(raw, dict) or raw.get("schema_version") != TELEMETRY_SCHEMA_VERSION:
        return _empty_telemetry(exists=True, corrupt=True, error="InvalidTelemetrySchema")

    observations = raw.get("observations")
    if not isinstance(observations, list):
        return _empty_telemetry(exists=True, corrupt=True, error="InvalidObservationsList")

    cleaned = sanitize_audit_value(raw, max_str=1200)
    cleaned["exists"] = True
    cleaned["corrupt"] = False
    cleaned["error"] = None
    cleaned["observations"] = [
        item for item in observations[-MAX_OBSERVATIONS:] if isinstance(item, dict)
    ]
    cleaned["observation_count"] = len(cleaned["observations"])
    return cleaned


def _save_telemetry_atomic(workspace: Path, data: dict[str, Any]) -> None:
    path = telemetry_file_for(workspace)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _resolve_git_revision(workspace: Path) -> str | None:
    resolved_ws = workspace.resolve()
    if (
        not resolved_ws.is_dir()
        or not (resolved_ws / ".git").exists()
        or str(resolved_ws).startswith("-")
    ):
        return None
    try:
        proc = run_process(
            ["git", "-C", str(resolved_ws), "rev-parse", "HEAD"],
            cwd=resolved_ws,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()[:12]
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def record_telemetry_observation(
    workspace: Path,
    *,
    session_id: str | None,
    mode: str,
    tests_summary: dict[str, Any] | None = None,
    ruff_summary: dict[str, Any] | None = None,
    coverage_summary: dict[str, Any] | None = None,
    filesystem_checks: dict[str, Any] | None = None,
    regression_corpus: dict[str, Any] | None = None,
    sonar_probe: dict[str, Any] | None = None,
    local_sonar_commit: str | None = None,
    host_resources: dict[str, Any] | None = None,
    workload_findings: list[dict[str, Any]] | None = None,
    scheduler_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist one bounded structured engineering telemetry observation atomically."""
    ws = workspace.resolve()
    current = load_telemetry(ws)
    if current.get("corrupt"):
        # Do not silently destroy corrupt telemetry without recording the condition.
        corrupt_bak = telemetry_file_for(ws).with_suffix(".corrupt.json")
        if telemetry_file_for(ws).is_file() and not corrupt_bak.exists():
            os.replace(telemetry_file_for(ws), corrupt_bak)
        current = _empty_telemetry(exists=False, corrupt=False)

    now = _utc_now_iso()
    cov = coverage_summary or current.get("latest", {}).get("coverage") or {}
    tests = tests_summary or current.get("latest", {}).get("tests") or {}
    ruff = ruff_summary or current.get("latest", {}).get("ruff") or {}
    sonar_loc = (sonar_probe or {}).get("sonar_local") or current.get("sonar_local")
    sonar_cld = (sonar_probe or {}).get("sonar_cloud") or current.get("sonar_cloud")
    if isinstance(sonar_loc, dict) and local_sonar_commit:
        sonar_loc = {**sonar_loc, "analyzed_commit": local_sonar_commit[:40]}

    # Preserve last verified local SonarQube snapshot as explicitly labeled historical
    # if a subsequent poll sees the container disconnected.
    prev_loc = current.get("sonar_local") or {}
    if (
        isinstance(sonar_loc, dict)
        and not sonar_loc.get("available")
        and prev_loc.get("available")
    ):
        sonar_loc = {
            **sonar_loc,
            "last_verified_historical": {
                "analyzed_at": prev_loc.get("analyzed_at"),
                "quality_gate": prev_loc.get("quality_gate"),
                "measures": prev_loc.get("measures"),
                "new_measures": prev_loc.get("new_measures"),
                "issues": prev_loc.get("issues"),
                "is_historical": True,
            },
        }

    source_rev = _resolve_git_revision(ws)
    obs = sanitize_audit_value(
        {
            "timestamp": now,
            "session_id": session_id or "local-monitor",
            "mode": mode,
            "source_commit": source_rev,
            "measurement_source": "tester_pytest_ruff_coverage",
            "test_scope": (
                "agents,integrations,main,run_workflow,run_queue,run_scheduler,"
                "run_dashboard,run_onboarding,approve_proposal,omega_runtime"
            ),
            "tests_passed": tests.get("passed"),
            "tests_failed": tests.get("failed"),
            "tests_skipped": tests.get("skipped"),
            "tests_total": tests.get("total"),
            "tests_status": "passed"
            if (tests.get("failed") == 0 and tests.get("errors", 0) == 0 and tests.get("available"))
            else ("failed" if tests.get("available") else tests.get("status", "unavailable")),
            "ruff_findings": ruff.get("findings"),
            "ruff_status": ruff.get("status", "unavailable"),
            "coverage_percent": cov.get("line_coverage"),
            "sonar_local_gate": (sonar_loc or {}).get("status", "unavailable"),
            "sonar_local_new_coverage": (sonar_loc or {}).get("new_measures", {}).get("new_coverage"),
            "filesystem_passed": all(filesystem_checks.values())
            if isinstance(filesystem_checks, dict) and filesystem_checks
            else None,
            "regression_failed": (regression_corpus or {}).get("failed"),
        },
        max_str=400,
    )

    observations = list(current.get("observations") or [])
    observations.append(obs)
    observations = observations[-MAX_OBSERVATIONS:]

    updated_latest = {
        "captured_at": now,
        "session_id": session_id or "local-monitor",
        "mode": mode,
        "source_commit": source_rev,
        "measurement_source": "tester_pytest_ruff_coverage",
        "test_scope": obs.get("test_scope"),
        "tests": sanitize_audit_value(tests, max_str=400),
        "ruff": sanitize_audit_value(ruff, max_str=400),
        "coverage": sanitize_audit_value(cov, max_str=400),
        "filesystem_checks": sanitize_audit_value(
            filesystem_checks or current.get("latest", {}).get("filesystem_checks") or {},
            max_str=400,
        ),
        "regression_corpus": sanitize_audit_value(
            regression_corpus or current.get("latest", {}).get("regression_corpus") or {},
            max_str=400,
        ),
    }

    payload = {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "last_updated": now,
        "observation_count": len(observations),
        "observations": observations,
        "latest": updated_latest,
        "sonar_local": sanitize_audit_value(sonar_loc, max_str=500),
        "sonar_cloud": sanitize_audit_value(sonar_cld, max_str=500),
        "host_resources": sanitize_audit_value(
            host_resources or collect_host_resources(ws), max_str=200
        ),
        "workload_findings": sanitize_audit_value(
            (workload_findings if workload_findings is not None else current.get("workload_findings"))
            or [],
            max_str=400,
        )[:MAX_WORKLOAD_FINDINGS],
        "scheduler_state": sanitize_audit_value(
            scheduler_state if scheduler_state is not None else current.get("scheduler_state") or {},
            max_str=400,
        ),
    }
    _save_telemetry_atomic(ws, payload)
    return {**payload, "exists": True, "corrupt": False, "error": None}


def update_scheduler_telemetry_state(
    workspace: Path,
    *,
    scheduler_state: dict[str, Any] | None = None,
    workload_findings: list[dict[str, Any]] | None = None,
) -> None:
    """Update scheduler cursor or workload findings without duplicating chart observations."""
    ws = workspace.resolve()
    current = load_telemetry(ws)
    if current.get("corrupt"):
        return
    base = {k: v for k, v in current.items() if k not in {"exists", "corrupt", "error"}}
    base["last_updated"] = _utc_now_iso()
    if scheduler_state is not None:
        base["scheduler_state"] = sanitize_audit_value(scheduler_state, max_str=400)
    if workload_findings is not None:
        base["workload_findings"] = sanitize_audit_value(workload_findings, max_str=400)[
            :MAX_WORKLOAD_FINDINGS
        ]
    _save_telemetry_atomic(ws, base)


def _extract_detail_token(details: str, prefix: str) -> str | None:
    """Extract space-delimited key=value token from details string in linear time."""
    for token in details.split():
        if token.startswith(prefix):
            val = token[len(prefix) :].strip()
            if val:
                return val
    return None


def summarize_historical_sessions(workspace: Path) -> list[dict[str, Any]]:
    """Derive truthful historical and current session intervals from events.jsonl."""
    log_path = workspace.resolve() / "logs" / "events.jsonl"
    if not log_path.is_file():
        return []

    sessions: list[dict[str, Any]] = []
    active: dict[str, Any] | None = None

    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for idx, line in enumerate(handle, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    ev = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ev, dict):
                    continue
                ts = str(ev.get("timestamp") or "")
                ev_name = str(ev.get("event") or "")
                details = str(ev.get("details") or "")

                if ev_name == "scheduler_started":
                    if active is not None:
                        active["status"] = "interrupted"
                        active["interrupted"] = True
                        sessions.append(active)
                    raw_sid = ev.get("session_id") or _extract_detail_token(details, "session_id=")
                    win_token = _extract_detail_token(details, "window=")
                    cfg_secs: int | None = None
                    if win_token and win_token.endswith("s") and win_token[:-1].isdigit():
                        cfg_secs = int(win_token[:-1])
                    active = {
                        "session_key": f"session-{len(sessions) + 1}",
                        "session_id": str(raw_sid) if raw_sid else None,
                        "started_at": ts,
                        "ended_at": ts,
                        "event_count": 1,
                        "details": details[:120],
                        "mode": "offline" if "mode=offline" in details else "live_or_legacy",
                        "configured_duration_seconds": cfg_secs,
                        "status": "interrupted_or_active",
                        "interrupted": False,
                        "line_start": idx,
                        "line_end": idx,
                    }
                elif active is not None:
                    active["ended_at"] = ts or active["ended_at"]
                    active["event_count"] += 1
                    active["line_end"] = idx
                    if ev_name == "scheduler_stopped":
                        active["status"] = (
                            "stopped_by_operator"
                            if "operator" in details.lower()
                            else "completed_or_ended"
                        )
                        active["interrupted"] = False
                        sessions.append(active)
                        active = None
    except OSError:
        return []

    if active is not None:
        # Check if elapsed > 120s since last event without scheduler_stopped -> interrupted
        active["status"] = "interrupted_no_stop_event"
        active["interrupted"] = True
        sessions.append(active)

    return sessions[-20:]
