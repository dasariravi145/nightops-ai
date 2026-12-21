"""Evidence-driven engineering discovery, deduplicated backlog generation, and prioritization."""

from __future__ import annotations

import hashlib
import json
import os
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.devops_analyzer import discover_devops_and_security_findings
from agents.filesystem_checks import filesystem_cycle
from agents.issue_prioritizer import (
    HIGH_RISK_KEYWORDS,
    SECURITY_SENSITIVE_PATHS,
    _canonical_rel_path,
)
from agents.platform_compat import exclusive_file_lock
from agents.tx_journal import TransactionJournal
from agents.workflow_state import WorkflowStateStore
from integrations.budget import operating_mode
from integrations.control import ROOT
from integrations.sonar import SonarAdapter, SonarError

DISCOVERY_FINDINGS_FILE = ROOT / "logs" / "findings.json"
BACKLOG_FILE = ROOT / "logs" / "backlog.json"
BACKLOG_LOCK = ROOT / "logs" / "backlog.lock"

FINDING_CLASSIFICATIONS = frozenset({
    "confirmed_finding",
    "improvement_opportunity",
    "unverified_suspicion",
})

TASK_CATEGORIES = frozenset({
    "test_coverage",
    "regression_test",
    "lint_remediation",
    "reliability",
    "security_remediation",
    "devops_remediation",
    "cicd_review",
    "configuration_correction",
    "documentation_improvement",
    "dependency_review",
    "recovery_verification",
    "documentation_spec",
})

SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 30,
    "medium": 18,
    "low": 10,
    "info": 4,
}

CONFIDENCE_WEIGHTS = {
    "high": 20,
    "medium": 10,
    "low": 2,
}

RISK_PENALTY = {
    "low": 0,
    "medium": 12,
    "high": 28,
    "blocked": 50,
}

PROTECTED_FILE_RULES = (
    "never_modify_credentials",
    "never_bypass_human_approval",
    "never_weaken_quality_gate",
    "never_auto_merge_or_push",
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _file_sha256(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def _stable_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10].upper()
    return f"{prefix}-{digest}"


@dataclass(frozen=True)
class EngineeringFinding:
    """Structured evidence-backed finding discovered in a repository."""

    finding_id: str
    repo_id: str
    source_type: str
    source_timestamp: str
    baseline_commit: str | None
    affected_file: str
    line_range: str | None
    evidence_ref: str
    classification: str
    severity: str
    confidence: str
    estimated_impact: str
    recommended_action: str
    verification_strategy: str
    file_fingerprint: str | None = None
    rule_id: str | None = None
    quality_gate_impact: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _resolve_coverage_file_rel(repo_root: Path, filename: str, sources: list[Path]) -> str | None:
    norm = filename.replace("\\", "/").lstrip("/")
    if (repo_root / norm).is_file():
        return norm
    for src in sources:
        candidate = (src / norm).resolve()
        if candidate.is_file() and candidate.is_relative_to(repo_root.resolve()):
            return candidate.relative_to(repo_root.resolve()).as_posix()
    return None


def discover_coverage_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    min_missed_lines: int = 8,
) -> list[EngineeringFinding]:
    """Identify significant test coverage opportunities without flagging every line as a defect."""
    cov_path = repo_root / "coverage.xml"
    if not cov_path.is_file():
        return []
    try:
        root = ET.parse(cov_path).getroot()
    except (ET.ParseError, OSError):
        return []

    sources = [Path(el.text) for el in root.findall("./sources/source") if el.text]
    now = _utc_now()
    findings: list[EngineeringFinding] = []
    for cls in root.findall(".//class"):
        filename = cls.attrib.get("filename") or ""
        rel_path = _resolve_coverage_file_rel(repo_root, filename, sources)
        if not rel_path:
            continue
        missing = [
            int(line.attrib["number"])
            for line in cls.findall("./lines/line")
            if line.attrib.get("hits") == "0" and line.attrib.get("number", "").isdigit()
        ]
        line_rate = float(cls.attrib.get("line-rate", "1.0")) * 100.0
        # Only report meaningful gaps (<85% and >= min_missed_lines), never every 1-line uncovered branch.
        if len(missing) < min_missed_lines and line_rate >= 85.0:
            continue
        if not missing:
            continue
        line_span = f"{missing[0]}-{missing[-1]}" if len(missing) > 1 else str(missing[0])
        is_core = rel_path.startswith(("agents/", "integrations/", "run_"))
        severity = "medium" if (line_rate < 75.0 and is_core) else "low"
        findings.append(
            EngineeringFinding(
                finding_id=_stable_id("FND", repo_id, "coverage_xml", rel_path, "coverage_gap"),
                repo_id=repo_id,
                source_type="coverage_xml",
                source_timestamp=now,
                baseline_commit=baseline_commit,
                affected_file=rel_path,
                line_range=line_span,
                evidence_ref="coverage.xml",
                classification="improvement_opportunity",
                severity=severity,
                confidence="high",
                estimated_impact=f"{len(missing)} uncovered lines ({line_rate:.1f}% covered)",
                recommended_action=f"Add targeted unit tests covering lines {line_span} in {rel_path}.",
                verification_strategy="isolated_pytest_coverage",
                file_fingerprint=_file_sha256(repo_root / rel_path),
                rule_id="COVERAGE_GAP",
                quality_gate_impact=line_rate < 80.0,
                details={"coverage_percent": round(line_rate, 2), "missing_lines_count": len(missing)},
            )
        )
    return findings


def discover_ruff_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    ruff_diagnostics: list[dict[str, Any]] | None = None,
) -> list[EngineeringFinding]:
    """Convert structured Ruff JSON diagnostics or recorded telemetry lint counts into findings."""
    now = _utc_now()
    findings: list[EngineeringFinding] = []
    if ruff_diagnostics:
        for item in ruff_diagnostics:
            raw_file = str(item.get("filename") or item.get("file") or "").strip()
            if not raw_file:
                continue
            raw_p = Path(raw_file)
            if raw_p.is_absolute() and raw_p.resolve().is_relative_to(repo_root.resolve()):
                raw_file = raw_p.resolve().relative_to(repo_root.resolve()).as_posix()
            try:
                rel = _canonical_rel_path(str(repo_root), raw_file)
            except (ValueError, PermissionError):
                continue
            code = str(item.get("code") or "RUFF")
            loc = item.get("location") or {}
            row = loc.get("row") if isinstance(loc, dict) else item.get("line")
            message = str(item.get("message") or "Ruff lint violation")
            findings.append(
                EngineeringFinding(
                    finding_id=_stable_id("FND", repo_id, "ruff", rel, f"{code}:{row or 0}"),
                    repo_id=repo_id,
                    source_type="ruff",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range=str(row) if row else None,
                    evidence_ref=f"ruff:{code}",
                    classification="confirmed_finding",
                    severity="medium" if code.startswith(("E9", "F", "S", "B")) else "low",
                    confidence="high",
                    estimated_impact=f"Lint defect ({code}): {message[:120]}",
                    recommended_action=f"Resolve Ruff {code} in {rel} without suppressing rules.",
                    verification_strategy="isolated_ruff_and_pytest",
                    file_fingerprint=_file_sha256(repo_root / rel),
                    rule_id=code,
                    quality_gate_impact=True,
                )
            )
    return findings


def discover_sonarqube_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    sonar_issues: list[dict[str, Any]] | None = None,
    sonar_gate: dict[str, Any] | None = None,
    probe_sonar: bool = False,
) -> tuple[list[EngineeringFinding], dict[str, Any]]:
    """Collect confirmed SonarQube issue & quality-gate findings without masking unavailability."""
    now = _utc_now()
    status_meta: dict[str, Any] = {"queried": probe_sonar, "available": False, "issue_count": 0}
    issues = list(sonar_issues or [])
    gate = dict(sonar_gate or {})

    if probe_sonar and sonar_issues is None:
        try:
            adapter = SonarAdapter()
            issues_resp = adapter.fetch_issues()
            gate = adapter.fetch_quality_gate()
            issues = list(issues_resp.get("issues") or [])
            status_meta["available"] = True
        except (SonarError, RuntimeError, ValueError, OSError) as exc:
            status_meta["available"] = False
            status_meta["error"] = type(exc).__name__
            return (
                [
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "sonarqube_service", "sonar-project.properties", "unavailable"),
                        repo_id=repo_id,
                        source_type="sonarqube_status",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="sonar-project.properties",
                        line_range=None,
                        evidence_ref=f"sonar_probe:{type(exc).__name__}",
                        classification="unverified_suspicion",
                        severity="medium",
                        confidence="medium",
                        estimated_impact="SonarQube service unavailable; remote issues unverified.",
                        recommended_action="Verify SonarQube availability before concluding gate passes.",
                        verification_strategy="sonarqube_connectivity_check",
                        file_fingerprint=_file_sha256(repo_root / "sonar-project.properties"),
                        rule_id="SONAR_UNAVAILABLE",
                        quality_gate_impact=True,
                    )
                ],
                status_meta,
            )
    elif sonar_issues is not None:
        status_meta["available"] = True

    status_meta["issue_count"] = len(issues)
    findings: list[EngineeringFinding] = []
    for raw in issues:
        comp = str(raw.get("file") or raw.get("component") or "")
        if ":" in comp:
            comp = comp.split(":", 1)[-1]
        try:
            rel = _canonical_rel_path(str(repo_root), comp) if comp else "pyproject.toml"
        except (ValueError, PermissionError):
            rel = "pyproject.toml"
        rule = str(raw.get("rule") or "SONAR_RULE")
        line = raw.get("line")
        sev = str(raw.get("severity") or "MEDIUM").lower()
        norm_sev = "high" if sev in {"blocker", "critical", "major", "high"} else "low"
        findings.append(
            EngineeringFinding(
                finding_id=_stable_id("FND", repo_id, "sonarqube_issue", rel, f"{rule}:{line or 0}"),
                repo_id=repo_id,
                source_type="sonarqube",
                source_timestamp=now,
                baseline_commit=baseline_commit,
                affected_file=rel,
                line_range=str(line) if line else None,
                evidence_ref=str(raw.get("key") or rule),
                classification="confirmed_finding",
                severity=norm_sev,
                confidence="high",
                estimated_impact=str(raw.get("message") or "SonarQube issue reported")[:140],
                recommended_action=f"Fix SonarQube rule {rule} in {rel}.",
                verification_strategy="isolated_tests_and_sonar_gate",
                file_fingerprint=_file_sha256(repo_root / rel),
                rule_id=rule,
                quality_gate_impact=True,
                details={"issue_type": raw.get("type")},
            )
        )

    if gate and gate.get("passed") is False:
        findings.append(
            EngineeringFinding(
                finding_id=_stable_id("FND", repo_id, "sonarqube_gate", "sonar-project.properties", "gate_failed"),
                repo_id=repo_id,
                source_type="sonarqube_gate",
                source_timestamp=now,
                baseline_commit=baseline_commit,
                affected_file="sonar-project.properties",
                line_range=None,
                evidence_ref=f"sonar_gate:{gate.get('raw_status') or gate.get('status')}",
                classification="confirmed_finding",
                severity="high",
                confidence="high",
                estimated_impact="SonarQube quality gate failed or errored.",
                recommended_action="Inspect failing quality gate conditions and resolve root causes.",
                verification_strategy="sonarqube_quality_gate_check",
                file_fingerprint=_file_sha256(repo_root / "sonar-project.properties"),
                rule_id="SONAR_QUALITY_GATE",
                quality_gate_impact=True,
            )
        )
    return findings, status_meta


def discover_integrity_and_config_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    run_fs_checks: bool = True,
) -> list[EngineeringFinding]:
    """Inspect telemetry tests, regression corpus, checkpoints, journals, manifests, and docs."""
    now = _utc_now()
    findings: list[EngineeringFinding] = []

    # 1. Existing telemetry test/lint failure signals
    tele_file = repo_root / "logs" / "telemetry.json"
    if tele_file.is_file():
        try:
            tele = json.loads(tele_file.read_text(encoding="utf-8"))
            latest = tele.get("latest") if isinstance(tele, dict) else None
            if isinstance(latest, dict):
                tests_blk = latest.get("tests") if isinstance(latest.get("tests"), dict) else {}
                failed = latest.get("tests_failed")
                if failed is None:
                    failed = tests_blk.get("failed")
                if isinstance(failed, int) and failed > 0:
                    findings.append(
                        EngineeringFinding(
                            finding_id=_stable_id("FND", repo_id, "pytest", "tests", "failures"),
                            repo_id=repo_id,
                            source_type="pytest",
                            source_timestamp=str(latest.get("captured_at") or latest.get("timestamp") or now),
                            baseline_commit=baseline_commit,
                            affected_file="tests",
                            line_range=None,
                            evidence_ref="logs/telemetry.json",
                            classification="confirmed_finding",
                            severity="high",
                            confidence="high",
                            estimated_impact=f"{failed} automated test failure(s) in latest telemetry.",
                            recommended_action="Investigate failing test cases and fix regression without weakening assertions.",
                            verification_strategy="isolated_pytest",
                            rule_id="PYTEST_FAILURE",
                            quality_gate_impact=True,
                        )
                    )
        except (OSError, json.JSONDecodeError):
            pass

    # 2. Regression corpus integrity
    reg_file = repo_root / "logs" / "regression-corpus.json"
    if reg_file.is_file():
        try:
            reg = json.loads(reg_file.read_text(encoding="utf-8"))
            cases = reg if isinstance(reg, list) else reg.get("cases", []) if isinstance(reg, dict) else []
            failing_cases = [c for c in cases if isinstance(c, dict) and c.get("passed") is False]
            if failing_cases:
                findings.append(
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "regression_corpus", "tests", len(failing_cases)),
                        repo_id=repo_id,
                        source_type="regression_corpus",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="tests",
                        line_range=None,
                        evidence_ref="logs/regression-corpus.json",
                        classification="confirmed_finding",
                        severity="high",
                        confidence="high",
                        estimated_impact=f"{len(failing_cases)} retained regression case(s) failing.",
                        recommended_action="Add/repair regression test coverage and fix root cause.",
                        verification_strategy="regression_corpus_runner",
                        rule_id="REGRESSION_FAILURE",
                    )
                )
        except (OSError, json.JSONDecodeError):
            pass

    # 3. Unresolved transaction journal or corrupted workflow checkpoints
    if repo_root.resolve() == ROOT.resolve():
        if TransactionJournal(repo_root).has_unresolved():
            findings.append(
                EngineeringFinding(
                    finding_id=_stable_id("FND", repo_id, "tx_journal", "logs/tx-journal.json", "unresolved"),
                    repo_id=repo_id,
                    source_type="recovery_check",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file="agents/tx_journal.py",
                    line_range=None,
                    evidence_ref="logs/tx-journal.json",
                    classification="confirmed_finding",
                    severity="critical",
                    confidence="high",
                    estimated_impact="Unresolved transaction journal detected; crash recovery required.",
                    recommended_action="Run crash recovery before applying any further file changes.",
                    verification_strategy="tx_journal_recovery_check",
                    rule_id="UNRESOLVED_TX_JOURNAL",
                )
            )
        if WorkflowStateStore().state_file.exists():
            try:
                WorkflowStateStore().load_all()
            except ValueError as exc:
                findings.append(
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "workflow_state", "logs/workflow-state.json", "corrupt"),
                        repo_id=repo_id,
                        source_type="recovery_check",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="agents/workflow_state.py",
                        line_range=None,
                        evidence_ref=f"workflow_state:{type(exc).__name__}",
                        classification="confirmed_finding",
                        severity="critical",
                        confidence="high",
                        estimated_impact="Workflow state integrity validation failed.",
                        recommended_action="Inspect workflow state integrity metadata and recover safely.",
                        verification_strategy="workflow_state_validation",
                        rule_id="CORRUPT_WORKFLOW_STATE",
                    )
                )

    # 4. Dependency manifest hygiene check (explicitly NOT claiming CVEs without advisory DB)
    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            deps = parsed.get("project", {}).get("dependencies", [])
            unpinned = [str(d) for d in deps if isinstance(d, str) and "==" not in d and "~=" not in d]
            if unpinned:
                findings.append(
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "dependency_manifest", "pyproject.toml", "unpinned"),
                        repo_id=repo_id,
                        source_type="dependency_manifest",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="pyproject.toml",
                        line_range="1",
                        evidence_ref="pyproject.toml",
                        classification="improvement_opportunity",
                        severity="low",
                        confidence="high",
                        estimated_impact=f"{len(unpinned)} dependency spec(s) use range constraints (no CVE claimed).",
                        recommended_action="Review pinned dependency lock strategy with human approval.",
                        verification_strategy="dependency_manifest_review",
                        file_fingerprint=_file_sha256(pyproject),
                        rule_id="UNPINNED_DEPENDENCY_RANGE",
                    )
                )
        except (OSError, tomllib.TOMLDecodeError):
            pass

    # 5. Configuration & documentation consistency check
    sonar_props = repo_root / "sonar-project.properties"
    if sonar_props.is_file():
        try:
            props_text = sonar_props.read_text(encoding="utf-8")
            missing_dirs = [
                d for d in ("agents", "integrations", "dashboard")
                if (repo_root / d).is_dir() and d not in props_text
            ]
            if missing_dirs:
                findings.append(
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "config_check", "sonar-project.properties", ",".join(missing_dirs)),
                        repo_id=repo_id,
                        source_type="configuration_check",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="sonar-project.properties",
                        line_range="1",
                        evidence_ref="sonar-project.properties",
                        classification="confirmed_finding",
                        severity="medium",
                        confidence="high",
                        estimated_impact=f"Sonar sources omit active module dir(s): {', '.join(missing_dirs)}.",
                        recommended_action="Review sonar.sources scope (requires human approval for config changes).",
                        verification_strategy="sonar_scope_audit",
                        file_fingerprint=_file_sha256(sonar_props),
                        rule_id="SONAR_SOURCE_SCOPE_GAP",
                    )
                )
        except OSError:
            pass

    readme = repo_root / "README.md"
    if readme.is_file():
        try:
            readme_text = readme.read_text(encoding="utf-8")
            if "run_onboarding.py" not in readme_text or "approve_proposal.py" not in readme_text:
                findings.append(
                    EngineeringFinding(
                        finding_id=_stable_id("FND", repo_id, "docs_check", "README.md", "cli_docs_gap"),
                        repo_id=repo_id,
                        source_type="documentation_check",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file="README.md",
                        line_range="1",
                        evidence_ref="README.md",
                        classification="improvement_opportunity",
                        severity="low",
                        confidence="high",
                        estimated_impact="README.md does not document onboarding/approval CLI workflows.",
                        recommended_action="Prepare a documentation improvement proposal for README.md.",
                        verification_strategy="markdown_and_cli_consistency_check",
                        file_fingerprint=_file_sha256(readme),
                        rule_id="DOC_CLI_CONSISTENCY",
                    )
                )
        except OSError:
            pass

    # 6. Filesystem boundary security checks
    if run_fs_checks:
        fs_res = filesystem_cycle()
        failed_fs = [k for k, ok in fs_res.items() if not ok]
        if failed_fs:
            findings.append(
                EngineeringFinding(
                    finding_id=_stable_id("FND", repo_id, "filesystem_safety", "agents/safety.py", ",".join(failed_fs)),
                    repo_id=repo_id,
                    source_type="filesystem_safety",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file="agents/safety.py",
                    line_range=None,
                    evidence_ref="filesystem_checks.filesystem_cycle",
                    classification="confirmed_finding",
                    severity="critical",
                    confidence="high",
                    estimated_impact=f"Filesystem safety invariant(s) failed: {', '.join(failed_fs)}.",
                    recommended_action="Investigate symlink/hardlink enforcement in agents/safety.py.",
                    verification_strategy="filesystem_security_suite",
                    file_fingerprint=_file_sha256(repo_root / "agents" / "safety.py"),
                    rule_id="FS_SAFETY_INVARIANT",
                )
            )
    return findings


def discover_repository_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None = None,
    sonar_issues: list[dict[str, Any]] | None = None,
    sonar_gate: dict[str, Any] | None = None,
    ruff_diagnostics: list[dict[str, Any]] | None = None,
    probe_sonar: bool = False,
    run_fs_checks: bool = True,
) -> dict[str, Any]:
    """Run deterministic discovery across all enabled engineering signal sources."""
    cov_findings = discover_coverage_findings(repo_root, repo_id=repo_id, baseline_commit=baseline_commit)
    ruff_findings = discover_ruff_findings(
        repo_root,
        repo_id=repo_id,
        baseline_commit=baseline_commit,
        ruff_diagnostics=ruff_diagnostics,
    )
    sonar_findings, sonar_meta = discover_sonarqube_findings(
        repo_root,
        repo_id=repo_id,
        baseline_commit=baseline_commit,
        sonar_issues=sonar_issues,
        sonar_gate=sonar_gate,
        probe_sonar=probe_sonar,
    )
    other_findings = discover_integrity_and_config_findings(
        repo_root,
        repo_id=repo_id,
        baseline_commit=baseline_commit,
        run_fs_checks=run_fs_checks,
    )
    devops_scan = discover_devops_and_security_findings(
        repo_root,
        repo_id=repo_id,
        baseline_commit=baseline_commit,
    )
    devops_findings = [
        EngineeringFinding(**item) for item in devops_scan.get("findings", [])
    ]
    all_findings = [*sonar_findings, *ruff_findings, *devops_findings, *other_findings, *cov_findings]
    # Deterministic deduplication by finding_id
    dedup: dict[str, EngineeringFinding] = {}
    for finding in all_findings:
        dedup.setdefault(finding.finding_id, finding)
    ordered = sorted(dedup.values(), key=lambda f: f.finding_id)
    return {
        "schema_version": 1,
        "generated_at": _utc_now(),
        "repo_id": repo_id,
        "baseline_commit": baseline_commit,
        "sonar_status": sonar_meta,
        "docker_environment": devops_scan.get("docker_environment"),
        "counts": {
            "total": len(ordered),
            "confirmed_finding": sum(1 for f in ordered if f.classification == "confirmed_finding"),
            "improvement_opportunity": sum(1 for f in ordered if f.classification == "improvement_opportunity"),
            "unverified_suspicion": sum(1 for f in ordered if f.classification == "unverified_suspicion"),
        },
        "findings": [f.to_dict() for f in ordered],
    }


def _classify_finding_to_task(finding: dict[str, Any]) -> tuple[str, str, bool]:
    source_type = str(finding.get("source_type") or "")
    rel = str(finding.get("affected_file") or "")
    impact = str(finding.get("estimated_impact") or "").lower()

    category_map = {
        "coverage_xml": "test_coverage",
        "ruff": "lint_remediation",
        "pytest": "regression_test",
        "regression_corpus": "regression_test",
        "dependency_manifest": "dependency_review",
        "configuration_check": "configuration_correction",
        "documentation_check": "documentation_improvement",
        "recovery_check": "recovery_verification",
        "filesystem_safety": "security_remediation",
        "secret_scan": "security_remediation",
        "dockerfile_analysis": "devops_remediation",
        "compose_analysis": "devops_remediation",
        "cicd_analysis": "cicd_review",
        "sonarqube": "reliability",
        "sonarqube_gate": "configuration_correction",
        "sonarqube_status": "configuration_correction",
    }
    category = category_map.get(source_type, "reliability")

    if category == "test_coverage":
        return category, "low", False

    rule_id = str(finding.get("rule_id") or "")
    if category == "devops_remediation" and rule_id in {
        "DEVOPS_DOCKERFILE_ROOT_USER",
        "DEVOPS_COMPOSE_CAPABILITIES",
        "DEVOPS_COMPOSE_PUBLIC_PORT",
    }:
        return category, "medium", True

    is_sensitive_path = any(rel.startswith(prefix) or rel == prefix for prefix in SECURITY_SENSITIVE_PATHS)
    has_risk_kw = any(kw in impact for kw in HIGH_RISK_KEYWORDS)
    if category in {"security_remediation", "recovery_verification", "dependency_review", "cicd_review"} or is_sensitive_path or has_risk_kw:
        return category, "high", True
    if category in {"configuration_correction", "regression_test", "reliability", "devops_remediation"}:
        return category, "medium", True
    return category, "low", category in {"lint_remediation", "documentation_improvement"}


def _priority_score(
    task: dict[str, Any],
    *,
    finding: dict[str, Any],
    budget_mode: dict[str, Any],
) -> tuple[int, list[str]]:
    sev = str(finding.get("severity") or "low")
    conf = str(finding.get("confidence") or "medium")
    risk = str(task.get("risk_classification") or "medium")
    score = SEVERITY_WEIGHTS.get(sev, 10) + CONFIDENCE_WEIGHTS.get(conf, 5)
    reasons = [f"severity:{sev}", f"confidence:{conf}"]

    if finding.get("quality_gate_impact"):
        score += 18
        reasons.append("quality_gate_impact:+18")
    if finding.get("classification") == "confirmed_finding":
        score += 12
        reasons.append("confirmed_finding:+12")
    if task.get("category") in {"lint_remediation", "documentation_improvement", "test_coverage"}:
        score += 8
        reasons.append("independently_verifiable:+8")
    if risk in RISK_PENALTY:
        score -= RISK_PENALTY[risk]
        reasons.append(f"risk_{risk}:-{RISK_PENALTY[risk]}")
    if task.get("dependencies"):
        score -= 20
        reasons.append("has_unmet_dependencies:-20")
    if task.get("execution_mode") == "ai_assisted" and not budget_mode.get("tirion_available", False):
        score -= 25
        reasons.append("ai_budget_exhausted:-25")
    return max(0, score), reasons


def build_backlog_from_findings(
    findings_doc: dict[str, Any],
    repo_root: Path,
    *,
    existing_backlog: dict[str, Any] | None = None,
    budget_mode: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate fingerprinted, deduplicated, prioritized tasks with stale detection."""
    repo_id = str(findings_doc.get("repo_id") or "nightops-ai")
    mode_info = budget_mode or operating_mode()
    prior_tasks: dict[str, dict[str, Any]] = {}
    if isinstance(existing_backlog, dict) and isinstance(existing_backlog.get("tasks"), dict):
        prior_tasks = dict(existing_backlog["tasks"])

    now = _utc_now()
    active_task_ids: set[str] = set()
    updated_tasks: dict[str, dict[str, Any]] = dict(prior_tasks)

    for finding in findings_doc.get("findings", []):
        if not isinstance(finding, dict):
            continue
        rel = str(finding.get("affected_file") or "")
        rule_key = str(finding.get("rule_id") or finding.get("source_type") or "")
        category, risk, needs_approval = _classify_finding_to_task(finding)
        fingerprint = hashlib.sha256(
            f"{repo_id}|{category}|{rel}|{rule_key}".encode()
        ).hexdigest()
        task_id = f"ENG-{fingerprint[:8].upper()}"
        active_task_ids.add(task_id)

        existing = updated_tasks.get(task_id)
        file_fp = finding.get("file_fingerprint") or _file_sha256(repo_root / rel)
        if isinstance(existing, dict):
            state = str(existing.get("state") or "queued")
            # Re-open stale or outdated-blocked tasks when active finding is rediscovered on current source.
            if state == "stale" or (state == "blocked" and risk != "high"):
                existing["state"] = "queued"
                existing["attempts"] = 0
                existing["risk_classification"] = risk
                existing["human_approval_required"] = needs_approval
                if state == "stale":
                    existing["reopened_reason"] = "refreshed_after_source_change"
            # Preserve completed tasks and completed read-only investigations unless file hash drifted.
            if state in {"completed", "completed_investigation"} and existing.get("file_fingerprint") == file_fp:
                existing["last_seen_at"] = now
                continue
            if state in {"completed", "completed_investigation"} and existing.get("file_fingerprint") != file_fp:
                existing["state"] = "queued"
                existing["attempts"] = 0
                existing["reopened_reason"] = "new_evidence_after_file_change"

            refs = sorted({*list(existing.get("finding_references") or []), str(finding["finding_id"])})
            existing["finding_references"] = refs
            existing["file_fingerprint"] = file_fp
            existing["last_seen_at"] = now
            existing["stale"] = False
            score, reasons = _priority_score(existing, finding=finding, budget_mode=mode_info)
            existing["priority_score"] = score
            existing["priority_reasons"] = reasons
            updated_tasks[task_id] = existing
            continue

        allowed_files = [rel] if rel and (repo_root / rel).is_file() else []
        exec_mode = (
            "read_only_investigation"
            if category in {"test_coverage", "dependency_review", "configuration_correction"}
            else (
                "deterministic_safe"
                if category in {"lint_remediation", "documentation_improvement"}
                else "investigation_only"
            )
        )
        candidate: dict[str, Any] = {
            "task_id": task_id,
            "task_fingerprint": fingerprint,
            "repo_id": repo_id,
            "finding_references": [str(finding["finding_id"])],
            "category": category,
            "objective": str(finding.get("recommended_action") or f"Address {rule_key}"),
            "risk_classification": risk,
            "confidence": str(finding.get("confidence") or "medium"),
            "approved_scope": {
                "workspace": str(repo_root.resolve()),
                "allowed_files": allowed_files,
                "forbidden_operations": list(PROTECTED_FILE_RULES),
            },
            "allowed_files": allowed_files,
            "forbidden_operations": list(PROTECTED_FILE_RULES),
            "dependencies": [],
            "verification_requirements": [str(finding.get("verification_strategy") or "isolated_pytest")],
            "human_approval_required": needs_approval,
            "execution_mode": exec_mode,
            "file_fingerprint": file_fp,
            "baseline_commit": finding.get("baseline_commit"),
            "created_at": now,
            "last_seen_at": now,
            "state": "queued" if risk != "high" else "blocked",
            "stale": False,
        }
        score, reasons = _priority_score(candidate, finding=finding, budget_mode=mode_info)
        candidate["priority_score"] = score
        candidate["priority_reasons"] = reasons
        candidate["priority"] = "high" if score >= 55 else ("medium" if score >= 30 else "low")
        updated_tasks[task_id] = candidate

    # Detect stale tasks when underlying source file changed since capture or finding vanished
    for tid, task in updated_tasks.items():
        if not isinstance(task, dict) or task.get("repo_id") != repo_id:
            continue
        state = str(task.get("state") or "queued")
        if state in {"completed", "completed_investigation", "rejected"}:
            continue
        allowed = task.get("allowed_files") or []
        file_changed = False
        if allowed and isinstance(allowed, list):
            first_path = repo_root / str(allowed[0])
            cur_fp = _file_sha256(first_path)
            if task.get("file_fingerprint") and cur_fp != task.get("file_fingerprint"):
                file_changed = True
        if file_changed or tid not in active_task_ids:
            task["stale"] = True
            task["stale_reason"] = "source_file_changed" if file_changed else "finding_not_reproduced"
            if state == "queued":
                task["state"] = "stale"

    ranked_ids = sorted(
        updated_tasks,
        key=lambda tid: (
            -int(updated_tasks[tid].get("priority_score", 0)),
            tid,
        ),
    )
    return {
        "schema_version": 1,
        "generated_at": now,
        "repo_id": repo_id,
        "ordered_task_ids": ranked_ids,
        "tasks": updated_tasks,
    }


def run_engineering_discovery(
    repo_root: Path = ROOT,
    *,
    repo_id: str = "nightops-ai",
    baseline_commit: str | None = None,
    probe_sonar: bool = False,
    run_fs_checks: bool = True,
    findings_file: Path | None = None,
    backlog_file: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Discover findings, merge into persistent deduplicated backlog, and save atomically."""
    f_file = findings_file or DISCOVERY_FINDINGS_FILE
    b_file = backlog_file or BACKLOG_FILE
    lk_file = lock_path or BACKLOG_LOCK
    findings_doc = discover_repository_findings(
        repo_root,
        repo_id=repo_id,
        baseline_commit=baseline_commit,
        probe_sonar=probe_sonar,
        run_fs_checks=run_fs_checks,
    )
    with exclusive_file_lock(lk_file, busy_message="Backlog lock held."):
        existing_backlog: dict[str, Any] = {}
        if b_file.is_file():
            try:
                existing_backlog = json.loads(b_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing_backlog = {}
        backlog_doc = build_backlog_from_findings(
            findings_doc,
            repo_root,
            existing_backlog=existing_backlog,
        )
        _atomic_write_json(f_file, findings_doc)
        _atomic_write_json(b_file, backlog_doc)

    return {
        "ok": True,
        "findings": findings_doc,
        "backlog": backlog_doc,
    }
