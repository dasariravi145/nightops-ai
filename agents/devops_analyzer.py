"""Bounded deterministic DevOps, CI/CD, Git health, and secret findings discovery."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from shutil import which
from typing import Any

from agents.safety import PROTECTED_DIRS, PROTECTED_SUFFIXES, _is_link_or_reparse
from integrations.process import run_process

MAX_SECRET_SCAN_BYTES = 262_144
MAX_SECRET_SCAN_FILES = 300

_SENSITIVE_VAR_INDICATORS = (
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "APIKEY",
    "API_KEY",
    "API-KEY",
    "PRIVATEKEY",
    "PRIVATE_KEY",
    "PRIVATE-KEY",
)


def _is_sensitive_docker_var_name(name: str) -> bool:
    """Return True if a Dockerfile ENV/ARG identifier contains sensitive keywords."""
    if not name:
        return False
    upper = name.upper()
    return any(indicator in upper for indicator in _SENSITIVE_VAR_INDICATORS)


def _parse_docker_env_or_arg(line: str) -> tuple[str, str] | None:
    """Parse Dockerfile ENV/ARG assignment linearly without backtracking regexes."""
    stripped = line.strip()
    parts = stripped.split(None, 1)
    if len(parts) != 2 or parts[0].upper() not in {"ENV", "ARG"}:
        return None
    remainder = parts[1].strip()
    if not remainder:
        return None

    idx = 0
    length = len(remainder)
    while idx < length and (remainder[idx].isalnum() or remainder[idx] in {"_", "-"}):
        idx += 1
    if idx == 0 or idx >= length:
        return None

    key_name = remainder[:idx]
    sep_and_val = remainder[idx:]
    after_ws = sep_and_val.lstrip()
    if after_ws.startswith("="):
        raw_val = after_ws[1:].strip()
    elif sep_and_val[0].isspace():
        raw_val = after_ws
    else:
        return None

    if not raw_val:
        return None
    return key_name, raw_val


def _is_literal_secret_value(raw_val: str) -> bool:
    """Return True when assigned ENV/ARG value is a non-empty, non-placeholder literal."""
    cleaned = raw_val.strip().strip("'\"")
    return bool(cleaned) and not cleaned.startswith("$") and cleaned.lower() not in {
        "true",
        "false",
        "1",
        "0",
    }
_CODE_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("SONAR_OR_GH_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|squ|sqp|sqa)_[A-Za-z0-9_]{12,}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
)
_NON_ROOT_BASE_HINTS = ("nonroot", "chainguard", "distroless")
_ROOT_USER_VALUES = frozenset({"root", "0", "0:0"})
_SENSITIVE_MOUNT_PREFIXES = ("/:/", "/etc", "/root", "/var/run/docker.sock", "/proc", "/sys")
_UNTRUSTED_GH_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|head_commit|commits|inputs)"
    r"\.[A-Za-z0-9_.-]+\s*\}\}"
)
_PUBLIC_PORT_RE = re.compile(r"""^\s*-\s*["']?(?:0\.0\.0\.0:)?\d{1,5}:\d{1,5}(?:/[a-z]+)?["']?\s*$""")


@dataclass(frozen=True)
class DevOpsFindingRecord:
    """Structured DevOps / cybersecurity finding converted into EngineeringFinding."""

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


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _stable_id(prefix: str, *parts: Any) -> str:
    raw = "|".join(str(p or "") for p in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10].upper()
    return f"{prefix}-{digest}"


def _file_sha256(path: Path) -> str | None:
    if not path.is_file() or _is_link_or_reparse(path):
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _safe_rel(repo_root: Path, path: Path) -> str:
    return path.resolve().relative_to(repo_root.resolve()).as_posix()


def check_docker_environment() -> dict[str, Any]:
    """Inspect Docker CLI/Compose and daemon availability without mutating containers."""
    docker_exe = which("docker")
    if not docker_exe:
        return {
            "cli_available": False,
            "compose_available": False,
            "daemon_available": False,
            "status": "blocked_by_environment",
            "reason": "docker CLI not found in current environment",
        }
    try:
        info = subprocess.run(
            [docker_exe, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        daemon_ok = info.returncode == 0
        comp = subprocess.run(
            [docker_exe, "compose", "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return {
            "cli_available": True,
            "compose_available": comp.returncode == 0,
            "daemon_available": daemon_ok,
            "server_version": info.stdout.strip() if daemon_ok else None,
            "status": "available" if daemon_ok else "blocked_by_environment",
            "reason": None if daemon_ok else (info.stderr.strip() or "docker daemon unreachable")[:180],
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "cli_available": True,
            "compose_available": False,
            "daemon_available": False,
            "status": "blocked_by_environment",
            "reason": type(exc).__name__,
        }


def _parse_compose_services(compose_path: Path) -> dict[str, dict[str, Any]]:
    """Lightweight, safe structural parser for compose.yaml services (never executes YAML)."""
    if not compose_path.is_file() or _is_link_or_reparse(compose_path):
        return {}
    try:
        lines = compose_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}

    services: dict[str, dict[str, Any]] = {}
    in_services = False
    current_service: str | None = None
    svc_indent: int | None = None
    current_section: str | None = None

    for line_no, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_services = stripped == "services:"
            current_service = None
            svc_indent = None
            current_section = None
            continue
        if not in_services:
            continue

        if svc_indent is None or indent <= svc_indent:
            if stripped.endswith(":") and not stripped.startswith("-"):
                current_service = stripped[:-1].strip()
                svc_indent = indent
                current_section = None
                services.setdefault(
                    current_service,
                    {
                        "user": None,
                        "privileged": False,
                        "privileged_line": None,
                        "cap_drop": [],
                        "cap_add": [],
                        "security_opt": [],
                        "network_mode": None,
                        "pid": None,
                        "volumes": [],
                        "ports": [],
                        "read_only": False,
                        "line": line_no,
                    },
                )
            continue

        if current_service is None:
            continue
        svc = services[current_service]

        if stripped.startswith("- "):
            item = stripped[2:].strip().strip("'\"")
            if current_section == "cap_drop":
                svc["cap_drop"].append(item.upper())
            elif current_section == "cap_add":
                svc["cap_add"].append((item.upper(), line_no))
            elif current_section == "security_opt":
                svc["security_opt"].append(item.lower())
            elif current_section == "volumes":
                svc["volumes"].append((item, line_no))
            elif current_section == "ports":
                svc["ports"].append((stripped, line_no))
            continue

        if ":" in stripped:
            key, val = stripped.split(":", 1)
            key = key.strip()
            val_clean = val.strip().strip("'\"")
            current_section = key if not val_clean else None
            if key == "user" and val_clean:
                svc["user"] = val_clean
            elif key == "privileged" and val_clean.lower() == "true":
                svc["privileged"] = True
                svc["privileged_line"] = line_no
            elif key == "network_mode" and val_clean:
                svc["network_mode"] = (val_clean.lower(), line_no)
            elif key == "pid" and val_clean:
                svc["pid"] = (val_clean.lower(), line_no)
            elif key == "read_only" and val_clean.lower() == "true":
                svc["read_only"] = True
    return services


def analyze_dockerfile(
    repo_root: Path,
    dockerfile_path: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    compose_services: dict[str, dict[str, Any]] | None = None,
) -> list[DevOpsFindingRecord]:
    """Analyze Dockerfile security while respecting base image and Compose runtime user."""
    if not dockerfile_path.is_file() or _is_link_or_reparse(dockerfile_path):
        return []
    try:
        text = dockerfile_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    rel = _safe_rel(repo_root, dockerfile_path)
    fp = _file_sha256(dockerfile_path)
    now = _utc_now()
    findings: list[DevOpsFindingRecord] = []

    stages: list[dict[str, Any]] = []
    cur_stage: dict[str, Any] | None = None

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        upper = line.upper()
        if upper.startswith("FROM "):
            tokens = line.split()
            base_image = tokens[1] if len(tokens) >= 2 else ""
            stage_name = tokens[3] if len(tokens) >= 4 and tokens[2].upper() == "AS" else None
            cur_stage = {
                "base_image": base_image,
                "stage_name": stage_name,
                "from_line": line_no,
                "users": [],
            }
            stages.append(cur_stage)
            if base_image.lower().endswith(":latest") or (":" not in base_image and "@" not in base_image and base_image.lower() != "scratch"):
                findings.append(
                    DevOpsFindingRecord(
                        finding_id=_stable_id("FND", repo_id, "dockerfile", rel, f"unpinned:{line_no}"),
                        repo_id=repo_id,
                        source_type="dockerfile_analysis",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file=rel,
                        line_range=str(line_no),
                        evidence_ref=f"{rel}:{line_no} (FROM {base_image})",
                        classification="improvement_opportunity",
                        severity="low",
                        confidence="high",
                        estimated_impact=f"Base image '{base_image}' lacks an immutable digest/version pin.",
                        recommended_action=f"Pin base image in {rel}:{line_no} to a specific version or digest.",
                        verification_strategy="dockerfile_static_audit",
                        file_fingerprint=fp,
                        rule_id="DEVOPS_DOCKERFILE_UNPINNED_BASE",
                    )
                )
        elif upper.startswith("USER ") and cur_stage is not None:
            user_val = line[5:].strip()
            cur_stage["users"].append((user_val, line_no))
        elif upper.startswith(("ENV ", "ARG ")):
            parsed = _parse_docker_env_or_arg(line)
            if parsed is not None:
                key_name, raw_val = parsed
                if _is_sensitive_docker_var_name(key_name) and _is_literal_secret_value(raw_val):
                    findings.append(
                        DevOpsFindingRecord(
                            finding_id=_stable_id("FND", repo_id, "dockerfile", rel, f"secret:{key_name}:{line_no}"),
                            repo_id=repo_id,
                            source_type="dockerfile_analysis",
                            source_timestamp=now,
                            baseline_commit=baseline_commit,
                            affected_file=rel,
                            line_range=str(line_no),
                            evidence_ref=f"{rel}:{line_no} ({key_name}=[REDACTED])",
                            classification="confirmed_finding",
                            severity="high",
                            confidence="high",
                            estimated_impact=f"Potential hardcoded sensitive default for '{key_name}' in Dockerfile.",
                            recommended_action=f"Remove literal secret default for '{key_name}' in {rel}:{line_no}.",
                            verification_strategy="dockerfile_secret_audit",
                            file_fingerprint=fp,
                            rule_id="DEVOPS_DOCKERFILE_SECRET_ARG_ENV",
                        )
                    )

    if not stages:
        return findings

    final_stage = stages[-1]
    base_lower = str(final_stage["base_image"]).lower()
    final_users = final_stage["users"]
    compose_users = [
        str(svc.get("user"))
        for svc in (compose_services or {}).values()
        if isinstance(svc, dict) and svc.get("user")
    ]
    has_non_root_compose = any(u not in _ROOT_USER_VALUES for u in compose_users)

    if final_users:
        last_user, user_line = final_users[-1]
        if last_user.lower() in _ROOT_USER_VALUES and not has_non_root_compose:
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "dockerfile", rel, "root_user"),
                    repo_id=repo_id,
                    source_type="dockerfile_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range=str(user_line),
                    evidence_ref=f"{rel}:{user_line} (USER {last_user}, base={final_stage['base_image']})",
                    classification="confirmed_finding",
                    severity="high",
                    confidence="high",
                    estimated_impact="Container runtime explicitly configured to run as root (UID 0).",
                    recommended_action=f"Create and switch to a dedicated non-root USER in {rel}.",
                    verification_strategy="dockerfile_and_container_uid_check",
                    file_fingerprint=fp,
                    rule_id="DEVOPS_DOCKERFILE_ROOT_USER",
                    quality_gate_impact=True,
                    details={"base_image": final_stage["base_image"], "user": last_user, "compose_users": compose_users},
                )
            )
    else:
        base_is_nonroot = any(hint in base_lower for hint in _NON_ROOT_BASE_HINTS)
        known_root_base = any(
            prefix in base_lower
            for prefix in ("python:", "node:", "debian:", "ubuntu:", "alpine:", "golang:")
        )
        if not base_is_nonroot and not has_non_root_compose:
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "dockerfile", rel, "missing_user"),
                    repo_id=repo_id,
                    source_type="dockerfile_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range=str(final_stage["from_line"]),
                    evidence_ref=f"{rel}:{final_stage['from_line']} (base={final_stage['base_image']}, no USER)",
                    classification="confirmed_finding" if known_root_base else "unverified_suspicion",
                    severity="medium" if known_root_base else "low",
                    confidence="high" if known_root_base else "medium",
                    estimated_impact=(
                        f"Final stage uses root-default base '{final_stage['base_image']}' with no non-root USER."
                        if known_root_base
                        else f"Final stage omits USER and runtime privilege of base '{final_stage['base_image']}' could not be verified."
                    ),
                    recommended_action=f"Verify base runtime UID or add a non-root USER in {rel}.",
                    verification_strategy="dockerfile_and_container_uid_check",
                    file_fingerprint=fp,
                    rule_id="DEVOPS_DOCKERFILE_ROOT_USER" if known_root_base else "DEVOPS_DOCKERFILE_REVIEW_USER",
                    quality_gate_impact=known_root_base,
                    details={"base_image": final_stage["base_image"], "compose_users": compose_users},
                )
            )
    return findings


def analyze_compose_file(
    repo_root: Path,
    compose_path: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
    docker_env: dict[str, Any] | None = None,
) -> tuple[list[DevOpsFindingRecord], dict[str, dict[str, Any]]]:
    """Analyze Docker Compose configuration statically and (when available) via compose config."""
    services = _parse_compose_services(compose_path)
    if not services:
        return [], {}

    rel = _safe_rel(repo_root, compose_path)
    fp = _file_sha256(compose_path)
    now = _utc_now()
    findings: list[DevOpsFindingRecord] = []

    env_info = docker_env or check_docker_environment()
    if env_info.get("cli_available") and env_info.get("compose_available") and env_info.get("daemon_available"):
        try:
            proc = run_process(
                ["docker", "compose", "-f", rel, "config", "--quiet"],
                cwd=repo_root.resolve(),
                timeout=15,
                check=False,
            )
            if proc.returncode != 0:
                findings.append(
                    DevOpsFindingRecord(
                        finding_id=_stable_id("FND", repo_id, "compose", rel, "invalid_config"),
                        repo_id=repo_id,
                        source_type="compose_analysis",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file=rel,
                        line_range="1",
                        evidence_ref=f"docker compose -f {rel} config --quiet -> exit {proc.returncode}",
                        classification="confirmed_finding",
                        severity="high",
                        confidence="high",
                        estimated_impact="Docker Compose configuration failed schema validation.",
                        recommended_action=f"Correct syntax or service fields in {rel}.",
                        verification_strategy="docker_compose_config",
                        file_fingerprint=fp,
                        rule_id="DEVOPS_COMPOSE_INVALID",
                    )
                )
        except (OSError, ValueError, RuntimeError):
            pass

    for svc_name, svc in services.items():
        if svc.get("privileged"):
            ln = svc.get("privileged_line")
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "compose", rel, f"{svc_name}:privileged"),
                    repo_id=repo_id,
                    source_type="compose_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range=str(ln or svc["line"]),
                    evidence_ref=f"{rel}:{ln} service={svc_name} privileged: true",
                    classification="confirmed_finding",
                    severity="critical",
                    confidence="high",
                    estimated_impact=f"Compose service '{svc_name}' grants privileged=true host access.",
                    recommended_action=f"Remove privileged=true and drop Linux capabilities in {rel}.",
                    verification_strategy="compose_security_audit",
                    file_fingerprint=fp,
                    rule_id="DEVOPS_COMPOSE_PRIVILEGED",
                )
            )
        for vol, ln in svc.get("volumes", []):
            host_part = vol.split(":", 1)[0].strip()
            if "docker.sock" in vol or any(host_part == p or host_part.startswith(f"{p}/") for p in _SENSITIVE_MOUNT_PREFIXES):
                findings.append(
                    DevOpsFindingRecord(
                        finding_id=_stable_id("FND", repo_id, "compose", rel, f"{svc_name}:mount:{ln}"),
                        repo_id=repo_id,
                        source_type="compose_analysis",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file=rel,
                        line_range=str(ln),
                        evidence_ref=f"{rel}:{ln} service={svc_name} volume={vol}",
                        classification="confirmed_finding",
                        severity="critical",
                        confidence="high",
                        estimated_impact=f"Compose service '{svc_name}' exposes sensitive host path/socket ({host_part}).",
                        recommended_action=f"Remove docker.sock or sensitive host mount in {rel}:{ln}.",
                        verification_strategy="compose_security_audit",
                        file_fingerprint=fp,
                        rule_id="DEVOPS_COMPOSE_UNSAFE_MOUNT",
                    )
                )
        for raw_port, ln in svc.get("ports", []):
            if _PUBLIC_PORT_RE.match(raw_port) and "127.0.0.1:" not in raw_port:
                findings.append(
                    DevOpsFindingRecord(
                        finding_id=_stable_id("FND", repo_id, "compose", rel, f"{svc_name}:port:{ln}"),
                        repo_id=repo_id,
                        source_type="compose_analysis",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file=rel,
                        line_range=str(ln),
                        evidence_ref=f"{rel}:{ln} service={svc_name} port={raw_port.strip()}",
                        classification="improvement_opportunity",
                        severity="medium",
                        confidence="high",
                        estimated_impact=f"Compose service '{svc_name}' binds port on all interfaces instead of 127.0.0.1.",
                        recommended_action=f"Bind local service port to 127.0.0.1 in {rel}:{ln}.",
                        verification_strategy="compose_security_audit",
                        file_fingerprint=fp,
                        rule_id="DEVOPS_COMPOSE_PUBLIC_PORT",
                    )
                )
        if "ALL" not in svc.get("cap_drop", []) or svc.get("cap_add"):
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "compose", rel, f"{svc_name}:caps"),
                    repo_id=repo_id,
                    source_type="compose_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range=str(svc["line"]),
                    evidence_ref=f"{rel}:{svc['line']} service={svc_name} cap_drop={svc['cap_drop']} cap_add={svc['cap_add']}",
                    classification="improvement_opportunity",
                    severity="medium",
                    confidence="high",
                    estimated_impact=f"Compose service '{svc_name}' does not enforce cap_drop: [ALL] without extra capabilities.",
                    recommended_action=f"Set cap_drop: [ALL] and no-new-privileges:true for '{svc_name}' in {rel}.",
                    verification_strategy="compose_security_audit",
                    file_fingerprint=fp,
                    rule_id="DEVOPS_COMPOSE_CAPABILITIES",
                )
            )
    return findings, services


def analyze_cicd_workflows(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
) -> list[DevOpsFindingRecord]:
    """Read-only audit of .github/workflows YAML pipelines for permissions, injections, and QA checks."""
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir() or _is_link_or_reparse(wf_dir):
        return []
    now = _utc_now()
    findings: list[DevOpsFindingRecord] = []

    for wf_path in sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")])[:20]:
        if _is_link_or_reparse(wf_path) or not wf_path.is_file():
            continue
        rel = _safe_rel(repo_root, wf_path)
        fp = _file_sha256(wf_path)
        try:
            text = wf_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()

        if "write-all" in text or re.search(r"(?im)^\s*permissions:\s*write-all\b", text):
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "cicd", rel, "write_all"),
                    repo_id=repo_id,
                    source_type="cicd_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range="1",
                    evidence_ref=f"{rel}: permissions write-all",
                    classification="confirmed_finding",
                    severity="high",
                    confidence="high",
                    estimated_impact="Workflow requests broad 'write-all' GITHUB_TOKEN permissions.",
                    recommended_action=f"Restrict top-level permissions in {rel} to minimal 'contents: read'.",
                    verification_strategy="cicd_static_review",
                    file_fingerprint=fp,
                    rule_id="CICD_EXCESSIVE_PERMISSIONS",
                )
            )
        elif "permissions:" not in text:
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "cicd", rel, "missing_permissions"),
                    repo_id=repo_id,
                    source_type="cicd_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range="1",
                    evidence_ref=f"{rel}: missing explicit permissions block",
                    classification="improvement_opportunity",
                    severity="medium",
                    confidence="high",
                    estimated_impact="Workflow omits explicit least-privilege GITHUB_TOKEN permissions.",
                    recommended_action=f"Add explicit 'permissions: contents: read' in {rel} (requires manual review).",
                    verification_strategy="cicd_static_review",
                    file_fingerprint=fp,
                    rule_id="CICD_MISSING_PERMISSIONS",
                )
            )

        for idx, raw_line in enumerate(lines, start=1):
            if _UNTRUSTED_GH_EXPR_RE.search(raw_line):
                findings.append(
                    DevOpsFindingRecord(
                        finding_id=_stable_id("FND", repo_id, "cicd", rel, f"untrusted_expr:{idx}"),
                        repo_id=repo_id,
                        source_type="cicd_analysis",
                        source_timestamp=now,
                        baseline_commit=baseline_commit,
                        affected_file=rel,
                        line_range=str(idx),
                        evidence_ref=f"{rel}:{idx} untrusted github.event expression interpolation",
                        classification="confirmed_finding",
                        severity="critical",
                        confidence="high",
                        estimated_impact="Untrusted GitHub event context interpolated directly in workflow YAML/shell.",
                        recommended_action=f"Pass untrusted event values via env variables rather than inline expressions in {rel}:{idx}.",
                        verification_strategy="cicd_static_review",
                        file_fingerprint=fp,
                        rule_id="CICD_UNTRUSTED_EXPRESSION",
                    )
                )

        if "pytest" not in text and "ruff" not in text:
            findings.append(
                DevOpsFindingRecord(
                    finding_id=_stable_id("FND", repo_id, "cicd", rel, "missing_qa"),
                    repo_id=repo_id,
                    source_type="cicd_analysis",
                    source_timestamp=now,
                    baseline_commit=baseline_commit,
                    affected_file=rel,
                    line_range="1",
                    evidence_ref=f"{rel}: neither pytest nor ruff present",
                    classification="improvement_opportunity",
                    severity="medium",
                    confidence="high",
                    estimated_impact="CI workflow omits Python Ruff lint or pytest quality verification.",
                    recommended_action=f"Ensure Ruff lint and pytest checks execute in {rel}.",
                    verification_strategy="cicd_static_review",
                    file_fingerprint=fp,
                    rule_id="CICD_MISSING_QA_GATES",
                )
            )
    return findings


def scan_repository_secrets(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None,
) -> list[DevOpsFindingRecord]:
    """Scan bounded source files for high-confidence hardcoded secret patterns without exposing values."""
    now = _utc_now()
    findings: list[DevOpsFindingRecord] = []
    excluded = PROTECTED_DIRS | {"node_modules", "runs"}
    scanned = 0

    for current_root, dirs, files in os.walk(repo_root, topdown=True, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in excluded and not _is_link_or_reparse(Path(current_root) / d))
        for fname in sorted(files):
            if scanned >= MAX_SECRET_SCAN_FILES:
                return findings
            fpath = Path(current_root) / fname
            if (
                _is_link_or_reparse(fpath)
                or fname.lower().startswith(".env")
                or fpath.suffix.lower() in PROTECTED_SUFFIXES
            ):
                continue
            rel = _safe_rel(repo_root, fpath)
            if rel.startswith("tests/"):
                # Avoid false positives on intentional synthetic secret regex test fixtures in tests/
                continue
            try:
                if fpath.stat().st_size > MAX_SECRET_SCAN_BYTES:
                    continue
                content = fpath.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            scanned += 1
            for line_no, line in enumerate(content.splitlines(), start=1):
                for rule_name, pattern in _CODE_SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            DevOpsFindingRecord(
                                finding_id=_stable_id("FND", repo_id, "secret", rel, f"{rule_name}:{line_no}"),
                                repo_id=repo_id,
                                source_type="secret_scan",
                                source_timestamp=now,
                                baseline_commit=baseline_commit,
                                affected_file=rel,
                                line_range=str(line_no),
                                evidence_ref=f"{rel}:{line_no} matched {rule_name} ([REDACTED])",
                                classification="confirmed_finding",
                                severity="critical",
                                confidence="high",
                                estimated_impact=f"High-confidence secret pattern ({rule_name}) detected in repository file.",
                                recommended_action=f"Rotate and remove hardcoded credential in {rel}:{line_no}.",
                                verification_strategy="secret_redaction_and_review",
                                file_fingerprint=_file_sha256(fpath),
                                rule_id=f"SECRET_{rule_name}",
                                quality_gate_impact=True,
                            )
                        )
                        break
    return findings


def discover_devops_and_security_findings(
    repo_root: Path,
    *,
    repo_id: str,
    baseline_commit: str | None = None,
) -> dict[str, Any]:
    """Run all deterministic DevOps, CI/CD, Git health, and secret checks on an authorized workspace."""
    root = repo_root.resolve()
    docker_env = check_docker_environment()

    compose_services_all: dict[str, dict[str, Any]] = {}
    compose_findings: list[DevOpsFindingRecord] = []
    for cname in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"):
        cpath = root / cname
        if cpath.is_file():
            cf, svcs = analyze_compose_file(
                root,
                cpath,
                repo_id=repo_id,
                baseline_commit=baseline_commit,
                docker_env=docker_env,
            )
            compose_findings.extend(cf)
            compose_services_all.update(svcs)

    dockerfile_findings: list[DevOpsFindingRecord] = []
    for df_path in sorted(root.glob("Dockerfile*")):
        if df_path.is_file():
            dockerfile_findings.extend(
                analyze_dockerfile(
                    root,
                    df_path,
                    repo_id=repo_id,
                    baseline_commit=baseline_commit,
                    compose_services=compose_services_all,
                )
            )

    cicd_findings = analyze_cicd_workflows(root, repo_id=repo_id, baseline_commit=baseline_commit)
    secret_findings = scan_repository_secrets(root, repo_id=repo_id, baseline_commit=baseline_commit)

    all_records = [*dockerfile_findings, *compose_findings, *cicd_findings, *secret_findings]
    return {
        "docker_environment": docker_env,
        "findings": [item.to_dict() for item in all_records],
    }
