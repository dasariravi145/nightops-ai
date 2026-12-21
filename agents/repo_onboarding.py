"""Secure repository onboarding, inspection adapters, and boundary policy storage."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.platform_compat import exclusive_file_lock
from integrations.control import ROOT
from integrations.process import run_process

REPOSITORIES_FILE = ROOT / "logs" / "repositories.json"
REPOSITORIES_LOCK = ROOT / "logs" / "repositories.lock"
REPO_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")

PROTECTED_BOUNDARY_PATHS: tuple[str, ...] = (
    ".git",
    ".env",
    ".venv",
    "logs",
    "sandbox",
    ".omega",
    ".scannerwork",
    "omega_runtime/node_modules",
)

DEFAULT_READ_ALLOWLIST: tuple[str, ...] = (
    "agents/**",
    "integrations/**",
    "dashboard/**",
    "omega_runtime/**",
    "tests/**",
    "specs/**",
    "tasks/**",
    "*.py",
    "pyproject.toml",
    "sonar-project.properties",
    "Dockerfile*",
    "compose.yaml",
    "compose.yml",
    "docker-compose*.yml",
    ".github/workflows/**",
    "README.md",
)

DEFAULT_WRITE_ALLOWLIST: tuple[str, ...] = (
    "agents/**",
    "integrations/**",
    "dashboard/**",
    "tests/**",
    "specs/**",
    "Dockerfile*",
    "compose.yaml",
    "README.md",
)

_IGNORED_SCAN_DIRS = frozenset({
    ".git",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".scannerwork",
    "logs",
    "sandbox",
})


class RepositoryOnboardingError(ValueError):
    """Raised when repository onboarding validation fails closed."""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if callable(is_junction):
        try:
            return bool(is_junction(path))
        except OSError:
            return True
    return False


def _validate_repo_id(repo_id: str) -> str:
    if not isinstance(repo_id, str):
        raise TypeError("repo_id must be a string.")
    normalized = repo_id.strip().lower()
    if not REPO_ID_PATTERN.fullmatch(normalized):
        raise RepositoryOnboardingError(
            "Invalid repo_id; expected 2-63 lowercase alphanumeric, '-' or '_' characters."
        )
    return normalized


def validate_repository_path(
    raw_path: str | Path,
    *,
    allowed_roots: tuple[Path, ...] | None = None,
) -> Path:
    """Validate canonical repository path and reject URLs, traversal, and unsafe links."""
    if not isinstance(raw_path, (str, Path)):
        raise TypeError("Repository path must be a string or Path.")

    raw_str = str(raw_path).strip()
    if not raw_str:
        raise RepositoryOnboardingError("Repository path cannot be empty.")
    if "://" in raw_str or raw_str.startswith("git@"):
        raise RepositoryOnboardingError("Remote repository URLs are forbidden; local paths only.")

    candidate = Path(raw_str)
    if ".." in candidate.parts:
        raise RepositoryOnboardingError("Path traversal segments ('..') are forbidden.")

    # Check raw target before resolving to catch direct symlink/junction roots.
    if _is_reparse_or_symlink(candidate):
        raise RepositoryOnboardingError("Symlink or junction repository roots are forbidden.")

    resolved = candidate.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise RepositoryOnboardingError(f"Repository path does not exist or is not a directory: {resolved}")

    if resolved == resolved.parent:
        raise RepositoryOnboardingError("Host filesystem root cannot be onboarded as a repository.")

    if allowed_roots is not None:
        resolved_roots = [root.resolve() for root in allowed_roots]
        if not any(resolved.is_relative_to(root) for root in resolved_roots):
            raise RepositoryOnboardingError(
                f"Repository path {resolved} is outside allowed workspace roots."
            )

    _scan_unsafe_links(resolved)
    return resolved


def _scan_unsafe_links(repo_root: Path, *, max_entries: int = 2000) -> None:
    """Reject symlinks/junctions inside the repository that point outside repo_root."""
    seen = 0
    for current_root, dirs, files in os.walk(repo_root, topdown=True, followlinks=False):
        dirs[:] = [d for d in dirs if d not in _IGNORED_SCAN_DIRS]
        current_path = Path(current_root)
        for name in [*dirs, *files]:
            seen += 1
            if seen > max_entries:
                return
            item = current_path / name
            if not _is_reparse_or_symlink(item):
                continue
            try:
                target = item.resolve()
            except OSError as exc:
                raise RepositoryOnboardingError(f"Unresolvable symlink inside repository: {item}") from exc
            if not target.is_relative_to(repo_root):
                raise RepositoryOnboardingError(
                    f"Unsafe symlink escaping repository boundary: {item.relative_to(repo_root)}"
                )


class RepositoryAdapter(ABC):
    """Adapter contract for repository inspection and quality capability detection."""

    name: str = "base"

    @abstractmethod
    def supports(self, repo_root: Path) -> bool:
        """Return True if this adapter supports inspecting repo_root."""

    @abstractmethod
    def inspect(self, repo_root: Path) -> dict[str, Any]:
        """Inspect manifests, language signals, tests, and quality checks safely."""


class PythonRepositoryAdapter(RepositoryAdapter):
    """Verified adapter for local Python repositories."""

    name = "python"

    def supports(self, repo_root: Path) -> bool:
        manifest_names = ("pyproject.toml", "setup.py", "requirements.txt", "requirements-dev.txt")
        if any((repo_root / name).is_file() for name in manifest_names):
            return True
        if any(repo_root.glob("*.py")):
            return True
        for subdir in ("agents", "src", "tests"):
            subpath = repo_root / subdir
            if subpath.is_dir() and any(subpath.glob("*.py")):
                return True
        return False

    def inspect(self, repo_root: Path) -> dict[str, Any]:
        manifests: list[str] = []
        for candidate in (
            "pyproject.toml",
            "setup.py",
            "requirements.txt",
            "requirements-dev.txt",
            "sonar-project.properties",
            "package.json",
        ):
            if (repo_root / candidate).is_file():
                manifests.append(candidate)

        pyproject_data: dict[str, Any] = {}
        pyproject_path = repo_root / "pyproject.toml"
        if pyproject_path.is_file():
            try:
                pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
            except (OSError, tomllib.TOMLDecodeError):
                pyproject_data = {}

        project_meta = pyproject_data.get("project")
        tool_meta = pyproject_data.get("tool")
        if not isinstance(project_meta, dict):
            project_meta = {}
        if not isinstance(tool_meta, dict):
            tool_meta = {}

        languages = ["python"]
        if (repo_root / "dashboard").is_dir() and any((repo_root / "dashboard").glob("*.js")):
            languages.append("javascript")

        has_tests_dir = (repo_root / "tests").is_dir()
        has_pytest_cfg = "pytest" in tool_meta or (repo_root / "pytest.ini").is_file()
        test_framework = "pytest" if (has_pytest_cfg or has_tests_dir) else "none_detected"

        checks: dict[str, dict[str, Any]] = {
            "pytest": {
                "supported": test_framework == "pytest",
                "config_source": "pyproject.toml" if "pytest" in tool_meta else "tests_dir",
            },
            "ruff": {
                "supported": "ruff" in tool_meta or (repo_root / "ruff.toml").is_file(),
                "config_source": "pyproject.toml" if "ruff" in tool_meta else "not_configured",
            },
            "coverage": {
                "supported": "coverage" in tool_meta or (repo_root / "coverage.xml").is_file(),
                "report_present": (repo_root / "coverage.xml").is_file(),
            },
            "sonarqube": {
                "supported": (repo_root / "sonar-project.properties").is_file(),
                "config_file": "sonar-project.properties"
                if (repo_root / "sonar-project.properties").is_file()
                else None,
            },
            "devops_config": {
                "dockerfile_present": any(repo_root.glob("Dockerfile*")),
                "compose_present": any(
                    (repo_root / cname).is_file()
                    for cname in ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
                ),
                "cicd_workflows_present": (repo_root / ".github" / "workflows").is_dir(),
            },
        }

        declared_deps = project_meta.get("dependencies")
        dep_count = len(declared_deps) if isinstance(declared_deps, list) else 0
        return {
            "adapter": self.name,
            "package_name": project_meta.get("name") or repo_root.name,
            "languages": languages,
            "dependency_manifests": manifests,
            "declared_dependency_count": dep_count,
            "test_framework": test_framework,
            "quality_checks": checks,
        }


REGISTERED_ADAPTERS: tuple[RepositoryAdapter, ...] = (PythonRepositoryAdapter(),)


def select_repository_adapter(repo_root: Path) -> RepositoryAdapter:
    """Return the first verified adapter supporting repo_root or fail closed."""
    for adapter in REGISTERED_ADAPTERS:
        if adapter.supports(repo_root):
            return adapter
    raise RepositoryOnboardingError(
        f"Unsupported repository layout at {repo_root}; currently verified adapters: "
        f"{[a.name for a in REGISTERED_ADAPTERS]}"
    )


def inspect_git_repository(repo_root: Path, *, require_git: bool = True) -> dict[str, Any]:
    """Validate and inspect local Git state without executing repository hooks/scripts."""
    resolved_root = repo_root.resolve()
    if str(resolved_root).startswith("-"):
        raise RepositoryOnboardingError("Unsafe repository root path.")
    try:
        inside = run_process(
            ["git", "-C", str(resolved_root), "rev-parse", "--is-inside-work-tree"],
            cwd=resolved_root,
            timeout=15,
            check=True,
        )
        is_git = inside.stdout.strip().lower() == "true"
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        if require_git:
            raise RepositoryOnboardingError(
                f"Git validation failed for {repo_root}: {type(exc).__name__}"
            ) from exc
        return {
            "is_git": False,
            "branch": None,
            "commit": None,
            "dirty": None,
            "changed_files_count": 0,
            "warning": "not_a_git_repository",
        }

    if not is_git:
        if require_git:
            raise RepositoryOnboardingError(f"Directory is not a Git repository: {repo_root}")
        return {
            "is_git": False,
            "branch": None,
            "commit": None,
            "dirty": None,
            "changed_files_count": 0,
            "warning": "not_a_git_repository",
        }

    branch_proc = run_process(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=repo_root,
        timeout=15,
        check=False,
    )
    commit_proc = run_process(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        cwd=repo_root,
        timeout=15,
        check=False,
    )
    status_proc = run_process(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        cwd=repo_root,
        timeout=15,
        check=False,
    )
    dirty_lines = [line for line in status_proc.stdout.splitlines() if line.strip()]
    branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "unknown"
    commit = commit_proc.stdout.strip() if commit_proc.returncode == 0 else "unborn"
    return {
        "is_git": True,
        "branch": branch,
        "commit": commit,
        "dirty": bool(dirty_lines),
        "changed_files_count": len(dirty_lines),
    }


@dataclass(frozen=True)
class RepositoryPolicy:
    """Repository-specific autonomous engineering boundaries."""

    require_human_approval: bool = True
    auto_merge: bool = False
    auto_commit: bool = False
    allow_live_ai: bool = False
    max_changed_files: int = 5
    max_patch_lines: int = 300


@dataclass(frozen=True)
class RepositoryProfile:
    """Canonical persisted profile for an onboarded authorized repository."""

    repo_id: str
    name: str
    canonical_path: str
    adapter: str
    languages: tuple[str, ...]
    dependency_manifests: tuple[str, ...]
    test_framework: str
    quality_checks: dict[str, Any]
    git: dict[str, Any]
    read_boundaries: tuple[str, ...] = DEFAULT_READ_ALLOWLIST
    write_boundaries: tuple[str, ...] = DEFAULT_WRITE_ALLOWLIST
    protected_paths: tuple[str, ...] = PROTECTED_BOUNDARY_PATHS
    policy: RepositoryPolicy = field(default_factory=RepositoryPolicy)
    health_baseline: dict[str, Any] = field(default_factory=dict)
    onboarded_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["languages"] = list(self.languages)
        payload["dependency_manifests"] = list(self.dependency_manifests)
        payload["read_boundaries"] = list(self.read_boundaries)
        payload["write_boundaries"] = list(self.write_boundaries)
        payload["protected_paths"] = list(self.protected_paths)
        return payload


def load_repositories(path: Path | None = None) -> dict[str, Any]:
    """Load persisted repository registry; fail closed on invalid JSON."""
    target = path or REPOSITORIES_FILE
    if not target.exists():
        return {"schema_version": 1, "active_repo_id": None, "repositories": {}}
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RepositoryOnboardingError(f"Corrupt repository registry: {type(exc).__name__}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("repositories"), dict):
        raise RepositoryOnboardingError("Repository registry must contain a repositories object.")
    return raw


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    serialized = json.dumps(payload, indent=2, sort_keys=True)
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def save_repositories(
    registry: dict[str, Any],
    *,
    path: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Atomically persist repository registry under advisory file lock."""
    target = path or REPOSITORIES_FILE
    lock_target = lock_path or REPOSITORIES_LOCK
    with exclusive_file_lock(lock_target, busy_message="Repository registry locked."):
        _atomic_write_json(target, registry)
    return registry


def _collect_local_health_baseline(repo_root: Path) -> dict[str, Any]:
    """Collect read-only baseline metrics already recorded on disk (never fabricated)."""
    baseline: dict[str, Any] = {
        "status": "not_measured",
        "coverage_percent": None,
        "tests_passed": None,
        "ruff_findings": None,
        "sonar_gate": None,
    }
    telemetry_file = repo_root / "logs" / "telemetry.json"
    if telemetry_file.is_file():
        try:
            tele = json.loads(telemetry_file.read_text(encoding="utf-8"))
            if isinstance(tele, dict) and isinstance(tele.get("latest"), dict):
                latest = tele["latest"]
                cov_blk = latest.get("coverage") if isinstance(latest.get("coverage"), dict) else {}
                tests_blk = latest.get("tests") if isinstance(latest.get("tests"), dict) else {}
                ruff_blk = latest.get("ruff") if isinstance(latest.get("ruff"), dict) else {}
                sonar_loc = tele.get("sonar_local") if isinstance(tele.get("sonar_local"), dict) else {}
                baseline.update({
                    "status": "measured_from_telemetry",
                    "captured_at": latest.get("captured_at") or latest.get("timestamp"),
                    "coverage_percent": cov_blk.get("line_coverage", latest.get("coverage_percent")),
                    "tests_passed": tests_blk.get("passed", latest.get("tests_passed")),
                    "tests_failed": tests_blk.get("failed", latest.get("tests_failed")),
                    "ruff_findings": ruff_blk.get("findings", latest.get("ruff_findings")),
                    "sonar_gate": sonar_loc.get("status", latest.get("sonar_gate_status")),
                })
        except (OSError, json.JSONDecodeError):
            baseline["status"] = "telemetry_unreadable"
    return baseline


def onboard_repository(
    raw_path: str | Path,
    *,
    repo_id: str | None = None,
    name: str | None = None,
    require_git: bool = True,
    allowed_roots: tuple[Path, ...] | None = None,
    read_boundaries: tuple[str, ...] | None = None,
    write_boundaries: tuple[str, ...] | None = None,
    policy: RepositoryPolicy | None = None,
    set_active: bool = True,
    store_path: Path | None = None,
    lock_path: Path | None = None,
) -> RepositoryProfile:
    """Validate, inspect, and persist an authorized local repository profile."""
    s_path = store_path or REPOSITORIES_FILE
    l_path = lock_path or REPOSITORIES_LOCK
    repo_root = validate_repository_path(raw_path, allowed_roots=allowed_roots)
    git_info = inspect_git_repository(repo_root, require_git=require_git)
    adapter = select_repository_adapter(repo_root)
    inspection = adapter.inspect(repo_root)

    derived_id = repo_id or re.sub(r"[^a-z0-9_-]+", "-", repo_root.name.lower()).strip("-")
    valid_id = _validate_repo_id(derived_id)
    now = _utc_now()

    with exclusive_file_lock(l_path, busy_message="Repository registry locked."):
        registry = load_repositories(s_path)
        existing = registry["repositories"].get(valid_id)
        onboarded_at = (
            existing.get("onboarded_at", now)
            if isinstance(existing, dict) and existing.get("onboarded_at")
            else now
        )
        profile = RepositoryProfile(
            repo_id=valid_id,
            name=name or str(inspection.get("package_name") or repo_root.name),
            canonical_path=str(repo_root),
            adapter=adapter.name,
            languages=tuple(inspection.get("languages") or ("python",)),
            dependency_manifests=tuple(inspection.get("dependency_manifests") or ()),
            test_framework=str(inspection.get("test_framework") or "none_detected"),
            quality_checks=dict(inspection.get("quality_checks") or {}),
            git=git_info,
            read_boundaries=read_boundaries or DEFAULT_READ_ALLOWLIST,
            write_boundaries=write_boundaries or DEFAULT_WRITE_ALLOWLIST,
            protected_paths=PROTECTED_BOUNDARY_PATHS,
            policy=policy or RepositoryPolicy(),
            health_baseline=_collect_local_health_baseline(repo_root),
            onboarded_at=onboarded_at,
            updated_at=now,
        )
        registry["repositories"][valid_id] = profile.to_dict()
        if set_active or not registry.get("active_repo_id"):
            registry["active_repo_id"] = valid_id
        _atomic_write_json(s_path, registry)
        return profile


def get_active_repository(
    store_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return the active onboarded repository record if registered."""
    target = store_path or REPOSITORIES_FILE
    if not target.exists():
        return None
    registry = load_repositories(target)
    active_id = registry.get("active_repo_id")
    repos = registry.get("repositories", {})
    if isinstance(active_id, str) and active_id in repos:
        return repos[active_id]
    if repos:
        first_key = min(repos)
        return repos[first_key]
    return None
