"""Cross-platform adapters for locking, executables, and environment scrubbing."""

import os
import stat
import subprocess
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from shutil import which

DEFAULT_SENSITIVE_ENV_KEYS = frozenset({
    "SONAR_TOKEN",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "AGENTCC_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OMEGA_VERTEX_SA",
    "OMEGA_VERTEX_CREDS",
    "OMEGA_MODEL_API_KEY",
    "OMEGA_LIVE",
    "NIGHTSHIFT_ALLOW_LIVE_AI",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "FI_API_KEY",
    "FI_SECRET_KEY",
})

DEFAULT_SENSITIVE_ENV_PREFIXES = (
    "SONAR_",
    "FI_",
    "OMEGA_VERTEX_",
    "TIRION_",
)


@contextmanager
def exclusive_file_lock(
    lock_path: Path,
    *,
    blocking: bool = True,
    busy_message: str = "Lock is already held.",
) -> Iterator[None]:
    """Acquire an exclusive advisory lock on POSIX (fcntl) or Windows (msvcrt)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    with lock_path.open("a+", encoding="utf-8") as handle:
        if os.name == "posix":
            import fcntl

            flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                fcntl.flock(handle.fileno(), flags)
            except BlockingIOError as exc:
                raise BlockingIOError(busy_message) from exc
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        else:
            import msvcrt

            mode = msvcrt.LK_LOCK if blocking else msvcrt.LK_NBLCK
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), mode, 1)
            except OSError as exc:
                raise BlockingIOError(busy_message) from exc

            try:
                yield
            finally:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


def resolve_tirion_executable(configured_path: str | None = None) -> Path:
    """Resolve the Tirion CLI binary across Windows and Ubuntu WSL environments."""
    override = configured_path or os.environ.get("NIGHTSHIFT_TIRION_PATH")
    if override:
        return Path(override)

    if os.name == "nt":
        win_default = Path.home() / "AppData/Local/Programs/tirion/tirion.exe"
        if win_default.exists():
            return win_default
        found = which("tirion") or which("tirion.exe")
        if found:
            return Path(found)
        return win_default

    wsl_default = Path("/mnt/c/Users/ADMIN/AppData/Local/Programs/tirion/tirion.exe")
    if wsl_default.exists():
        return wsl_default
    found = which("tirion")
    return Path(found) if found else wsl_default


def format_workspace_for_tirion(workspace: Path) -> str:
    """Convert a POSIX/WSL path to Windows path when invoking tirion.exe from WSL."""
    resolved = workspace.resolve()
    if os.name == "nt":
        return str(resolved)

    if which("wslpath"):
        return subprocess.check_output(["wslpath", "-w", str(resolved)], text=True).strip()
    return str(resolved)


def resolve_node_executable(configured_path: str | None = None) -> str:
    """Resolve the Node.js executable for the Omega runtime bridge."""
    override = configured_path or os.environ.get("NIGHTSHIFT_NODE_PATH")
    if override:
        return override
    found = which("node")
    if found:
        return found
    home_node = Path.home() / "node" / "bin" / "node"
    if home_node.is_file():
        return str(home_node)
    return "node"


def parse_node_version(version_output: str) -> tuple[int, int, int]:
    """Parse a `node --version` output string such as `v22.23.5`."""
    cleaned = version_output.strip().lstrip("vV")
    parts = cleaned.split(".")
    if len(parts) < 3:
        raise ValueError(f"Unrecognized Node.js version string: {version_output!r}")
    return int(parts[0]), int(parts[1]), int(parts[2].split("-")[0])


def scrub_child_env(
    env: Mapping[str, str] | None = None,
    *,
    allow_keys: frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Return a copy of env with credentials and sensitive tokens removed."""
    source = os.environ if env is None else env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        if key in allow_keys:
            cleaned[key] = value
            continue
        upper = key.upper()
        if upper in DEFAULT_SENSITIVE_ENV_KEYS or upper.startswith(DEFAULT_SENSITIVE_ENV_PREFIXES):
            continue
        cleaned[key] = value
    return cleaned


def _is_symlink_or_reparse(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attrs & reparse_flag)


def legacy_tirion_homes(env: Mapping[str, str] | None = None) -> tuple[Path, ...]:
    """Return legacy global Tirion home directories that isolated workers must never use."""
    source = os.environ if env is None else env
    candidates = [
        Path.home() / ".tirion",
        Path.home() / "AppData" / "Local" / "Tirion",
    ]
    local_app = source.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Tirion")
    resolved: list[Path] = []
    for item in candidates:
        try:
            canon = item.resolve()
        except OSError:
            canon = item
        if canon not in resolved:
            resolved.append(canon)
    return tuple(resolved)


def validate_tirion_home_dir(
    tirion_home: str | Path,
    *,
    forbid_legacy: bool = True,
    forbidden_roots: tuple[Path, ...] = (),
    env: Mapping[str, str] | None = None,
) -> Path:
    """Validate an explicit dedicated TIRION_HOME directory without reading secrets."""
    raw_str = str(tirion_home).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Invalid isolated TIRION_HOME path.")
    candidate = Path(raw_str)
    if ".." in candidate.parts:
        raise PermissionError("Path traversal is forbidden in TIRION_HOME.")
    if not candidate.is_absolute():
        raise ValueError("Isolated TIRION_HOME must be an absolute path.")
    if _is_symlink_or_reparse(candidate) or not candidate.is_dir():
        raise PermissionError("Isolated TIRION_HOME must be an existing non-symlink directory.")
    resolved = candidate.resolve()
    if _is_symlink_or_reparse(resolved) or not resolved.is_dir():
        raise PermissionError("Resolved TIRION_HOME cannot be a symlink or missing directory.")

    for root in forbidden_roots:
        root_res = root.resolve()
        if resolved == root_res or resolved.is_relative_to(root_res) or root_res.is_relative_to(resolved):
            raise PermissionError("Isolated TIRION_HOME cannot overlap workspace directories.")

    if forbid_legacy:
        for legacy in legacy_tirion_homes(env):
            if resolved == legacy or resolved.is_relative_to(legacy):
                raise PermissionError(
                    "Refusing fallback to legacy Tirion credential home; dedicated isolated TIRION_HOME required."
                )

    settings_file = resolved / "config" / "user-settings.toml"
    creds_file = resolved / "auth" / "provider-credentials.json"
    if (
        _is_symlink_or_reparse(settings_file)
        or not settings_file.is_file()
        or _is_symlink_or_reparse(creds_file)
        or not creds_file.is_file()
    ):
        raise PermissionError(
            "Isolated TIRION_HOME is missing required non-symlink config/user-settings.toml or auth/provider-credentials.json."
        )
    return resolved


def resolve_isolated_tirion_home(
    configured_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
    require: bool = False,
    forbidden_roots: tuple[Path, ...] = (),
) -> Path | None:
    """Resolve and validate dedicated TIRION_HOME from explicit argument or host env."""
    source = os.environ if env is None else env
    raw: str | Path | None = configured_path
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        env_override = source.get("NIGHTSHIFT_TIRION_HOME") or source.get("TIRION_HOME")
        raw = env_override if env_override and env_override.strip() else None
    if raw is None:
        if require:
            raise PermissionError(
                "Dedicated isolated TIRION_HOME is required; refusing legacy Tirion credential fallback."
            )
        return None
    return validate_tirion_home_dir(
        raw,
        forbid_legacy=True,
        forbidden_roots=forbidden_roots,
        env=source,
    )


def worker_child_env(
    env: Mapping[str, str] | None = None,
    *,
    allow_keys: frozenset[str] = frozenset(),
    tirion_home: str | Path | None = None,
) -> dict[str, str]:
    """Return scrubbed child environment marked as an untrusted worker subprocess."""
    cleaned = scrub_child_env(env, allow_keys=allow_keys)
    cleaned["NIGHTSHIFT_WORKER_CONTEXT"] = "1"
    if tirion_home is not None:
        validated = validate_tirion_home_dir(tirion_home, forbid_legacy=True, env=env)
        cleaned["TIRION_HOME"] = str(validated)
    return cleaned
