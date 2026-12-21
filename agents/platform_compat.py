"""Cross-platform adapters for locking, executables, and environment scrubbing."""

import os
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


def worker_child_env(
    env: Mapping[str, str] | None = None,
    *,
    allow_keys: frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Return scrubbed child environment marked as an untrusted worker subprocess."""
    cleaned = scrub_child_env(env, allow_keys=allow_keys)
    cleaned["NIGHTSHIFT_WORKER_CONTEXT"] = "1"
    return cleaned
