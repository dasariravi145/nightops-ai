"""Shared workspace protection rules."""

import os
import stat
from pathlib import Path

PROTECTED_DIRS = {
    ".git",
    ".venv",
    ".omega",
    ".config",
    ".sonar",
    ".scannerwork",
    "logs",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
}

PROTECTED_SUFFIXES = {
    ".key",
    ".pem",
    ".token",
    ".p12",
    ".pfx",
}


def _is_link_or_reparse(item: Path) -> bool:
    """Detect symlinks and Windows junctions/reparse points."""
    if item.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if callable(is_junction) and is_junction(item):
        return True
    if os.name == "nt" and item.exists():
        try:
            attrs = os.lstat(item).st_file_attributes
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
            if reparse_flag and (attrs & reparse_flag):
                return True
        except OSError:
            return True
    return False


def safe_target(workspace: str, relative_path: str) -> Path:
    root = Path(workspace).resolve()
    if not isinstance(relative_path, str) or not relative_path or "\x00" in relative_path:
        raise PermissionError("Unsafe file path.")
    path = Path(relative_path)

    if not root.is_dir():
        raise ValueError("Invalid workspace.")

    if path.is_absolute() or ".." in path.parts:
        raise PermissionError("Unsafe file path.")

    for part in path.parts:
        if part.lower() in PROTECTED_DIRS:
            raise PermissionError("Protected directory.")
        if part.lower().startswith(".env"):
            raise PermissionError("Protected file.")

    target = root / path

    for item in (target, *target.parents):
        if item == root:
            break
        if _is_link_or_reparse(item):
            raise PermissionError("Symlinks and junctions are not allowed.")

    if not target.resolve().is_relative_to(root):
        raise PermissionError("Outside workspace.")

    if target.suffix.lower() in PROTECTED_SUFFIXES:
        raise PermissionError("Protected file type.")

    return target


def maintenance_target(workspace, relative_path):
    root = Path(workspace).resolve()
    target = safe_target(workspace, relative_path)

    allowed = {
        root / "agents",
        root / "integrations",
        root / "tests",
    }

    if target.parent not in allowed:
        raise PermissionError("Outside maintenance scope.")

    if target.suffix != ".py" or not target.is_file():
        raise PermissionError("Only existing Python files are allowed.")

    if target.stat().st_nlink != 1:
        raise PermissionError("Hard-linked files are not allowed.")

    return target
