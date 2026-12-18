"""Shared workspace protection rules."""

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


def safe_target(workspace: str, relative_path: str) -> Path:
    root = Path(workspace).resolve()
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
        if item.is_symlink():
            raise PermissionError("Symlinks are not allowed.")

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
