"""NIGHTOPS AI controlled code modification agent."""

from pathlib import Path

from agents.safety import safe_target

PROTECTED_NAMES = {".env", ".env.example"}
PROTECTED_SUFFIXES = {".key", ".pem"}


class Developer:
    """Apply approved file changes inside the project workspace."""

    def write_file(
        self,
        workspace: str,
        relative_path: str,
        content: str,
        approved: bool = False,
    ) -> dict:
        root = Path(workspace).resolve()

        if not root.is_dir():
            raise ValueError("Workspace directory does not exist.")

        if not approved:
            raise PermissionError("Human approval is required.")

        target = safe_target(workspace, relative_path)

        if not target.is_relative_to(root):
            raise PermissionError("File must remain inside the workspace.")

        if (
            target.name in PROTECTED_NAMES
            or target.name.startswith(".env.")
            or target.suffix.lower() in PROTECTED_SUFFIXES
        ):
            raise PermissionError("Protected files cannot be modified.")

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

        return {
            "agent": "developer",
            "file": str(target.relative_to(root)),
            "status": "written",
        }
