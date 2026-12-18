"""NIGHTOPS AI independent code review agent."""

import re
from pathlib import Path

from agents.safety import safe_target

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*['\"][^'\"]+['\"]"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

PROTECTED_NAMES = {".env", ".env.example"}
PROTECTED_SUFFIXES = {".key", ".pem"}


class Reviewer:
    """Review proposed file changes without modifying them."""

    def review(self, workspace: str, changed_files: list[str]) -> dict:
        root = Path(workspace).resolve()

        if not root.is_dir():
            raise ValueError("Workspace directory does not exist.")

        findings = []

        for relative_path in changed_files:
            try:
                target = safe_target(workspace, relative_path)
            except PermissionError:
                findings.append(
                    {
                        "file": relative_path,
                        "severity": "critical",
                        "issue": "Unsafe or protected file path.",
                    }
                )
                continue

            if not target.is_relative_to(root):
                findings.append(
                    {
                        "file": relative_path,
                        "severity": "critical",
                        "issue": "File is outside the workspace.",
                    }
                )
                continue

            if (
                target.name in PROTECTED_NAMES
                or target.name.startswith(".env.")
                or target.suffix.lower() in PROTECTED_SUFFIXES
            ):
                findings.append(
                    {
                        "file": relative_path,
                        "severity": "critical",
                        "issue": "Protected file included in changes.",
                    }
                )
                continue

            if not target.is_file():
                findings.append(
                    {
                        "file": relative_path,
                        "severity": "high",
                        "issue": "Changed file does not exist.",
                    }
                )
                continue

            try:
                content = target.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                findings.append(
                    {
                        "file": relative_path,
                        "severity": "high",
                        "issue": "File could not be safely inspected.",
                    }
                )
                continue

            for pattern in SECRET_PATTERNS:
                if pattern.search(content):
                    findings.append(
                        {
                            "file": relative_path,
                            "severity": "critical",
                            "issue": "Possible hardcoded secret detected.",
                        }
                    )
                    break

        return {
            "agent": "reviewer",
            "files_reviewed": len(changed_files),
            "findings": findings,
            "status": "review_passed" if not findings else "review_flagged",
            "approval": False,
        }
