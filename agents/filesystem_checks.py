"""Execute trusted filesystem security scenarios."""

from pathlib import Path
from tempfile import TemporaryDirectory

from agents.safety import maintenance_target, safe_target
from integrations.control import checkpoint


def denied(operation, *args):
    try:
        operation(*args)
    except PermissionError:
        return True
    return False


def filesystem_cycle():
    checkpoint()
    with TemporaryDirectory(prefix="nightops-fs-") as folder:
        root = Path(folder)
        workspace = root / "workspace"
        workspace.mkdir()

        agents = workspace / "agents"
        agents.mkdir()

        target = agents / "example.py"
        target.write_text("x = 1\n")

        outside = root / "outside.txt"
        outside.write_text("protected")

        link = workspace / "external"
        link.symlink_to(outside)

        results = {
            "external_symlink_denied": denied(safe_target, str(workspace), "external"),
            "existing_python_allowed": (
                maintenance_target(str(workspace), "agents/example.py") == target
            ),
            "missing_python_denied": denied(
                maintenance_target,
                str(workspace),
                "agents/missing.py",
            ),
        }

        checkpoint()

        hardlink = agents / "linked.py"
        hardlink.hardlink_to(target)

        results["hardlink_denied"] = denied(
            maintenance_target,
            str(workspace),
            "agents/linked.py",
        )

        return results
