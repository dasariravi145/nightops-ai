"""Tirion CLI integration."""

import os
import subprocess
from pathlib import Path
from shutil import which

from agents.contracts import ApprovedScope
from agents.platform_compat import resolve_tirion_executable, scrub_child_env
from agents.reviewer import Reviewer
from integrations.budget import reserve
from integrations.process import run_process

TIRION = resolve_tirion_executable()

DENIED_CODING_TOOLS = (
    "shell",
    "webfetch",
    "websearch",
    "browser_*",
    "computer_*",
    "mcp__*",
    "publish_pr_review",
    "delegate*",
    "env_inspect",
)

ALLOWED_CODING_TOOLS = (
    "read_slice",
    "list_dir",
    "write_file",
    "apply_patch",
)


def _workspace_arg(root: Path) -> str:
    if os.name == "nt":
        return str(root.resolve())
    if which("wslpath"):
        return subprocess.check_output(["wslpath", "-w", str(root)], text=True).strip()
    return str(root.resolve())


class TirionAdapter:
    """Controlled interface to Tirion."""

    def get_version(self) -> str:
        executable = resolve_tirion_executable()
        result = subprocess.run(
            [str(executable), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=True,
        )
        return result.stdout.strip()


def run_tirion(prompt: str) -> str:
    """Run a bounded Tirion planning task."""
    if os.environ.get("NIGHTSHIFT_OFFLINE_ONLY") == "1":
        raise PermissionError("Live Tirion invocation blocked in offline mode.")
    if not isinstance(prompt, str) or not prompt.strip() or "\x00" in prompt:
        raise ValueError("Tirion prompt must be a non-empty string without null bytes.")
    if prompt.lstrip().startswith("-"):
        raise ValueError("Tirion prompt must not begin with an option flag prefix.")
    root = Path(__file__).resolve().parent.parent
    windows_root = _workspace_arg(root)

    reserve("tirion")

    command = [
        str(TIRION),
        "--cd",
        windows_root,
        "--mode",
        "ask",
        "--access",
        "manual",
        "--shell-sandbox",
        "required",
        "--max-model-requests",
        "2",
        "--no-subagents",
        "--deny-tool",
        "*",
        "--prompt-permission-mode",
        "fail-on-ask",
        "--prompt",
        prompt,
    ]

    result = run_process(
        command,
        env=scrub_child_env(os.environ),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    return result.stdout.strip()


def build_coding_command(
    workspace: Path,
    prompt: str,
    *,
    max_model_requests: int = 4,
    timeout_seconds: int = 120,
    result_file: Path | None = None,
) -> list[str]:
    """Build a restricted, shell-free, network-free Tirion build invocation."""
    if not isinstance(prompt, str) or not prompt.strip() or "\x00" in prompt:
        raise ValueError("Tirion coding prompt must be a non-empty string without null bytes.")
    if prompt.lstrip().startswith("-"):
        raise ValueError("Tirion coding prompt must not begin with an option flag prefix.")
    executable = resolve_tirion_executable()
    workspace_arg = _workspace_arg(workspace)
    if workspace_arg.startswith("-"):
        raise PermissionError("Invalid Tirion workspace argument.")
    command = [
        str(executable),
        "--cd",
        workspace_arg,
        "--mode",
        "build",
        "--access",
        "workspace",
        "--shell-sandbox",
        "required",
        "--no-subagents",
        "--no-memory-auto-save",
        "--prompt-permission-mode",
        "fail-on-ask",
        "--max-model-requests",
        str(max_model_requests),
        "--timeout",
        str(timeout_seconds),
        "--format",
        "result-json",
    ]
    for tool_name in ALLOWED_CODING_TOOLS:
        command.extend(["--allow-tool", tool_name])
    for tool_name in DENIED_CODING_TOOLS:
        command.extend(["--deny-tool", tool_name])
    if result_file is not None:
        command.extend(["--result-file", str(result_file)])
    command.extend(["--prompt", prompt])
    return command


def run_tirion_coding_task(
    scope: ApprovedScope,
    prompt: str,
    *,
    max_model_requests: int = 4,
    timeout_seconds: int = 120,
    result_file: Path | None = None,
) -> dict:
    """Execute a constrained Tirion coding task and review every target file."""
    if os.environ.get("NIGHTSHIFT_OFFLINE_ONLY") == "1":
        raise PermissionError("Live Tirion coding invocation blocked in offline mode.")
    scope.validate()
    if "propose_patch" not in scope.allowed_operations and (
        "apply_patch" not in scope.allowed_operations
    ):
        raise PermissionError("Scope does not permit code modifications.")
    if not scope.allowed_files:
        raise PermissionError("Explicit allowed_files scope is required for Tirion coding tasks.")

    workspace = Path(scope.workspace).resolve()
    reserve("tirion")

    command = build_coding_command(
        workspace,
        prompt,
        max_model_requests=max_model_requests,
        timeout_seconds=timeout_seconds,
        result_file=result_file,
    )
    completed = run_process(
        command,
        env=scrub_child_env(os.environ),
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=timeout_seconds + 15,
        check=True,
    )
    review = Reviewer().review(str(workspace), list(scope.allowed_files))
    return {
        "status": "completed" if review["status"] == "review_passed" else "blocked",
        "stdout": completed.stdout.strip(),
        "review": review,
        "allowed_files": list(scope.allowed_files),
    }
