"""Run bounded subprocesses with strict command/argument validation and cancellation."""

import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

from agents.safety import _is_link_or_reparse
from integrations.control import checkpoint

_ROOT = Path(__file__).resolve().parent.parent
_OMEGA_ENTRYPOINT = (_ROOT / "omega_runtime" / "nightops_workflow.mjs").resolve()
_PYTHON_BASENAMES = frozenset(
    {"python", "python3", "python3.12", "python.exe", "python3.exe"}
)
_GIT_BASENAMES = frozenset({"git", "git.exe"})
_NODE_BASENAMES = frozenset({"node", "node.exe"})
_TIRION_BASENAMES = frozenset({"tirion", "tirion.exe"})
_OMEGA_BASENAMES = frozenset({"omega", "omega.exe"})
_PYSONAR_BASENAMES = frozenset({"pysonar", "pysonar.exe"})

_COV_MODULE_RE = re.compile(r"^[A-Za-z0-9_.]+$")
_RUFF_SELECT_RE = re.compile(r"^[A-Za-z0-9_,]+$")
_TASK_OR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_SAFE_TIRION_ALLOW_TOOLS = frozenset({"read_slice", "list_dir", "write_file", "apply_patch"})


def _ensure_safe_arg(arg: object, *, allow_newlines: bool = False) -> str:
    if not isinstance(arg, str):
        raise TypeError("Subprocess arguments must be strings.")
    if "\x00" in arg:
        raise ValueError("Subprocess arguments must not contain null bytes.")
    if not allow_newlines and ("\r" in arg or "\n" in arg):
        raise ValueError("Subprocess arguments must not contain CR/LF characters.")
    return arg


def _validate_non_flag_path(raw_path: str, *, allow_dot: bool = False) -> str:
    cleaned = _ensure_safe_arg(raw_path)
    if not cleaned:
        raise ValueError("Empty path argument is not allowed.")
    if cleaned != "." and cleaned.startswith("-"):
        raise PermissionError(f"Potential option-injection path rejected: {cleaned!r}")
    if cleaned == "." and not allow_dot:
        raise PermissionError("Bare '.' path is not permitted here.")
    if ".." in Path(cleaned).parts:
        raise PermissionError(f"Path traversal segment rejected in argument: {cleaned!r}")
    return cleaned


def _validate_python_command(args: list[str], exe: str) -> list[str]:
    if not args:
        raise PermissionError("Bare python invocation without arguments is prohibited.")

    if args[0] == "-m":
        if len(args) < 2:
            raise ValueError("Python -m requires a module name.")
        module = _ensure_safe_arg(args[1])
        tail = args[2:]
        if module == "pytest":
            validated_tail: list[str] = []
            for item in tail:
                tok = _ensure_safe_arg(item)
                if tok in {"-q", "--quiet", "--cov-report=xml", "--cov-report=term"}:
                    validated_tail.append(tok)
                elif tok.startswith("--cov="):
                    cov_target = tok.split("=", 1)[1]
                    if not _COV_MODULE_RE.fullmatch(cov_target):
                        raise PermissionError(f"Unsafe pytest --cov target: {tok!r}")
                    validated_tail.append(tok)
                elif tok.startswith("--cov-report=xml:"):
                    report_path = _validate_non_flag_path(tok.split(":", 1)[1])
                    validated_tail.append(f"--cov-report=xml:{report_path}")
                elif not tok.startswith("-"):
                    validated_tail.append(_validate_non_flag_path(tok, allow_dot=True))
                else:
                    raise PermissionError(f"Disallowed pytest argument: {tok!r}")
            return [exe, "-m", "pytest", *validated_tail]

        if module == "ruff":
            if not tail or tail[0] != "check":
                raise PermissionError("Only 'ruff check' subcommand is permitted.")
            validated_ruff = ["check"]
            idx = 1
            after_double_dash = False
            while idx < len(tail):
                tok = _ensure_safe_arg(tail[idx])
                if after_double_dash:
                    validated_ruff.append(_validate_non_flag_path(tok))
                    idx += 1
                    continue
                if tok == "--":
                    after_double_dash = True
                    validated_ruff.append(tok)
                elif tok in {"--fix-only", "--no-unsafe-fixes", "-", "."}:
                    validated_ruff.append(tok)
                elif tok == "--output-format":
                    idx += 1
                    allowed_fmts = {"json", "text", "concise", "full"}
                    if idx >= len(tail) or tail[idx] not in allowed_fmts:
                        raise PermissionError("Invalid ruff --output-format argument.")
                    validated_ruff.extend([tok, tail[idx]])
                elif tok == "--select":
                    idx += 1
                    if idx >= len(tail) or not _RUFF_SELECT_RE.fullmatch(tail[idx]):
                        raise PermissionError("Invalid ruff --select rule set.")
                    validated_ruff.extend([tok, tail[idx]])
                elif tok == "--stdin-filename":
                    idx += 1
                    if idx >= len(tail):
                        raise ValueError("Missing value for --stdin-filename.")
                    validated_ruff.extend([tok, _validate_non_flag_path(tail[idx])])
                elif not tok.startswith("-"):
                    validated_ruff.append(_validate_non_flag_path(tok, allow_dot=True))
                else:
                    raise PermissionError(f"Disallowed ruff argument: {tok!r}")
                idx += 1
            return [exe, "-m", "ruff", *validated_ruff]

        raise PermissionError(f"Unauthorized Python module for run_process: {module!r}")

    if args[0] == "-c":
        if len(args) != 2:
            raise PermissionError("Python -c requires exactly one inline script argument.")
        try:
            exe_resolved = Path(exe).resolve()
            sys_resolved = Path(sys.executable).resolve()
        except OSError as exc:
            raise PermissionError("Unable to verify Python executable identity.") from exc
        if exe != sys.executable and exe_resolved != sys_resolved:
            raise PermissionError("Python -c is restricted to the active runtime interpreter.")
        return [exe, "-c", _ensure_safe_arg(args[1], allow_newlines=True)]

    if len(args) == 1 and not args[0].startswith("-"):
        script_path = Path(_validate_non_flag_path(args[0]))
        if (
            script_path.suffix != ".py"
            or _is_link_or_reparse(script_path)
            or not script_path.is_file()
        ):
            raise PermissionError("Python script target must be an existing regular .py file.")
        return [exe, str(script_path)]

    raise PermissionError("Unsupported or unsafe Python CLI invocation.")


def _validate_git_command(args: list[str], exe: str) -> list[str]:
    clean = [_ensure_safe_arg(a) for a in args]
    validated = [exe]
    idx = 0
    if len(clean) >= 2 and clean[0] == "-C":
        repo_dir = _validate_non_flag_path(clean[1])
        repo_path = Path(repo_dir)
        if _is_link_or_reparse(repo_path) or not repo_path.is_dir():
            raise PermissionError("Git -C target must be an existing non-symlink directory.")
        validated.extend(["-C", repo_dir])
        idx = 2

    rest = clean[idx:]
    if rest == ["rev-parse", "--is-inside-work-tree"]:
        return [*validated, "rev-parse", "--is-inside-work-tree"]
    if rest == ["rev-parse", "--abbrev-ref", "HEAD"]:
        return [*validated, "rev-parse", "--abbrev-ref", "HEAD"]
    if rest == ["rev-parse", "HEAD"]:
        return [*validated, "rev-parse", "HEAD"]
    if rest == ["status", "--porcelain"]:
        return [*validated, "status", "--porcelain"]
    raise PermissionError("Disallowed git subcommand or arguments.")


def _validate_node_command(args: list[str], exe: str) -> list[str]:
    if args == ["--version"]:
        return [exe, "--version"]
    if not args:
        raise PermissionError("Node invocation requires a verified script or --version.")
    script = Path(_validate_non_flag_path(args[0]))
    if _is_link_or_reparse(script) or script.resolve() != _OMEGA_ENTRYPOINT:
        raise PermissionError(
            "Node execution is restricted to omega_runtime/nightops_workflow.mjs."
        )

    validated = [exe, str(script)]
    idx = 1
    while idx < len(args):
        flag = _ensure_safe_arg(args[idx])
        if flag in {"--inspect", "--query-sonar", "--run-sonar-gate"}:
            validated.append(flag)
            idx += 1
            continue
        if flag not in {
            "--mode",
            "--task-id",
            "--description",
            "--python",
            "--approved-file",
            "--checkpoint",
        }:
            raise PermissionError(f"Disallowed Node workflow flag: {flag!r}")
        idx += 1
        if idx >= len(args):
            raise ValueError(f"Missing value for Node workflow flag: {flag}")
        val = _ensure_safe_arg(args[idx])
        if flag == "--mode" and val not in {"dry-run", "live", "resume"}:
            raise ValueError("Unsupported workflow mode argument.")
        if flag == "--task-id" and (not _TASK_OR_ID_RE.fullmatch(val) or val.startswith("-")):
            raise PermissionError("Unsafe task-id passed to Omega workflow.")
        if flag in {"--python", "--checkpoint"} and val.startswith("-"):
            raise PermissionError(f"Potential option injection in {flag}.")
        if flag == "--approved-file":
            _validate_non_flag_path(val)
        if flag == "--description" and (not val.strip() or val.startswith("-")):
            raise PermissionError("Unsafe description value passed to Omega workflow.")
        validated.extend([flag, val])
        idx += 1
    return validated


def _validate_tirion_command(args: list[str], exe: str) -> list[str]:
    if args == ["--version"]:
        return [exe, "--version"]
    validated = [exe]
    saw_sandbox = False
    saw_no_subagents = False
    saw_fail_on_ask = False
    idx = 0
    while idx < len(args):
        flag = _ensure_safe_arg(args[idx])
        if flag in {"--no-subagents", "--no-memory-auto-save"}:
            if flag == "--no-subagents":
                saw_no_subagents = True
            validated.append(flag)
            idx += 1
            continue
        if flag not in {
            "--cd",
            "--mode",
            "--access",
            "--shell-sandbox",
            "--max-model-requests",
            "--allow-tool",
            "--deny-tool",
            "--prompt-permission-mode",
            "--timeout",
            "--format",
            "--result-file",
            "--prompt",
        }:
            raise PermissionError(f"Disallowed Tirion flag: {flag!r}")
        idx += 1
        if idx >= len(args):
            raise ValueError(f"Missing value for Tirion flag: {flag}")
        val = _ensure_safe_arg(args[idx], allow_newlines=(flag == "--prompt"))
        if not val or val.startswith("-"):
            raise PermissionError(f"Unsafe or option-like value for {flag}.")
        if flag == "--shell-sandbox":
            if val != "required":
                raise PermissionError("Tirion --shell-sandbox must be 'required'.")
            saw_sandbox = True
        elif flag == "--prompt-permission-mode":
            if val != "fail-on-ask":
                raise PermissionError("Tirion --prompt-permission-mode must be 'fail-on-ask'.")
            saw_fail_on_ask = True
        elif flag == "--allow-tool" and val not in _SAFE_TIRION_ALLOW_TOOLS:
            raise PermissionError(f"Disallowed Tirion tool allowlist entry: {val!r}")
        elif flag == "--mode" and val not in {"ask", "build"}:
            raise PermissionError("Disallowed Tirion execution mode.")
        elif flag == "--access" and val not in {"manual", "workspace"}:
            raise PermissionError("Disallowed Tirion access level.")
        elif flag in {"--max-model-requests", "--timeout"} and not val.isdigit():
            raise ValueError(f"Numeric value required for {flag}.")
        validated.extend([flag, val])
        idx += 1

    if not (saw_sandbox and saw_no_subagents and saw_fail_on_ask):
        raise PermissionError("Tirion invocation missing mandatory sandbox/permission guards.")
    return validated


def _validate_omega_command(args: list[str], exe: str) -> list[str]:
    if args == ["--version"]:
        return [exe, "--version"]
    if not args or args[0] != "run":
        raise PermissionError("Only 'omega run' or '--version' is permitted.")
    validated = [exe, "run"]
    required_guards = {
        "--no-mcp",
        "--no-learned-skills",
        "--no-route-policy",
        "--no-context-repair-policy",
    }
    seen_guards: set[str] = set()
    idx = 1
    while idx < len(args):
        flag = _ensure_safe_arg(args[idx])
        if flag in required_guards:
            seen_guards.add(flag)
            validated.append(flag)
            idx += 1
            continue
        if flag not in {"--spec", "--backend", "--model", "--input"}:
            raise PermissionError(f"Disallowed Omega CLI flag: {flag!r}")
        idx += 1
        if idx >= len(args):
            raise ValueError(f"Missing value for Omega flag: {flag}")
        val = _ensure_safe_arg(args[idx], allow_newlines=(flag == "--input"))
        if not val or val.startswith("-"):
            raise PermissionError(f"Unsafe or option-like value for {flag}.")
        validated.extend([flag, val])
        idx += 1
    if seen_guards != required_guards:
        raise PermissionError("Omega CLI invocation missing required isolation flags.")
    return validated


def _validate_command(command: object) -> list[str]:
    """Enforce executable allowlist and command-specific argument validation."""
    if not isinstance(command, (list, tuple)) or not command:
        raise ValueError("Subprocess command must be a non-empty argument list.")
    exe = _ensure_safe_arg(command[0])
    if not exe or exe.startswith("-"):
        raise PermissionError("Invalid subprocess executable.")
    tail = [_ensure_safe_arg(a, allow_newlines=True) for a in command[1:]]
    base = Path(exe).name.lower()

    try:
        is_active_python = exe == sys.executable or (
            ("/" in exe or "\\" in exe)
            and Path(exe).resolve() == Path(sys.executable).resolve()
        )
    except OSError:
        is_active_python = False

    if is_active_python or base in _PYTHON_BASENAMES:
        return _validate_python_command(tail, exe)
    if base in _GIT_BASENAMES:
        return _validate_git_command(tail, exe)
    if base in _NODE_BASENAMES:
        return _validate_node_command(tail, exe)
    if base in _TIRION_BASENAMES:
        return _validate_tirion_command(tail, exe)
    if base in _OMEGA_BASENAMES:
        return _validate_omega_command(tail, exe)
    if base in _PYSONAR_BASENAMES and not tail:
        return [exe]
    raise PermissionError(f"Unauthorized executable for run_process: {base!r}")


def run_process(command, *, timeout=120, check=True, capture_output=True, text=True, **kwargs):
    if not capture_output:
        raise ValueError("Output capture is required.")
    if kwargs.pop("shell", False):
        raise PermissionError("Shell execution is prohibited.")
    if "executable" in kwargs:
        raise PermissionError("Custom executable overrides are prohibited.")

    safe_command = _validate_command(command)
    input_data = kwargs.pop("input", None)
    cwd = kwargs.get("cwd")
    if cwd is not None:
        cwd_str = _ensure_safe_arg(os.fspath(cwd))
        cwd_path = Path(cwd_str)
        if not cwd_path.is_dir():
            raise ValueError("Subprocess working directory must exist.")

    checkpoint()
    deadline = time.monotonic() + timeout

    spawn_kwargs = dict(kwargs)
    spawn_kwargs["shell"] = False
    if os.name == "posix":
        spawn_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        spawn_kwargs.setdefault("creationflags", subprocess.CREATE_NEW_PROCESS_GROUP)

    with subprocess.Popen(
        safe_command,
        stdin=subprocess.PIPE if input_data is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        **spawn_kwargs,
    ) as process:
        finished = False
        try:
            while True:
                checkpoint()
                remaining = deadline - time.monotonic()

                if remaining <= 0:
                    raise subprocess.TimeoutExpired(safe_command, timeout)

                try:
                    stdout, stderr = process.communicate(
                        input=input_data, timeout=min(1, remaining)
                    )
                    finished = True
                    break
                except subprocess.TimeoutExpired:
                    input_data = None
                    continue

            checkpoint()
            result = subprocess.CompletedProcess(safe_command, process.returncode, stdout, stderr)

            if check:
                result.check_returncode()

            return result

        finally:
            if not finished:
                if os.name == "posix" and hasattr(os, "killpg"):
                    grace_seconds = (
                        0.5
                        if os.environ.get("NIGHTSHIFT_WORKER_CONTEXT") == "1"
                        else 2.5
                    )
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    else:
                        try:
                            process.wait(timeout=grace_seconds)
                        except subprocess.TimeoutExpired:
                            pass
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                else:
                    _terminate_windows_tree(process)
                process.wait()


def _terminate_windows_tree(process: subprocess.Popen) -> None:
    """Terminate a Windows child process tree cleanly with fallback to kill()."""
    try:
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(process.pid)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    if process.poll() is None:
        process.kill()
