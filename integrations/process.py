"""Run bounded subprocesses with operator cancellation."""

import os
import signal
import subprocess
import time

from integrations.control import checkpoint


def run_process(command, *, timeout=120, check=True, capture_output=True, text=True, **kwargs):
    if not capture_output:
        raise ValueError("Output capture is required.")
    input_data = kwargs.pop("input", None)
    checkpoint()
    deadline = time.monotonic() + timeout

    spawn_kwargs = dict(kwargs)
    if os.name == "posix":
        spawn_kwargs["start_new_session"] = True
    elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
        spawn_kwargs.setdefault("creationflags", subprocess.CREATE_NEW_PROCESS_GROUP)

    with subprocess.Popen(
        command,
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
                    raise subprocess.TimeoutExpired(command, timeout)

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
            result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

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
