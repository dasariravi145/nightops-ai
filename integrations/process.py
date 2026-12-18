"""Run bounded subprocesses with operator cancellation."""

import os
import signal
import subprocess
import time

from integrations.control import checkpoint


def run_process(command, *, timeout=120, check=True, capture_output=True, text=True, **kwargs):
    if not capture_output:
        raise ValueError("Output capture is required.")
    checkpoint()
    deadline = time.monotonic() + timeout

    with subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=text,
        start_new_session=True,
        **kwargs,
    ) as process:
        finished = False
        try:
            while True:
                checkpoint()
                remaining = deadline - time.monotonic()

                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)

                try:
                    stdout, stderr = process.communicate(timeout=min(1, remaining))
                    finished = True
                    break
                except subprocess.TimeoutExpired:
                    continue

            result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

            if check:
                result.check_returncode()

            return result

        finally:
            if not finished:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
