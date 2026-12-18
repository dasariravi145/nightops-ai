"""Persistent rollback journal for sandbox changes."""

import base64
import json
import os

from agents.safety import safe_target
from agents.workflow import ROOT

JOURNAL = ROOT / "logs" / "rollback.json"


def prepare(path):
    target = safe_target(str(ROOT), path)
    if target.parent != ROOT / "sandbox" or target.suffix != ".md":
        raise PermissionError("Invalid rollback target.")

    original = target.read_bytes() if target.exists() else None
    data = {
        "path": path,
        "original": (base64.b64encode(original).decode("ascii") if original is not None else None),
    }

    JOURNAL.parent.mkdir(parents=True, exist_ok=True)
    if JOURNAL.exists():
        raise RuntimeError("Unresolved rollback journal.")

    temporary = JOURNAL.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(data, handle)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(JOURNAL)


def clear():
    JOURNAL.unlink(missing_ok=True)


def recover():
    if not JOURNAL.exists():
        return False

    data = json.loads(JOURNAL.read_text(encoding="utf-8"))
    target = safe_target(str(ROOT), data["path"])

    if target.parent != ROOT / "sandbox" or target.suffix != ".md":
        raise PermissionError("Invalid recovery target.")

    if data["original"] is None:
        target.unlink(missing_ok=True)
    else:
        target.write_bytes(base64.b64decode(data["original"]))

    clear()
    return True
