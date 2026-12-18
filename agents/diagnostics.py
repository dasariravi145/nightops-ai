"""Read-only engineering diagnostics."""

import ast
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from agents.investigator import Investigator
from integrations.control import checkpoint


def inspect_python(workspace):
    root = Path(workspace).resolve()
    inventory = Investigator().inspect(str(root))
    checked = 0
    errors = 0

    for name in inventory["files_found"]:
        checkpoint()
        if not name.endswith(".py"):
            continue

        checked += 1
        try:
            ast.parse((root / name).read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeError, OSError):
            errors += 1

    return {"checked": checked, "errors": errors}


def inspect_coverage(workspace):
    report = Path(workspace) / "coverage.xml"

    if not report.is_file():
        return {"available": False}

    root = ET.parse(report).getroot()

    return {
        "available": True,
        "line_coverage": round(float(root.attrib["line-rate"]) * 100, 2),
        "lines_covered": int(root.attrib["lines-covered"]),
        "lines_valid": int(root.attrib["lines-valid"]),
    }


def inspect_events(workspace):
    path = Path(workspace) / "logs" / "events.jsonl"
    counts = {}

    if path.is_file():
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                checkpoint()
                event = json.loads(line)["event"]
                counts[event] = counts.get(event, 0) + 1

    return counts
