"""Collect actionable engineering evidence."""

import xml.etree.ElementTree as ET
from pathlib import Path

import requests

from agents.workflow import ROOT
from integrations.control import checkpoint


def coverage_gaps():
    checkpoint()
    report = ROOT / "coverage.xml"

    if not report.is_file():
        return []

    root = ET.parse(report).getroot()
    findings = []
    sources = [Path(item.text) for item in root.findall("./sources/source") if item.text]

    for item in root.findall(".//class"):
        missing = [
            int(line.attrib["number"])
            for line in item.findall("./lines/line")
            if line.attrib["hits"] == "0"
        ]

        candidates = {(source / item.attrib["filename"]).resolve() for source in sources}
        matches = [path for path in candidates if path.is_file() and path.is_relative_to(ROOT)]

        if len(matches) != 1:
            continue

        if missing:
            findings.append(
                {
                    "file": str(matches[0].relative_to(ROOT)),
                    "coverage": round(float(item.attrib["line-rate"]) * 100, 2),
                    "missing_lines": missing,
                }
            )

    return sorted(
        findings,
        key=lambda item: len(item["missing_lines"]),
        reverse=True,
    )


def sonar_findings():
    checkpoint()

    token_path = Path.home() / ".config/nightops-ai/sonar.token"
    token = token_path.read_text().strip()

    response = requests.get(
        "http://localhost:9000/api/issues/search",
        params={
            "componentKeys": "nightops-ai",
            "resolved": "false",
            "ps": 100,
        },
        auth=(token, ""),
        timeout=15,
    )
    response.raise_for_status()
    checkpoint()

    data = response.json()

    return {
        "total": data.get("total", 0),
        "issues": [
            {
                "rule": item.get("rule"),
                "severity": item.get("severity"),
                "component": item.get("component"),
                "line": item.get("line"),
                "message": item.get("message"),
            }
            for item in data.get("issues", [])
        ],
    }


def engineering_backlog():
    return {
        "coverage_gaps": coverage_gaps(),
        "sonar": sonar_findings(),
    }
