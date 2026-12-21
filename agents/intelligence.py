"""Collect actionable engineering evidence."""

import os
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    import requests
except ImportError:  # pragma: no cover - optional in bare stdlib dev environments
    requests = None

from agents.workflow import ROOT
from integrations.control import checkpoint
from integrations.sonar import (
    SonarAdapter,
    is_sonar_cloud_host,
    resolve_sonar_host,
    resolve_sonar_project_key,
    resolve_sonar_token,
)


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


def sonar_findings(
    *,
    host_url: str | None = None,
    project_key: str | None = None,
    token: str | None = None,
):
    checkpoint()
    if requests is None:
        raise RuntimeError("requests package is required for SonarQube queries.")

    resolved_host = resolve_sonar_host(host_url)
    resolved_token = resolve_sonar_token(token)
    resolved_project = (
        project_key or os.environ.get("SONAR_PROJECT_KEY") or "nightops-ai"
    ).strip()

    req_kwargs: dict[str, object] = {
        "params": {
            "componentKeys": resolved_project,
            "resolved": "false",
            "ps": 100,
        },
        "timeout": 15,
    }
    if is_sonar_cloud_host(resolved_host):
        req_kwargs["headers"] = {"Authorization": f"Bearer {resolved_token}"}
    else:
        req_kwargs["auth"] = (resolved_token, "")

    response = requests.get(f"{resolved_host}/api/issues/search", **req_kwargs)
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


def engineering_backlog(
    *,
    host_url: str | None = None,
    organization: str | None = None,
    project_key: str | None = None,
    token: str | None = None,
    use_structured_sonar: bool = False,
):
    if use_structured_sonar:
        adapter = SonarAdapter(
            host_url=host_url,
            organization=organization,
            project_key=project_key or resolve_sonar_project_key(),
        )
        sonar_data = adapter.fetch_issues(token=token)
        quality_gate = adapter.fetch_quality_gate(token=token)
        return {
            "coverage_gaps": coverage_gaps(),
            "sonar": sonar_data,
            "quality_gate": quality_gate,
        }

    return {
        "coverage_gaps": coverage_gaps(),
        "sonar": sonar_findings(
            host_url=host_url,
            project_key=project_key,
            token=token,
        ),
    }
