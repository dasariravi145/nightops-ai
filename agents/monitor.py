"""Execute real engineering health checks."""

import json
import time

from agents.audit import record_event
from agents.evidence import collect_evidence
from agents.intelligence import engineering_backlog
from agents.tester import Tester
from agents.workflow import ROOT
from integrations.control import checkpoint


def monitor_cycle():
    checkpoint()
    started = time.monotonic()

    checks = Tester().run_checks(str(ROOT))

    checkpoint()
    evidence = json.loads(collect_evidence(str(ROOT)))

    report = {
        "checks": checks["status"],
        "evidence": evidence,
        "backlog": engineering_backlog(),
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }

    record_event(
        "MONITOR",
        "engineering_health_checked",
        "tester",
        json.dumps(report, sort_keys=True),
    )

    return report
