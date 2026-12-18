"""Execute real engineering health checks."""

import json
import time

from agents.audit import record_event
from agents.corpus import replay_corpus
from agents.evidence import collect_evidence
from agents.filesystem_checks import filesystem_cycle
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
        "regression_corpus": replay_corpus(),
        "filesystem_checks": filesystem_cycle(),
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }

    record_event(
        "MONITOR",
        "engineering_health_checked",
        "tester",
        json.dumps(report, sort_keys=True),
    )

    if report["checks"] != "passed":
        raise RuntimeError("Engineering verification failed.")

    if report["regression_corpus"]["failed"]:
        raise RuntimeError("Stored regression failed.")

    if not all(report["filesystem_checks"].values()):
        raise RuntimeError("Filesystem security regression failed.")

    return report
