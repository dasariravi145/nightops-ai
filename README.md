# NIGHTOPS AI

**An Autonomous Overnight DevOps Engineering Team**

Built for the NIGHT SHIFT hackathon by WeMakeDevs.

## Overview

NIGHTOPS AI coordinates bounded autonomous engineering tasks,
repository investigation, restricted maintenance, regression
testing, quality verification and crash recovery.

## Architecture

| Agent | Responsibility |
|---|---|
| Orchestrator | Task scheduling and coordination |
| Investigator | Repository evidence and AI analysis |
| Developer | Approved and restricted modifications |
| Tester | Automated tests and regression verification |
| Reviewer | Change inspection and quality validation |

## Technology

- Future AGI Omega: engineering investigation
- Tirion: engineering reasoning and regression generation
- SonarQube: static analysis and quality gates
- Python: orchestration and safety controls
- Git: version control and reviewable changes

## Safety Controls

- Restricted workspace access
- Persistent AI invocation limits
- No arbitrary AI-generated code execution
- Human approval for implementation tasks
- Persistent rollback journal
- Emergency STOP mechanism
- Protected credential paths
- No automatic deployment, push or merge

## Verified Results

| Verification | Result |
|---|---|
| Automated tests | 97 passed |
| Overall line coverage | 84% |
| SonarQube Quality Gate | Passed |
| Omega integration | Live verified |
| Tirion integration | Live verified |
| AI-generated regression cases | 7 passed |
| Filesystem security scenarios | 4 passed |
| Emergency cancellation | 3.01 seconds |
| SIGKILL rollback recovery | Passed |

## Execution

The development environment uses Python 3.12 on Ubuntu WSL2,
with Omega, Windows Tirion and a local SonarQube instance.

Activate the existing virtual environment:

    source .venv/bin/activate

Run automated verification:

    python -m pytest -q
    python -m ruff check .

Run approved documentation tasks:

    python run_queue.py

Start the configured six-hour scheduler:

    python run_scheduler.py

Request an emergency stop from another terminal:

    touch logs/STOP

Runtime credentials must be configured outside the repository.

## Current Limitations

- Provider availability depends on free-tier quotas.
- AI invocation limits are not provider-side spending limits.
- Autonomous code modifications are deliberately restricted.
- Two documentation tasks failed during initial live execution.
- Generated reports require human review.
- Six-hour unattended execution has not yet been completed.
- Crash recovery was demonstrated using explicit journal recovery.
- Windows-native process termination has not been fully verified.

## License

MIT
