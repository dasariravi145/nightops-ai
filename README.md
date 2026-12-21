# NIGHTOPS AI

**Your autonomous, local-first overnight engineering team.**

Built for the WeMakeDevs **NIGHT SHIFT** hackathon.

## Problem Statement

Software teams accumulate test coverage gaps, lint drift, configuration inconsistencies, and quality gate failures faster than manual reviews catch them. Unattended coding tools without strict security boundaries risk credential exposure, unverified diffs, silent budget overruns, and unrecoverable partial edits on crash. NIGHTOPS AI addresses this with a deterministic, security-first engineering pipeline where AI orchestration and code proposals remain bounded, isolated, verifiable, crash-recoverable, and explicitly gated behind human operator approval.

## Core Capabilities

- **Secure Local Repository Onboarding (`run_onboarding.py`)**: Validates canonical paths, rejects symlinks/junctions/traversal/remote URLs, inspects Git state and `pyproject.toml`, and stores read/write boundaries.
- **Evidence-Driven Discovery & Prioritization (`agents/discovery.py`, `agents/devops_analyzer.py`)**: Collects real signals from SonarQube issues/gates, `coverage.xml`, Ruff diagnostics, Dockerfile/Compose/CI security analysis, repository secret scanning, regression corpus results, filesystem checks, checkpoint integrity, manifests, and documentation checks; deduplicates tasks with SHA-256 fingerprints and flags stale tasks when files change.
- **Multi-Agent Omega Orchestration (`omega_runtime/nightops_workflow.mjs`, `integrations/omega_bridge.py`)**: Coordinates `Orchestrator -> Investigator -> Developer -> Tester -> Reviewer -> Human Gate` using `@future-agi/omega-core`, `@future-agi/omega-sdk`, and `@future-agi/omega-memory` (`1.7.0`).
- **Restricted Tirion Coding Worker (`integrations/tirion_worker.py`)**: Executes coding tasks inside isolated temporary workspaces with explicit file allowlists, scrubbed environments, bounded model requests, diff capture, and fail-closed cross-platform guards.
- **Isolated Proposal Verification & Bound CLI Approval (`agents/proposals.py`, `approve_proposal.py`)**: Separates completed read-only investigations from change proposals; validates `.py` patches inside isolated copies (`ast.parse`, `Reviewer`, Ruff, pytest) without mutating target files; requires bound operator CLI approval and `TransactionJournal` commit.
- **Durable Checkpoints & Crash Recovery (`agents/workflow_state.py`, `agents/tx_journal.py`)**: Survives mid-run termination and resumes from verified checksummed checkpoints without repeating completed stages.
- **Read-Only Engineering Command Center & Morning Report (`run_dashboard.py`)**: Loopback-bound 8-view UI with telemetry provenance, session accounting, sanitized diff inspection, and Markdown/JSON/CSV/Print exports generated deterministically without AI calls.

## Supported Repository Types

- **Verified**: Local Python Git repositories (`PythonRepositoryAdapter`) using `pytest`, `ruff`, `coverage.xml`, and optional `sonar-project.properties`.
- Hybrid UI/JS assets inside NIGHTOPS AI (`dashboard/`, `omega_runtime/`) are syntax-checked via `node --check`. Arbitrary third-party non-Python build systems are rejected unless an adapter is registered.

## Architecture

```mermaid
flowchart LR
  Repo["Authorized Local Git Repo"] --> Onboard["Onboarding & Boundaries"]
  Onboard --> Discovery["Evidence Discovery & Backlog"]
  Discovery --> Scheduler["Fair Bounded Scheduler"]
  Scheduler --> Omega["Omega Runtime (5 Agents + Checkpoints)"]
  Omega --> Worker["Python Bridge & Isolated Tirion Worker"]
  Worker --> Verify["Isolated Verification (AST / Ruff / Pytest / Reviewer)"]
  Verify --> Sonar["SonarQube Quality Gate (Local / Cloud)"]
  Sonar --> Approval["Bound Operator CLI Approval (approve_proposal.py)"]
  Approval --> Journal["TransactionJournal Apply & Report (runs / dashboard)"]
```

## Integrations

- **Future AGI Omega SDK (`1.7.0`)**: Runs real workflow graphs (`AgentWorkflowRunner`, `LocalSandbox`, `CommandSubagentRunner`) in offline `echoModel` mode or operator-authorized live gateway mode, writing checksummed checkpoints to `logs/omega-checkpoints/`. Six-hour unattended execution evidence (`sess-20261221T020006Z-337ad9` under `runs/final-run/`) and isolated native Omega SDK crash-recovery rehearsals ran in offline deterministic mode (`0` live AI requests).
- **Tirion CLI**: Operates via `IsolatedTirionWorker` with explicit allowlists and diff inspection inside dedicated `TIRION_HOME` isolation. Historical baseline (`omega: 12/12`, `tirion: 8/12`) progressed via bounded cross-platform Windows handoffs (`agents/cross_platform_handoff.py`) to `tirion: 10/12` (`6` model requests recorded in `logs/ai-budget-ledger.json`), including genuine live `Dockerfile` diff generation (`PRP-ENG-29DF296C-0E184D`, `sess_1453d2a781306a92`) whose trusted Docker runtime build subsequently failed (`useradd: not found`, exit `127`) and remained honestly marked `verification_failed` (blocked from approval). Direct WSL execution of Windows `tirion.exe` fails closed safely unless the HMAC-authenticated handoff workflow is used on Windows.
- **SonarQube**: Supports local SonarQube Server (`http://localhost:9000` or `http://host.docker.internal:9000` inside Docker with `SONAR_ALLOW_DOCKER_LOCAL=1`) and SonarQube Cloud (`https://sonarqube.us` / `https://sonarcloud.io` via `.github/workflows/sonarcloud.yml`). Latest local analysis passes the quality gate (`OK`: `81.2%` new coverage, `81.3%` overall coverage, `0.263%` new duplication, `0` new violations); official SonarQube Cloud verification of the current working tree awaits final Git publication and Cloud CI execution. Local and Cloud results are reported separately and never conflated.

## Local Installation (Ubuntu WSL / Linux Host)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cd omega_runtime && npm ci --omit=dev --ignore-scripts && cd ..
```

## Configuration

Copy `.env.example` only outside version control if customizing endpoints or operator-authorized credentials. Default execution keeps `NIGHTSHIFT_OFFLINE_ONLY=1` so zero live AI calls or paid requests occur. Never commit `.env`, API keys, `.omega` credentials, or `logs/`.

## Execution Modes

### Offline Deterministic Mode (Recommended Default)
```bash
python run_onboarding.py --path . --repo-id nightops-ai --json
python run_scheduler.py --duration-seconds 180 --mode offline
python run_scheduler.py --duration-seconds 21600 --mode offline
```

### Authorized Live AI Mode
Live provider calls remain disabled unless `logs/ai-budget-ledger.json` has verified remaining allowance and the operator explicitly authorizes live execution in the host environment (`NIGHTSHIFT_ALLOW_LIVE_AI=1` and `--mode live --authorize-live`).

## Docker Compose Deployment (Alternative Runtime)

The repository includes a multi-stage `Dockerfile` and hardened `compose.yaml` (`1000:1000` non-root user, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, no Docker socket mount, host loopback port `127.0.0.1:8765`, and `restart: "no"`):

```bash
docker compose build
docker compose up -d nightops-dashboard
NIGHTOPS_LOGS_DIR=/tmp/nightops-docker-logs docker compose --profile worker run --rm nightops-worker
docker compose down
```

Note: Default `docker compose up` starts only the read-only Command Center; it never auto-starts a six-hour scheduler. Do not run a host scheduler and container scheduler concurrently against the same `logs/` directory.

## Onboarding, Discovery, Proposals & Human Approval

```bash
# Onboard repository and run discovery
python run_onboarding.py --path /home/ravi/nightops-ai --repo-id nightops-ai --json

# Review staged proposals or completed investigations
python approve_proposal.py --list
python approve_proposal.py --show <PROPOSAL_ID>

# Approve or reject via bound operator CLI (blocked inside worker contexts)
python approve_proposal.py --proposal-id <PROPOSAL_ID> --decision approve --actor "<operator>"
```

## Crash Recovery & Emergency STOP

- **Emergency STOP**: `touch logs/STOP` (or `New-Item logs\STOP -ItemType File` on Windows PowerShell). Schedulers and workers halt cleanly before side effects.
- **Recovery**: `logs/tx-journal.json` restores interrupted multi-file edits; `logs/omega-checkpoints/*.checkpoint.json` validates integrity SHA-256 hashes and skips verified completed stages upon resume.
- **Isolated Omega Crash Recovery CLI**:
  ```bash
  python -m agents.omega_recovery_demo start --demo-dir /tmp/omega-ptp-demo --task-id OMEGA-PTP-001
  python -m agents.omega_recovery_demo interrupt --demo-dir /tmp/omega-ptp-demo
  python -m agents.omega_recovery_demo resume --demo-dir /tmp/omega-ptp-demo
  ```

## Command Center Dashboard & Morning Reports

```bash
python run_dashboard.py --host 127.0.0.1 --port 8765
```

- Views: **Overview**, **Agent Network**, **Engineering Tasks**, **SonarQube & Quality**, **Recovery Center**, **Morning Report**, **Activity Explorer**, and **AI Budget & Host**.
- Exports sanitized Morning Reports (Markdown, JSON, CSV, Print HTML) without making AI calls.
- Export one verified session for submission via `python export_run_evidence.py --session-id <ID> --out-dir runs/final-run` (see `runs/README.md`).

## Security Boundaries & Known Limitations

- See [`SECURITY.md`](SECURITY.md) for threat model details and [`RUNBOOK.md`](RUNBOOK.md) for full operator procedures.
- Executing repository `pytest` runs code inside target tests; do **not** run untrusted third-party repositories with executable verification on a sensitive host.
- Same-user OS environment variables (`NIGHTSHIFT_ALLOW_LIVE_AI`) are guardrails, not multi-user authentication.
- Provider free-tier quotas are governed externally; application counters (`omega: 12/12`, `tirion: 10/12` current; `8/12` pre-11.3 baseline) are not provider billing guarantees.
- Windows `tirion.exe` cancellation from WSL fails closed; six-hour execution evidence reflects offline deterministic runs (`sess-20261221T020006Z-337ad9`), live Tirion code generation (`PRP-ENG-29DF296C-0E184D`) stopped at `verification_failed` after isolated Docker build failure, and official SonarQube Cloud main-branch verification remains pending final Git publication.

## Resource Requirements & Troubleshooting

- Python 3.12+, Node.js `>=22.18.0`, ~1.5 GB RAM during isolated pytest + Omega worker runs.
- If dashboard binds `127.0.0.1:8765` in WSL and fails to connect, verify no older `run_dashboard.py` process holds port `8765`.
- If SonarQube shows `unavailable` or `blocked`, verify `nightops-sonarqube` is running (`docker ps`) and host URL matches (`http://localhost:9000` on host, `http://host.docker.internal:9000` in Docker).

## License

[MIT](LICENSE)
