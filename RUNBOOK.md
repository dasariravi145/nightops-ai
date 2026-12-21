# NIGHTOPS AI — Operator Runbook

## 1. Preflight Verification (Before Six-Hour Session)
Verify no duplicate scheduler, unresolved transaction, or active `logs/STOP` exists:
```bash
cd /home/ravi/nightops-ai
source .venv/bin/activate
ps -ef | grep -E "run_scheduler|run_dashboard|nightops_workflow" | grep -v grep || true
ls -la logs/STOP logs/tx-journal.json logs/rollback-journal.json 2>/dev/null || echo "CLEAN"
cat logs/ai-budget.json
```

## 2. Repository Onboarding & Discovery
```bash
python run_onboarding.py --path /home/ravi/nightops-ai --repo-id nightops-ai --json
python -c "from pathlib import Path; from agents.discovery import run_engineering_discovery; print(run_engineering_discovery(Path('.'), repo_id='nightops-ai', probe_sonar=True)['findings']['counts'])"
```

## 3. Native Host Execution (Recommended Offline Runtime)
Three-minute smoke run:
```bash
python run_scheduler.py --duration-seconds 180 --mode offline
```
Six-hour unattended execution:
```bash
python run_scheduler.py --duration-seconds 21600 --mode offline
```
Emergency cancellation from another terminal:
```bash
touch /home/ravi/nightops-ai/logs/STOP
```

## 4. Docker Compose Execution (Isolated Alternative)
Build image once:
```bash
docker compose build
```
Start read-only Command Center (`http://127.0.0.1:8765/`):
```bash
docker compose up -d nightops-dashboard
```
Run bounded offline worker explicitly (do not run simultaneously with host scheduler on the same `logs/`):
```bash
NIGHTOPS_LOGS_DIR=/tmp/nightops-docker-logs docker compose --profile worker run --rm nightops-worker
```
Shutdown:
```bash
docker compose down
```

## 5. Human Review & Bound CLI Approval
Inspect proposals and approve or reject explicitly (never run inside worker subshells):
```bash
python approve_proposal.py --list
python approve_proposal.py --show <PROPOSAL_ID>
python approve_proposal.py --proposal-id <PROPOSAL_ID> --decision approve --actor "<operator-name>"
```

## 6. Sanitized Public Evidence Export
Export one verified session (replacing `<SESSION_ID>` cleanly):
```bash
python export_run_evidence.py --session-id <SESSION_ID> --out-dir runs/final-run
```

## 7. Authorized Live AI Procedure (When Permitted)
Live AI requires explicit operator authorization outside model-controlled inputs and available free-tier quota (`logs/ai-budget-ledger.json`):
1. Confirm ledger allowance (historical counters `omega: 12/12`, `tirion: 8/12` must never be reset silently).
2. Explicitly export `NIGHTSHIFT_ALLOW_LIVE_AI=1` and provider credentials in the host operator session (never committed to `.env` or container images).
3. Run with `--mode live --authorize-live` only after operator review.
