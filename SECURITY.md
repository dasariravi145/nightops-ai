# NIGHTOPS AI Security Model

## Trust Boundaries & Controls

| Threat Vector | Control Implemented | Enforcement File |
| --- | --- | --- |
| Prompt / issue injection | XML-escaped `<untrusted_data>` fencing with SHA-256 hash; forbidden decision keys (`approved`, `authorized`, `override_budget`, `shell_command`) rejected recursively including nested lists | `agents/contracts.py` |
| Arbitrary shell execution | Agents declare `tools: []`; deterministic tools run via `CommandSubagentRunner` + `LocalSandbox({ inheritEnv: false })`; explicit command lists only | `omega_runtime/nightops_workflow.mjs`, `integrations/process.py` |
| Path traversal, symlinks, junctions, hardlinks | Canonical path resolution, protected dir/suffix blocking (`.git`, `.env*`, `logs`, `.omega`, `.key`, `.pem`), Windows junction/reparse check, hardlink `st_nlink > 1` check | `agents/safety.py`, `agents/repo_onboarding.py`, `agents/proposals.py` |
| Cross-repository access & remote cloning | Onboarding rejects remote URLs, host filesystem root `/`, traversal, and unapproved roots | `agents/repo_onboarding.py` |
| Auto-apply / approval bypass / replay | Changes stay staged in isolated artifacts; `approve_proposal.py` enforces operator CLI context (rejects `NIGHTSHIFT_WORKER_CONTEXT=1`), binds `proposal_id`, `repo_id`, baseline hashes, manifest SHA-256, and `TransactionJournal` | `agents/proposals.py`, `approve_proposal.py`, `agents/tx_journal.py` |
| Secret leakage & SSRF | Environment scrubbing (`scrub_child_env`), redaction in audit & UI snapshots, SSRF host allowlist enforcing `https://` for external hosts and blocking embedded URL credentials | `agents/platform_compat.py`, `agents/audit.py`, `integrations/sonar.py` |
| Dashboard XSS & Host header attacks | Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML`; strict CSP (`script-src 'self'; style-src 'self'`); strict loopback Host-header validation; read-only GET/HEAD only | `run_dashboard.py`, `dashboard/app.js` |
| Container privilege escalation | Non-root user (`1000:1000`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, no Docker socket mount, host loopback port `127.0.0.1:8765`, `pids_limit` & memory/CPU bounds | `Dockerfile`, `compose.yaml` |

## Known Limitations

- Environment variables (`NIGHTSHIFT_ALLOW_LIVE_AI`, `NIGHTSHIFT_WORKER_CONTEXT`) provide defense-in-depth separation rather than cryptographic OS authentication against a malicious process running under the exact same OS user UID.
- Executing repository `pytest` suites runs Python test files inside that repository; do **not** run untrusted third-party repositories with executable verification unless placed in an isolated VM/container without sensitive host mounts.
- Unkeyed SHA-256 checksums detect accidental corruption and drift cleanly, not adversaries with filesystem write access to the checkpoint store.
- Tirion CLI on Windows (`tirion.exe`) fails closed from WSL POSIX workers unless explicitly compatible cancellation semantics are verified on the native Windows host.
