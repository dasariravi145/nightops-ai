# NIGHTOPS AI

**An Autonomous Overnight DevOps Engineering Team**

NIGHTOPS AI is an experimental multi-agent DevOps system designed to investigate software issues, propose code fixes, run tests, and prepare reviewable changes with human oversight.

## Vision

Enable developers to delegate bounded engineering tasks to an autonomous team that can work overnight while preserving safety, traceability, and human control.

## Planned Agents

- **Orchestrator:** Coordinates tasks and agent execution.
- **Investigator:** Analyzes issues, logs, and repository context.
- **Developer:** Proposes and implements code changes.
- **Tester:** Runs tests and validates proposed changes.
- **Reviewer:** Reviews changes and reports risks.

## Safety Principles

- Human approval for sensitive or destructive actions.
- No automatic production deployments.
- No automatic pull request merging.
- Isolated workspace for agent operations.
- Recorded execution logs and results.
- No secrets or private employer code in this repository.

## Technology

- Tirion
- Future AGI Omega
- SonarQube
- Python
- Git and GitHub

## Project Status

Early development. Agent orchestration, integrations, testing, and unattended execution are planned.

## License

MIT

## Current Implementation Status

| Component | Status |
|---|---|
| Orchestrator | Implemented |
| Investigator | Implemented |
| Developer | Implemented |
| Tester | Implemented |
| Reviewer | Implemented |
| Structured audit logging | Implemented |
| Tirion integration | Pending |
| Future AGI Omega integration | Pending |
| SonarQube integration | Pending |
| Six-hour unattended run | Pending |

The current agents provide deterministic local functionality.
AI-powered autonomous execution and external integrations are
planned next. No production deployment or automatic PR merging
is permitted.
