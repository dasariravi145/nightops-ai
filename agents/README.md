
# NIGHTOPS AI — Agent Responsibilities

## 1. Orchestrator
- Accept and validate engineering tasks.
- Assign tasks to the appropriate agents.
- Track task status and execution results.
- Stop the workflow when a safety rule is triggered.

## 2. Investigator
- Inspect the assigned repository and relevant files.
- Identify bugs, risks, and likely root causes.
- Produce findings without modifying source files.

## 3. Developer
- Implement approved code changes.
- Work only inside the assigned project workspace.
- Never modify secrets or unrelated files.

## 4. Tester
- Run relevant tests and quality checks.
- Report commands, results, and failures accurately.
- Never claim a test passed unless it actually ran.

## 5. Reviewer
- Review proposed code changes for correctness and security.
- Identify regressions and unresolved risks.
- Recommend approval or rejection.

## Shared Rules
- Agents must report structured results.
- Every action must be traceable in execution logs.
- Destructive actions require human approval.
- No automatic production deployment or pull request merging.
- Never expose credentials, tokens, or private data.

## Implemented Agent Capabilities

- **Orchestrator:** Validates tasks, manages workflow transitions,
  coordinates Developer and Reviewer, and records audit events.
- **Investigator:** Performs read-only repository inspection.
- **Developer:** Writes approved files inside the workspace and
  blocks protected secret files.
- **Tester:** Runs pytest and Ruff quality checks.
- **Reviewer:** Inspects changed files for protected files and
  possible hardcoded secrets. It does not approve or merge changes.

All agents must preserve human approval for code modifications.

