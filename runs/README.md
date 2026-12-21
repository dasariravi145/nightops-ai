# NIGHTOPS AI Execution Evidence Bundles

This directory stores sanitized, hash-verified session evidence exported by `export_run_evidence.py`.

Expected structure for the final authorized six-hour run:

```text
runs/
  README.md
  final-run/
    execution-summary.md
    execution-log.jsonl
    morning-report.md
    recovery-evidence.json
    quality-summary.json
    evidence-manifest.json
```

`runs/final-run/` remains unpopulated until an authorized six-hour execution completes. Historical interrupted runs or bounded smoke tests must never be relabeled as completed six-hour runs.
