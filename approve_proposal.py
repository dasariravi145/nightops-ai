"""Explicit operator CLI for reviewing, approving, or rejecting change proposals."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agents.proposals import (
    ProposalLifecycleError,
    apply_human_decision,
    load_proposal_artifact,
    load_proposals_index,
)
from integrations.control import ROOT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Review, approve, or reject NIGHTOPS AI change proposals via bound operator CLI."
    )
    parser.add_argument("--list", action="store_true", help="List recorded proposals and statuses.")
    parser.add_argument("--show", default=None, help="Inspect full details of a proposal ID.")
    parser.add_argument("--proposal-id", default=None, help="Exact proposal ID to decide.")
    parser.add_argument(
        "--decision",
        choices=("approve", "reject"),
        default=None,
        help="Explicit operator decision.",
    )
    parser.add_argument("--actor", default="", help="Operator identifier for audit binding.")
    parser.add_argument("--repo-id", default=None, help="Optional expected repository ID binding check.")
    parser.add_argument("--reason", default="", help="Optional decision rationale.")
    parser.add_argument("--workspace", default=str(ROOT), help="Target repository workspace root.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    ws = Path(args.workspace).resolve()
    p_dir = ws / "logs" / "change-proposals"
    idx_file = ws / "logs" / "proposals-index.json"
    lk_path = ws / "logs" / "proposals.lock"

    if args.list:
        print(json.dumps(load_proposals_index(idx_file), indent=2, sort_keys=True))
        return 0

    if args.show:
        try:
            doc, _ = load_proposal_artifact(
                args.show,
                proposals_dir=p_dir,
                index_file=idx_file,
            )
            print(json.dumps(doc, indent=2, sort_keys=True))
            return 0
        except ProposalLifecycleError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
            return 1

    if not args.proposal_id or not args.decision:
        parser.error("--proposal-id and --decision are required unless using --list or --show.")

    try:
        result = apply_human_decision(
            proposal_id=args.proposal_id,
            decision=args.decision,
            actor=args.actor,
            expected_repo_id=args.repo_id,
            reason=args.reason,
            repo_root=ws,
            proposals_dir=p_dir,
            index_file=idx_file,
            lock_path=lk_path,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (ProposalLifecycleError, PermissionError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
