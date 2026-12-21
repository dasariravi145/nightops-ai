"""CLI entrypoint for secure local repository onboarding and inspection."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agents.repo_onboarding import (
    RepositoryOnboardingError,
    load_repositories,
    onboard_repository,
)
from integrations.control import ROOT


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Onboard and inspect an authorized local Git repository for NIGHTOPS AI."
    )
    parser.add_argument(
        "--path",
        default=str(ROOT),
        help="Canonical local repository directory to onboard (defaults to workspace root).",
    )
    parser.add_argument("--repo-id", default=None, help="Stable slug identifier for the repository.")
    parser.add_argument("--name", default=None, help="Human-readable repository display name.")
    parser.add_argument(
        "--list",
        action="store_true",
        help="List currently onboarded repositories without modifying state.",
    )
    parser.add_argument(
        "--allow-non-git",
        action="store_true",
        help="Allow read-only onboarding when .git metadata is unavailable (e.g. exported snapshot).",
    )
    parser.add_argument("--json", action="store_true", help="Print structured JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        registry = load_repositories()
        print(json.dumps(registry, indent=2, sort_keys=True))
        return 0

    try:
        profile = onboard_repository(
            Path(args.path),
            repo_id=args.repo_id,
            name=args.name,
            require_git=not args.allow_non_git,
        )
    except (RepositoryOnboardingError, TypeError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)}), file=sys.stderr)
        return 1

    payload = profile.to_dict()
    if args.json:
        print(json.dumps({"ok": True, "repository": payload}, indent=2, sort_keys=True))
    else:
        print(
            f"Onboarded repository '{payload['repo_id']}' at {payload['canonical_path']} "
            f"(adapter={payload['adapter']}, branch={payload['git'].get('branch')}, "
            f"test_framework={payload['test_framework']})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
