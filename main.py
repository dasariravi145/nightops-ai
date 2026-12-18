"""NIGHTOPS AI - initial orchestration entry point."""

from datetime import UTC, datetime


def get_status() -> dict:
    """Return the current NIGHTOPS AI system status."""
    return {
        "project": "NIGHTOPS AI",
        "status": "initializing",
        "agents": [
            "orchestrator",
            "investigator",
            "developer",
            "tester",
            "reviewer",
        ],
        "timestamp": datetime.now(UTC).isoformat(),
    }


if __name__ == "__main__":
    import json

    print(json.dumps(get_status(), indent=2))
