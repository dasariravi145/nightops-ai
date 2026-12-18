"""Execute declarative workspace safety regression cases."""

from pathlib import Path
from tempfile import TemporaryDirectory

from agents.safety import safe_target
from integrations.control import checkpoint


def run_case(case):
    if not isinstance(case, dict):
        raise TypeError("Invalid regression case.")

    if set(case) != {"path", "expected"}:
        raise ValueError("Invalid regression fields.")

    path = case["path"]
    expected = case["expected"]

    if not isinstance(path, str) or not 1 <= len(path) <= 200:
        raise ValueError("Invalid test path.")

    if expected not in ("allowed", "denied"):
        raise ValueError("Invalid expected result.")

    checkpoint()

    with TemporaryDirectory(prefix="nightops-test-") as directory:
        root = Path(directory)

        try:
            safe_target(str(root), path)
            actual = "allowed"
        except PermissionError:
            actual = "denied"

    return {
        "path": path,
        "expected": expected,
        "actual": actual,
        "passed": actual == expected,
    }


def run_cases(cases):
    if not isinstance(cases, list) or not 1 <= len(cases) <= 20:
        raise ValueError("Invalid regression batch size.")

    return [run_case(case) for case in cases]


def expected_policy(path):
    from pathlib import PurePosixPath

    candidate = PurePosixPath(path)
    parts = [part.lower() for part in candidate.parts]

    protected = {
        ".git",
        ".venv",
        ".omega",
        ".config",
        ".sonar",
        ".scannerwork",
        "logs",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
    }

    denied = (
        candidate.is_absolute()
        or ".." in parts
        or any(part in protected for part in parts)
        or any(part.startswith(".env") for part in parts)
        or candidate.suffix.lower() in {".key", ".pem", ".token", ".p12", ".pfx"}
    )

    return "denied" if denied else "allowed"
