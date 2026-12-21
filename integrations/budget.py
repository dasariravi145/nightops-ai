"""Bound external AI requests and track tamper-evident unified session usage."""

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from agents.platform_compat import exclusive_file_lock
from integrations.control import checkpoint

LIMITS = {"omega": 12, "tirion": 12}
MODEL_REQUEST_LIMITS = {"omega": 60, "tirion": 48}
MODEL_STEPS_PER_EXTRA = 5
COUNTS = {"omega": 0, "tirion": 0}
BUDGET_FILE = Path(__file__).resolve().parent.parent / "logs/ai-budget.json"
_DEFAULT_LEDGER_FILE = Path(__file__).resolve().parent.parent / "logs/ai-budget-ledger.json"
LEDGER_FILE = _DEFAULT_LEDGER_FILE
MAX_HISTORY_ENTRIES = 200
WORKER_CONTEXT_ENV = "NIGHTSHIFT_WORKER_CONTEXT"
FORBIDDEN_BUDGET_ACTORS = frozenset({
    "model",
    "agent",
    "omega",
    "tirion",
    "llm",
    "subagent",
    "investigator",
    "developer",
    "tester",
    "reviewer",
    "orchestrator",
})


class BudgetExhausted(RuntimeError):
    """Configured AI request limit reached."""


class BudgetCorruptionError(ValueError):
    """Raised when persistent budget or ledger state is corrupted or tampered."""


def _ledger_lock_path() -> Path:
    # Single shared lock serializes base budget and ledger updates across processes.
    return BUDGET_FILE.with_suffix(".lock")


def _compute_ledger_sha256(ledger: dict[str, Any]) -> str:
    body = {k: v for k, v in ledger.items() if k != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _default_ledger() -> dict[str, Any]:
    ledger = {
        "schema_version": 2,
        "authorized_extra": {provider: 0 for provider in LIMITS},
        "model_requests": {provider: 0 for provider in LIMITS},
        "pending_reservations": [],
        "provider_degraded": {provider: False for provider in LIMITS},
        "quota_errors": [],
        "sessions": {},
        "history": [],
    }
    ledger["integrity_sha256"] = _compute_ledger_sha256(ledger)
    return ledger


def _active_ledger_file() -> Path:
    if LEDGER_FILE != _DEFAULT_LEDGER_FILE:
        return LEDGER_FILE
    return BUDGET_FILE.parent / "ai-budget-ledger.json"


def _load_ledger_unlocked(*, verify_integrity: bool = True) -> dict[str, Any]:
    ledger_path = _active_ledger_file()
    if not ledger_path.exists():
        return _default_ledger()
    try:
        data = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BudgetCorruptionError("Corrupted budget ledger JSON.") from exc

    if not isinstance(data, dict):
        raise BudgetCorruptionError("Invalid budget ledger root.")
    for required in ("schema_version", "authorized_extra", "model_requests", "provider_degraded"):
        if required not in data:
            raise BudgetCorruptionError(f"Budget ledger missing required field: {required}")
    if type(data.get("schema_version")) is not int or data["schema_version"] < 1:
        raise BudgetCorruptionError("Invalid budget ledger schema_version.")
    for map_key in ("authorized_extra", "model_requests"):
        mapping = data.get(map_key)
        if not isinstance(mapping, dict):
            raise BudgetCorruptionError(f"Invalid {map_key} mapping in budget ledger.")
        for prov in LIMITS:
            val = mapping.get(prov, 0)
            if type(val) is not int or val < 0:
                raise BudgetCorruptionError(f"Invalid non-negative integer for {map_key}.{prov}.")
    degraded_map = data.get("provider_degraded")
    if not isinstance(degraded_map, dict) or any(
        type(degraded_map.get(prov, False)) is not bool for prov in LIMITS
    ):
        raise BudgetCorruptionError("Invalid provider_degraded flags in budget ledger.")
    for list_key in ("pending_reservations", "quota_errors", "history"):
        if list_key in data and not isinstance(data[list_key], list):
            raise BudgetCorruptionError(f"Invalid {list_key} list in budget ledger.")
    if "sessions" in data and not isinstance(data["sessions"], dict):
        raise BudgetCorruptionError("Invalid sessions dictionary in budget ledger.")

    if verify_integrity:
        # Unkeyed SHA-256 detects corruption/non-atomic writes, not a local root adversary.
        stored_hash = data.get("integrity_sha256")
        expected_hash = _compute_ledger_sha256(data)
        if not isinstance(stored_hash, str) or stored_hash != expected_hash:
            raise BudgetCorruptionError("Budget ledger integrity checksum mismatch.")

    return data


def load_ledger() -> dict[str, Any]:
    """Load unified AI budget ledger safely with integrity verification."""
    return _load_ledger_unlocked(verify_integrity=True)


def _save_ledger_unlocked(ledger: dict[str, Any]) -> None:
    ledger["integrity_sha256"] = _compute_ledger_sha256(ledger)
    ledger_path = _active_ledger_file()
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = ledger_path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(ledger, handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(ledger_path)


def _allowed_total_for(provider: str, ledger: dict[str, Any]) -> int:
    extra = ledger.get("authorized_extra", {}).get(provider, 0)
    if type(extra) is not int or extra < 0:
        raise BudgetCorruptionError("Invalid authorized_extra value in ledger.")
    return LIMITS[provider] + extra


def load_budget():
    if not BUDGET_FILE.exists():
        return

    try:
        data = json.loads(BUDGET_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BudgetCorruptionError("Invalid budget state JSON.") from exc

    if not isinstance(data, dict) or set(data) != set(LIMITS):
        raise ValueError("Invalid budget state.")

    ledger = _load_ledger_unlocked(verify_integrity=True)
    for provider, count in data.items():
        allowed_total = _allowed_total_for(provider, ledger)
        if type(count) is not int or not 0 <= count <= allowed_total:
            raise ValueError("Invalid invocation count.")

    COUNTS.update(data)


def save_budget():
    BUDGET_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = BUDGET_FILE.with_suffix(".tmp")

    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(COUNTS, handle)
        handle.flush()
        os.fsync(handle.fileno())

    temporary.replace(BUDGET_FILE)


def _allowed_model_steps_for(provider: str, ledger: dict[str, Any]) -> int:
    extra = ledger.get("authorized_extra", {}).get(provider, 0)
    return MODEL_REQUEST_LIMITS[provider] + (extra * MODEL_STEPS_PER_EXTRA)


def _reserved_model_steps_for(provider: str, ledger: dict[str, Any]) -> int:
    """Count pending/interrupted reserved model steps plus settled actual model requests."""
    pending_or_interrupted = sum(
        int(item.get("requested_model_steps") or 1)
        for item in ledger.get("pending_reservations", [])
        if item.get("provider") == provider
        and item.get("status")
        in {"reserved_pending_settlement", "interrupted_conservatively_counted"}
        and type(item.get("requested_model_steps", 1)) is int
    )
    recorded_actual = int(ledger.get("model_requests", {}).get(provider, 0))
    return pending_or_interrupted + recorded_actual


def _record_reservation_in_ledger(
    ledger: dict[str, Any],
    *,
    provider: str,
    task_id: str,
    session_id: str,
    requested_model_steps: int,
    allowed_total: int,
) -> str:
    now = datetime.now(UTC).isoformat()
    reservation_id = uuid4().hex[:12]
    sess = ledger["sessions"].setdefault(
        session_id,
        {"invocations": {"omega": 0, "tirion": 0}, "model_requests": {"omega": 0, "tirion": 0}},
    )
    sess["invocations"][provider] = int(sess["invocations"].get(provider, 0)) + 1
    ledger.setdefault("pending_reservations", []).append(
        {
            "reservation_id": reservation_id,
            "timestamp": now,
            "provider": provider,
            "task_id": task_id,
            "session_id": session_id,
            "requested_model_steps": requested_model_steps,
            "status": "reserved_pending_settlement",
        }
    )
    ledger["pending_reservations"] = ledger["pending_reservations"][-50:]
    ledger["history"].append(
        {
            "timestamp": now,
            "provider": provider,
            "task_id": task_id,
            "session_id": session_id,
            "reservation_id": reservation_id,
            "event": "reserved",
            "requested_model_steps": requested_model_steps,
            "count_after": COUNTS[provider],
            "limit": allowed_total,
        }
    )
    ledger["history"] = ledger["history"][-MAX_HISTORY_ENTRIES:]
    return reservation_id


def reserve(provider):
    checkpoint()

    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")

    BUDGET_FILE.parent.mkdir(parents=True, exist_ok=True)
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        checkpoint()
        load_budget()
        ledger = _load_ledger_unlocked(verify_integrity=True)
        allowed_total = _allowed_total_for(provider, ledger)

        if COUNTS[provider] >= allowed_total:
            raise BudgetExhausted(f"{provider} request limit reached.")
        if _reserved_model_steps_for(provider, ledger) + 1 > _allowed_model_steps_for(
            provider, ledger
        ):
            raise BudgetExhausted(f"{provider} reserved model-request limit reached.")
        if ledger.get("provider_degraded", {}).get(provider):
            raise BudgetExhausted(f"{provider} degraded due to recorded provider quota error.")

        COUNTS[provider] += 1
        save_budget()
        _record_reservation_in_ledger(
            ledger,
            provider=provider,
            task_id="LEGACY",
            session_id="legacy",
            requested_model_steps=1,
            allowed_total=allowed_total,
        )
        _save_ledger_unlocked(ledger)


def remaining(provider):
    return LIMITS[provider] - COUNTS[provider]


def budget_status():
    return {
        provider: {
            "used": COUNTS[provider],
            "remaining": remaining(provider),
            "limit": LIMITS[provider],
        }
        for provider in LIMITS
    }


def effective_limit(provider: str) -> int:
    """Return base configured limit plus explicit operator-authorized additions."""
    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")
    ledger = load_ledger()
    return _allowed_total_for(provider, ledger)


def effective_remaining(provider: str) -> int:
    """Return remaining approved requests including explicit operator allocations."""
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        load_budget()
        ledger = load_ledger()
        return max(0, _allowed_total_for(provider, ledger) - COUNTS[provider])


def authorize_budget_allocation(
    provider: str,
    extra_requests: int,
    *,
    operator_note: str,
    authorized: bool = False,
    actor: str = "human_operator",
) -> dict[str, Any]:
    """Grant additive host-operator budget without resetting existing counters."""
    if os.environ.get(WORKER_CONTEXT_ENV) == "1":
        raise PermissionError("Budget authorization is forbidden inside worker subprocesses.")
    if type(authorized) is not bool or not authorized:
        raise PermissionError("Explicit operator authorization is required.")
    if not isinstance(actor, str) or not actor.strip():
        raise PermissionError("Valid operator actor identity is required.")
    normalized_actor = actor.strip().lower()
    if any(forbidden in normalized_actor for forbidden in FORBIDDEN_BUDGET_ACTORS):
        raise PermissionError("Model workers and agents cannot authorize budgets.")
    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")
    if type(extra_requests) is not int or extra_requests < 1 or extra_requests > 100:
        raise ValueError("extra_requests must be an integer between 1 and 100.")
    if not isinstance(operator_note, str) or not operator_note.strip():
        raise ValueError("operator_note is required.")

    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        load_budget()
        ledger = _load_ledger_unlocked(verify_integrity=True)
        ledger["authorized_extra"][provider] = (
            int(ledger["authorized_extra"].get(provider, 0)) + extra_requests
        )
        ledger["provider_degraded"][provider] = False
        ledger["history"].append(
            {
                "timestamp": datetime.now(UTC).isoformat(),
                "provider": provider,
                "actor": actor.strip()[:60],
                "event": "operator_allocation_authorized",
                "extra_requests": extra_requests,
                "note": operator_note.strip()[:200],
            }
        )
        ledger["history"] = ledger["history"][-MAX_HISTORY_ENTRIES:]
        _save_ledger_unlocked(ledger)
        return ledger


def reserve_unified(
    provider: str,
    *,
    task_id: str = "SYSTEM",
    session_id: str = "default",
    requested_model_steps: int = 1,
) -> dict[str, Any]:
    """Enforce persistent budget limits across Python and Omega/Tirion worker paths."""
    checkpoint()
    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")
    if type(requested_model_steps) is not int or requested_model_steps < 1:
        raise ValueError("requested_model_steps must be >= 1.")

    BUDGET_FILE.parent.mkdir(parents=True, exist_ok=True)
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        checkpoint()
        load_budget()
        ledger = _load_ledger_unlocked(verify_integrity=True)
        allowed_total = _allowed_total_for(provider, ledger)

        if COUNTS[provider] >= allowed_total:
            raise BudgetExhausted(f"{provider} request limit reached.")
        if _reserved_model_steps_for(provider, ledger) + requested_model_steps > (
            _allowed_model_steps_for(provider, ledger)
        ):
            raise BudgetExhausted(f"{provider} model-request budget exhausted.")
        if ledger.get("provider_degraded", {}).get(provider):
            raise BudgetExhausted(f"{provider} degraded due to recorded provider quota error.")

        COUNTS[provider] += 1
        save_budget()
        _record_reservation_in_ledger(
            ledger,
            provider=provider,
            task_id=task_id,
            session_id=session_id,
            requested_model_steps=requested_model_steps,
            allowed_total=allowed_total,
        )
        _save_ledger_unlocked(ledger)

    return unified_budget_status()


def record_usage_outcome(
    provider: str,
    *,
    task_id: str,
    session_id: str,
    actual_model_requests: int,
    outcome: str,
    quota_error: str | None = None,
    reservation_id: str | None = None,
) -> dict[str, Any]:
    """Record actual model-request usage once per reservation; never refund crashes."""
    if provider not in LIMITS:
        raise ValueError("Unknown AI provider.")
    if type(actual_model_requests) is not int or actual_model_requests < 0:
        raise ValueError("actual_model_requests must be >= 0.")

    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        ledger = _load_ledger_unlocked(verify_integrity=True)
        settled_match = None
        for pending in reversed(ledger.get("pending_reservations", [])):
            if reservation_id and pending.get("reservation_id") == reservation_id:
                if pending.get("status") != "reserved_pending_settlement":
                    raise ValueError(f"Reservation {reservation_id} already settled.")
                settled_match = pending
                break
            if (
                not reservation_id
                and pending.get("provider") == provider
                and pending.get("task_id") == task_id
                and pending.get("session_id") == session_id
                and pending.get("status") == "reserved_pending_settlement"
            ):
                settled_match = pending
                break

        if settled_match is not None:
            settled_match["status"] = f"settled:{outcome[:40]}"

        ledger["model_requests"][provider] = (
            int(ledger["model_requests"].get(provider, 0)) + actual_model_requests
        )
        sess = ledger["sessions"].setdefault(
            session_id,
            {"invocations": {"omega": 0, "tirion": 0}, "model_requests": {"omega": 0, "tirion": 0}},
        )
        sess["model_requests"][provider] = (
            int(sess["model_requests"].get(provider, 0)) + actual_model_requests
        )

        now = datetime.now(UTC).isoformat()
        if quota_error:
            ledger["provider_degraded"][provider] = True
            ledger["quota_errors"].append(
                {
                    "timestamp": now,
                    "provider": provider,
                    "task_id": task_id,
                    "category": quota_error[:100],
                }
            )
            ledger["quota_errors"] = ledger["quota_errors"][-50:]
        ledger["history"].append(
            {
                "timestamp": now,
                "provider": provider,
                "task_id": task_id,
                "session_id": session_id,
                "event": "usage_recorded",
                "actual_model_requests": actual_model_requests,
                "outcome": outcome[:80],
            }
        )
        ledger["history"] = ledger["history"][-MAX_HISTORY_ENTRIES:]
        _save_ledger_unlocked(ledger)
    return unified_budget_status()


def reconcile_interrupted_reservations() -> list[dict[str, Any]]:
    """Mark unsettled reservations as conservatively accounted after an unexpected crash."""
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        if not _active_ledger_file().exists():
            return []
        ledger = _load_ledger_unlocked(verify_integrity=True)
        reconciled: list[dict[str, Any]] = []
        for entry in ledger.get("pending_reservations", []):
            if entry.get("status") == "reserved_pending_settlement":
                entry["status"] = "interrupted_conservatively_counted"
                reconciled.append(dict(entry))
        if reconciled:
            ledger["history"].append(
                {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event": "interrupted_reservations_reconciled",
                    "count": len(reconciled),
                }
            )
            _save_ledger_unlocked(ledger)
        return reconciled


def operating_mode() -> dict[str, Any]:
    """Report full_ai vs degraded_deterministic based on budget and quota health."""
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        load_budget()
        ledger = _load_ledger_unlocked(verify_integrity=True)
        omega_avail = (
            _allowed_total_for("omega", ledger) - COUNTS["omega"] > 0
            and not ledger["provider_degraded"]["omega"]
        )
        tirion_avail = (
            _allowed_total_for("tirion", ledger) - COUNTS["tirion"] > 0
            and not ledger["provider_degraded"]["tirion"]
        )
    return {
        "mode": "full_ai" if (omega_avail and tirion_avail) else "degraded_deterministic",
        "omega_available": omega_avail,
        "tirion_available": tirion_avail,
        "deterministic_checks_available": True,
    }


def unified_budget_status() -> dict[str, Any]:
    """Return combined invocation, model-request, and allocation snapshot."""
    with exclusive_file_lock(_ledger_lock_path(), blocking=True):
        load_budget()
        ledger = _load_ledger_unlocked(verify_integrity=True)
        providers_view = {
            provider: {
                "used": COUNTS[provider],
                "base_limit": LIMITS[provider],
                "authorized_extra": int(ledger["authorized_extra"].get(provider, 0)),
                "effective_limit": _allowed_total_for(provider, ledger),
                "remaining": max(0, _allowed_total_for(provider, ledger) - COUNTS[provider]),
                "model_requests": int(ledger["model_requests"].get(provider, 0)),
                "reserved_model_steps": _reserved_model_steps_for(provider, ledger),
                "model_request_limit": _allowed_model_steps_for(provider, ledger),
                "provider_degraded": bool(ledger["provider_degraded"].get(provider, False)),
            }
            for provider in LIMITS
        }
        pending_count = sum(
            1
            for item in ledger.get("pending_reservations", [])
            if item.get("status") == "reserved_pending_settlement"
        )
    mode = (
        "full_ai"
        if (
            providers_view["omega"]["remaining"] > 0
            and not providers_view["omega"]["provider_degraded"]
            and providers_view["tirion"]["remaining"] > 0
            and not providers_view["tirion"]["provider_degraded"]
        )
        else "degraded_deterministic"
    )
    return {
        "providers": providers_view,
        "operating_mode": mode,
        "sessions_count": len(ledger["sessions"]),
        "unsettled_reservations": pending_count,
    }


load_budget()
