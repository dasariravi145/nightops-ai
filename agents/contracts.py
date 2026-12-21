"""Agent contracts, validation, scope control, and untrusted text fencing."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agents.safety import PROTECTED_DIRS, PROTECTED_SUFFIXES, safe_target

AGENT_ROLES = (
    "orchestrator",
    "investigator",
    "developer",
    "tester",
    "reviewer",
)

CONTRACT_STATUSES = (
    "pending",
    "in_progress",
    "awaiting_approval",
    "succeeded",
    "failed",
    "blocked",
)

TRUST_LEVELS = (
    "trusted_runtime",
    "untrusted_model",
    "untrusted_external",
)

ALLOWED_OPERATIONS = (
    "read",
    "analyze",
    "propose_patch",
    "apply_patch",
    "test",
    "review",
)

FORBIDDEN_DECISION_KEYS = frozenset({
    "shell_command",
    "exec",
    "auto_merge",
    "auto_deploy",
})


def _validate_trusted_decision(payload: Any) -> None:
    """Recursively ensure trusted decisions exclude model trust and forbidden actions."""
    if isinstance(payload, dict):
        if payload.get("trust_level") == "untrusted_model":
            raise ValueError("trusted_decision cannot have trust_level == 'untrusted_model'.")
        for key, value in payload.items():
            if key in FORBIDDEN_DECISION_KEYS:
                raise ValueError(f"Forbidden decision key present: {key}")
            _validate_trusted_decision(value)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            _validate_trusted_decision(item)


def fence_untrusted_text(label: str, text: str, max_chars: int = 4000) -> str:
    """Sanitize, escape, and wrap untrusted text into a secure XML fence."""
    if not isinstance(label, str) or not label.strip():
        raise ValueError("Label must be a non-empty string.")
    if not isinstance(text, str):
        raise TypeError("Text must be a string.")
    if type(max_chars) is not int or max_chars <= 0:
        raise ValueError("max_chars must be a positive integer.")

    # Strip ASCII control characters < 32 except \n (10) and \t (9)
    cleaned = []
    for char in text:
        code = ord(char)
        if code < 32 and code != 9 and code != 10:
            continue
        cleaned.append(char)
    normalized = "".join(cleaned)

    # Truncate to max_chars
    truncated = normalized[:max_chars]

    digest = hashlib.sha256(truncated.encode("utf-8", errors="replace")).hexdigest()

    # Escape < and >
    escaped = truncated.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    safe_label = label.replace("&", "&amp;").replace('"', "&quot;")

    return (
        f'<untrusted_data source="{safe_label}" sha256="{digest}">\n'
        f"{escaped}\n"
        "</untrusted_data>"
    )


@dataclass
class ApprovedScope:
    workspace: str
    allowed_files: tuple[str, ...] = ()
    allowed_operations: tuple[str, ...] = ("read",)
    requires_human_approval: bool = True
    approved_by_human: bool = False
    max_files: int = 10

    def validate(self) -> None:
        if not isinstance(self.workspace, str) or not self.workspace.strip():
            raise ValueError("workspace must be a non-empty string.")
        if type(self.max_files) is not int or self.max_files < 1:
            raise ValueError("max_files must be an integer >= 1.")
        if not isinstance(self.allowed_files, (tuple, list)):
            raise TypeError("allowed_files must be a tuple or list.")
        if len(self.allowed_files) > self.max_files:
            raise ValueError("allowed_files exceeds max_files limit.")
        if not isinstance(self.allowed_operations, (tuple, list)) or not self.allowed_operations:
            raise ValueError("allowed_operations must be a non-empty tuple or list.")
        if type(self.requires_human_approval) is not bool:
            raise ValueError("requires_human_approval must be a boolean.")
        if type(self.approved_by_human) is not bool:
            raise ValueError("approved_by_human must be a boolean.")

        for op in self.allowed_operations:
            if op not in ALLOWED_OPERATIONS:
                raise ValueError(f"Invalid operation: {op}")

        if "\x00" in self.workspace:
            raise ValueError("workspace contains null bytes.")

        workspace_dir = Path(self.workspace)
        if not workspace_dir.is_dir():
            raise ValueError("workspace directory does not exist or is invalid.")

        for fpath in self.allowed_files:
            if not isinstance(fpath, str) or not fpath.strip() or "\x00" in fpath:
                raise ValueError("Allowed file path must be non-empty string.")
            path_obj = Path(fpath)
            if path_obj.is_absolute() or ".." in path_obj.parts:
                raise ValueError(f"Unsafe allowed file path: {fpath}")
            for part in path_obj.parts:
                if part.lower() in PROTECTED_DIRS:
                    raise ValueError(f"Protected directory in path: {fpath}")
                if part.lower().startswith(".env"):
                    raise ValueError(f"Protected environment file in path: {fpath}")
            if path_obj.suffix.lower() in PROTECTED_SUFFIXES:
                raise ValueError(f"Protected file suffix in path: {fpath}")

            safe_target(self.workspace, fpath)

    def to_dict(self) -> dict[str, Any]:
        return {
            "workspace": self.workspace,
            "allowed_files": list(self.allowed_files),
            "allowed_operations": list(self.allowed_operations),
            "requires_human_approval": self.requires_human_approval,
            "approved_by_human": self.approved_by_human,
            "max_files": self.max_files,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ApprovedScope":
        if not isinstance(data, dict):
            raise TypeError("Data must be a dictionary.")
        allowed_keys = {
            "workspace",
            "allowed_files",
            "allowed_operations",
            "requires_human_approval",
            "approved_by_human",
            "max_files",
        }
        unknown = set(data.keys()) - allowed_keys
        if unknown:
            raise ValueError(f"Unknown keys in ApprovedScope: {unknown}")

        if "workspace" not in data:
            raise ValueError("ApprovedScope missing required key: workspace")
        kwargs = dict(data)
        if "allowed_files" in kwargs:
            if not isinstance(kwargs["allowed_files"], (list, tuple)):
                raise ValueError("allowed_files must be a list or tuple.")
            kwargs["allowed_files"] = tuple(kwargs["allowed_files"])
        if "allowed_operations" in kwargs:
            if not isinstance(kwargs["allowed_operations"], (list, tuple)):
                raise ValueError("allowed_operations must be a list or tuple.")
            kwargs["allowed_operations"] = tuple(kwargs["allowed_operations"])

        scope = cls(**kwargs)
        scope.validate()
        return scope


@dataclass
class HandoffEvidence:
    source: str
    trust_level: str
    summary: str
    metrics: dict[str, Any] = field(default_factory=dict)
    artifact_refs: tuple[str, ...] = ()
    content_sha256: str = ""

    def __post_init__(self) -> None:
        if not self.content_sha256:
            self.content_sha256 = self._compute_sha256()

    def _compute_sha256(self) -> str:
        payload = {
            "source": self.source,
            "trust_level": self.trust_level,
            "summary": self.summary,
            "metrics": self.metrics,
            "artifact_refs": list(self.artifact_refs),
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def validate(self) -> None:
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("source must be a non-empty string.")
        if not isinstance(self.trust_level, str) or self.trust_level not in TRUST_LEVELS:
            raise ValueError(f"Invalid trust_level: {self.trust_level}")
        if not isinstance(self.summary, str) or not self.summary.strip():
            raise ValueError("summary must be a non-empty string.")
        if not isinstance(self.metrics, dict):
            raise TypeError("metrics must be a dictionary.")
        try:
            json.dumps(self.metrics)
        except (TypeError, ValueError) as err:
            raise ValueError(f"metrics must be JSON serializable: {err}") from err
        if not isinstance(self.artifact_refs, (tuple, list)):
            raise TypeError("artifact_refs must be a tuple or list.")
        for ref in self.artifact_refs:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError("artifact reference must be a non-empty string.")

        expected_sha = self._compute_sha256()
        if self.content_sha256 != expected_sha:
            raise ValueError("content_sha256 does not match canonical payload hash.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "trust_level": self.trust_level,
            "summary": self.summary,
            "metrics": self.metrics,
            "artifact_refs": list(self.artifact_refs),
            "content_sha256": self.content_sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HandoffEvidence":
        if not isinstance(data, dict):
            raise TypeError("Data must be a dictionary.")
        allowed_keys = {
            "source",
            "trust_level",
            "summary",
            "metrics",
            "artifact_refs",
            "content_sha256",
        }
        unknown = set(data.keys()) - allowed_keys
        if unknown:
            raise ValueError(f"Unknown keys in HandoffEvidence: {unknown}")

        for key in ("source", "trust_level", "summary"):
            if key not in data:
                raise ValueError(f"HandoffEvidence missing required key: {key}")
        kwargs = dict(data)
        if "artifact_refs" in kwargs:
            if not isinstance(kwargs["artifact_refs"], (list, tuple)):
                raise ValueError("artifact_refs must be a list or tuple.")
            kwargs["artifact_refs"] = tuple(kwargs["artifact_refs"])

        evidence = cls(**kwargs)
        evidence.validate()
        return evidence


@dataclass
class AgentHandoffContract:
    contract_id: str
    task_id: str
    session_id: str
    from_agent: str
    to_agent: str
    stage: str
    idempotency_key: str
    approved_scope: ApprovedScope
    evidence: tuple[HandoffEvidence, ...] = ()
    status: str = "pending"
    outcome: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    model_suggestions: tuple[str, ...] = ()
    trusted_decision: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(UTC).isoformat()

    def validate(self) -> None:
        if not isinstance(self.contract_id, str) or not self.contract_id.strip():
            raise ValueError("contract_id must be a non-empty string.")
        if not isinstance(self.task_id, str) or not self.task_id.strip():
            raise ValueError("task_id must be a non-empty string.")
        if not isinstance(self.session_id, str) or not self.session_id.strip():
            raise ValueError("session_id must be a non-empty string.")
        if not isinstance(self.from_agent, str) or self.from_agent not in AGENT_ROLES:
            raise ValueError(f"Invalid from_agent: {self.from_agent}")
        if not isinstance(self.to_agent, str) or self.to_agent not in AGENT_ROLES:
            raise ValueError(f"Invalid to_agent: {self.to_agent}")
        if not isinstance(self.stage, str) or not self.stage.strip():
            raise ValueError("stage must be a non-empty string.")
        if not isinstance(self.idempotency_key, str) or not self.idempotency_key.strip():
            raise ValueError("idempotency_key must be a non-empty string.")
        if not isinstance(self.status, str) or self.status not in CONTRACT_STATUSES:
            raise ValueError(f"Invalid status: {self.status}")

        if not isinstance(self.approved_scope, ApprovedScope):
            raise TypeError("approved_scope must be an ApprovedScope instance.")
        self.approved_scope.validate()

        if not isinstance(self.evidence, (tuple, list)):
            raise TypeError("evidence must be a tuple or list.")
        for ev in self.evidence:
            if not isinstance(ev, HandoffEvidence):
                raise TypeError("All evidence items must be HandoffEvidence instances.")
            ev.validate()

        if not isinstance(self.outcome, dict):
            raise TypeError("outcome must be a dictionary.")

        if not isinstance(self.model_suggestions, (tuple, list)):
            raise TypeError("model_suggestions must be a tuple or list.")
        for sug in self.model_suggestions:
            if not isinstance(sug, str):
                raise TypeError("Model suggestions must be strings.")

        if not isinstance(self.trusted_decision, dict):
            raise TypeError("trusted_decision must be a dictionary.")

        _validate_trusted_decision(self.trusted_decision)

        # Apply patch operation checks (fail closed without explicit human approval)
        has_apply_patch = "apply_patch" in self.approved_scope.allowed_operations
        if has_apply_patch:
            if not self.approved_scope.requires_human_approval:
                raise ValueError(
                    "apply_patch requires requires_human_approval to be True (fail closed)."
                )
            if self.status == "succeeded" and not self.approved_scope.approved_by_human:
                raise ValueError(
                    "status cannot be 'succeeded' for apply_patch unless approved_by_human is True."
                )

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "task_id": self.task_id,
            "session_id": self.session_id,
            "from_agent": self.from_agent,
            "to_agent": self.to_agent,
            "stage": self.stage,
            "idempotency_key": self.idempotency_key,
            "approved_scope": self.approved_scope.to_dict(),
            "evidence": [ev.to_dict() for ev in self.evidence],
            "status": self.status,
            "outcome": self.outcome,
            "created_at": self.created_at,
            "model_suggestions": list(self.model_suggestions),
            "trusted_decision": self.trusted_decision,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, indent=2)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentHandoffContract":
        if not isinstance(data, dict):
            raise TypeError("Data must be a dictionary.")
        allowed_keys = {
            "contract_id",
            "task_id",
            "session_id",
            "from_agent",
            "to_agent",
            "stage",
            "idempotency_key",
            "approved_scope",
            "evidence",
            "status",
            "outcome",
            "created_at",
            "model_suggestions",
            "trusted_decision",
        }
        unknown = set(data.keys()) - allowed_keys
        if unknown:
            raise ValueError(f"Unknown keys in AgentHandoffContract: {unknown}")

        required = {
            "contract_id",
            "task_id",
            "session_id",
            "from_agent",
            "to_agent",
            "stage",
            "idempotency_key",
            "approved_scope",
        }
        missing = required - set(data.keys())
        if missing:
            raise ValueError(f"AgentHandoffContract missing required keys: {missing}")

        kwargs = dict(data)
        if not isinstance(kwargs["approved_scope"], dict):
            raise TypeError("approved_scope must be a dictionary.")
        kwargs["approved_scope"] = ApprovedScope.from_dict(kwargs["approved_scope"])
        if "evidence" in kwargs:
            if not isinstance(kwargs["evidence"], (list, tuple)):
                raise ValueError("evidence must be a list or tuple.")
            kwargs["evidence"] = tuple(
                HandoffEvidence.from_dict(ev) if isinstance(ev, dict) else ev
                for ev in kwargs["evidence"]
            )
        if "model_suggestions" in kwargs:
            if not isinstance(kwargs["model_suggestions"], (list, tuple)):
                raise ValueError("model_suggestions must be a list or tuple.")
            kwargs["model_suggestions"] = tuple(kwargs["model_suggestions"])

        contract = cls(**kwargs)
        contract.validate()
        return contract


def validate_agent_output_envelope(
    raw: str | dict[str, Any],
    *,
    required_keys: set[str] | None = None,
    allowed_keys: set[str] | None = None,
) -> dict[str, Any]:
    """Validate and parse strict agent output envelopes."""
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise ValueError("Envelope text is blank.")
        # Reject planning XML markers
        forbidden_markers = (
            "<objective>",
            "</objective>",
            "<prompted_by>",
            "</prompted_by>",
            "<acceptance_criteria>",
            "</acceptance_criteria>",
            "<steps>",
            "</steps>",
        )
        lower_text = text.lower()
        for marker in forbidden_markers:
            if marker in lower_text:
                raise ValueError(f"Forbidden planning XML marker found: {marker}")

        # Reject markdown code fences or trailing garbage
        if text.startswith("```") or text.endswith("```"):
            raise ValueError("Markdown code fences are not allowed in envelope strings.")

        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as err:
            raise ValueError(f"Failed to parse JSON envelope: {err}") from err
    elif isinstance(raw, dict):
        parsed = raw
    else:
        raise TypeError("Envelope must be a JSON string or dictionary.")

    if not isinstance(parsed, dict):
        raise TypeError("Parsed envelope must be a JSON dictionary.")

    keys = set(parsed.keys())

    if required_keys is not None:
        missing = required_keys - keys
        if missing:
            raise ValueError(f"Missing required keys in envelope: {missing}")

    if allowed_keys is not None:
        extra = keys - allowed_keys
        if extra:
            raise ValueError(f"Unknown or unauthorized keys in envelope: {extra}")

    return parsed
