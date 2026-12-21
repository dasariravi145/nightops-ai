"""Engineering task classification and prioritization engine."""

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agents.contracts import ApprovedScope, fence_untrusted_text
from agents.safety import safe_target

RISK_LEVELS = ("low", "medium", "high", "blocked")
TASK_CATEGORIES = (
    "lint_defect",
    "code_quality",
    "regression_test",
    "documentation",
    "maintainability",
    "restricted",
)
SECURITY_SENSITIVE_PATHS = frozenset({
    "agents/safety.py",
    "agents/reviewer.py",
    "agents/contracts.py",
    "agents/journal.py",
    "agents/manifest.py",
    "agents/workflow_state.py",
    "agents/issue_prioritizer.py",
    "agents/change_validator.py",
    "agents/quality_pipeline.py",
    "integrations/budget.py",
    "integrations/control.py",
    "integrations/tirion_worker.py",
})
QUALITY_GATE_CONFIG_PATHS = frozenset({
    "sonar-project.properties",
    "pyproject.toml",
})
BLOCKED_PATH_PREFIXES = (".github/", "migrations/", "alembic/", "infra/", "terraform/")
BLOCKED_FILENAMES = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
})
HIGH_RISK_KEYWORDS = (
    "auth",
    "oauth",
    "login",
    "token",
    "permission",
    "rbac",
    "jwt",
    "session",
    "secret",
    "password",
    "credential",
    "api_key",
    "rmtree",
    "unlink",
    "drop table",
    "alter table",
    "publish",
    "git push",
    "skip test",
    "remove assert",
    "delete assert",
    "disable rule",
)


@dataclass
class RiskClassification:
    risk_level: str
    category: str
    requires_human_approval: bool
    auto_selectable: bool
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_level": self.risk_level,
            "category": self.category,
            "requires_human_approval": self.requires_human_approval,
            "auto_selectable": self.auto_selectable,
            "reasons": list(self.reasons),
        }


@dataclass
class EngineeringTaskProposal:
    task_id: str
    title: str
    risk: RiskClassification
    issue_ids: tuple[str, ...]
    allowed_files: tuple[str, ...]
    description_fenced: str
    max_files: int
    priority_score: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.title,
            "risk": self.risk.to_dict(),
            "issue_ids": list(self.issue_ids),
            "allowed_files": list(self.allowed_files),
            "description_fenced": self.description_fenced,
            "max_files": self.max_files,
            "priority_score": self.priority_score,
        }

    def to_approved_scope(self, workspace: str) -> ApprovedScope:
        return ApprovedScope(
            workspace=workspace,
            allowed_files=self.allowed_files,
            allowed_operations=("read", "propose_patch"),
            requires_human_approval=True,
            approved_by_human=False,
            max_files=self.max_files,
        )


def _canonical_rel_path(workspace: str, file_path: str) -> str:
    root = Path(workspace).resolve()
    resolved = safe_target(workspace, file_path).resolve()
    return resolved.relative_to(root).as_posix()


def classify_issue(issue: dict[str, Any], workspace: str) -> RiskClassification:
    if not isinstance(issue, dict):
        return RiskClassification(
            risk_level="blocked",
            category="restricted",
            requires_human_approval=True,
            auto_selectable=False,
            reasons=("Invalid issue payload structure.",),
        )

    file_path = str(issue.get("file_path") or "").strip().replace("\\", "/")
    message = str(issue.get("message") or issue.get("description") or "").lower()
    rule = str(issue.get("rule") or "").lower()
    category_raw = str(issue.get("category") or "").upper()
    severity_raw = str(issue.get("severity") or "").upper()
    impacts = issue.get("impacts") if isinstance(issue.get("impacts"), list) else []

    reasons: list[str] = []
    blocked = False
    norm_path = ""

    # 1. Path safety validation using canonical relative path to prevent ./ bypasses
    if file_path:
        try:
            norm_path = _canonical_rel_path(workspace, file_path)
        except (ValueError, PermissionError) as exc:
            return RiskClassification(
                risk_level="blocked",
                category="restricted",
                requires_human_approval=True,
                auto_selectable=False,
                reasons=(f"Unsafe or protected file path: {exc}",),
            )

        if norm_path in SECURITY_SENSITIVE_PATHS:
            blocked = True
            reasons.append(f"Security sensitive path: {norm_path}")
        if norm_path in QUALITY_GATE_CONFIG_PATHS:
            blocked = True
            reasons.append(f"Quality gate config path: {norm_path}")
        for prefix in BLOCKED_PATH_PREFIXES:
            if norm_path.startswith(prefix) or f"/{prefix}" in f"/{norm_path}":
                blocked = True
                reasons.append(f"Blocked path prefix match: {prefix}")
        fname = Path(norm_path).name.lower()
        if fname in BLOCKED_FILENAMES:
            blocked = True
            reasons.append(f"Blocked filename: {fname}")
        if fname.startswith("requirements"):
            blocked = True
            reasons.append("Requirements file modification blocked.")
        if norm_path.endswith(".tf"):
            blocked = True
            reasons.append("Terraform configuration file blocked.")

    # 2. Keyword, impact & severity/category checks
    combined_text = f"{message} {rule}"
    for kw in HIGH_RISK_KEYWORDS:
        if kw in combined_text:
            blocked = True
            reasons.append(f"High risk keyword matched: '{kw}'")

    impact_blocked = any(
        isinstance(imp, dict)
        and (
            str(imp.get("softwareQuality") or "").upper() == "SECURITY"
            or str(imp.get("severity") or "").upper() in ("BLOCKER", "CRITICAL", "HIGH")
        )
        for imp in impacts
    )
    if (
        category_raw in ("VULNERABILITY", "SECURITY_HOTSPOT", "SECURITY")
        or severity_raw in ("BLOCKER", "CRITICAL")
        or impact_blocked
    ):
        blocked = True
        reasons.append(
            f"Critical security category ({category_raw}) or severity ({severity_raw})."
        )

    if blocked:
        return RiskClassification(
            risk_level="blocked",
            category="restricted",
            requires_human_approval=True,
            auto_selectable=False,
            reasons=tuple(reasons) or ("Blocked by security policies.",),
        )

    # 3. Determine category and risk level for safe issues
    task_category = "maintainability"
    if any(
        marker in combined_text
        for marker in ("lint", "syntax", "style", "flake8", "ruff")
    ):
        task_category = "lint_defect"
    elif "test" in norm_path or "test" in rule or "test" in message:
        task_category = "regression_test"
    elif norm_path.endswith(".md") or "doc" in rule or "documentation" in message:
        task_category = "documentation"
    elif category_raw in ("BUG", "CODE_SMELL") or "smell" in message or "defect" in message:
        task_category = "code_quality"

    risk_level = "low"
    if severity_raw in ("MAJOR", "HIGH") or "major" in message:
        risk_level = "medium"

    if not reasons:
        reasons = [f"Classified as {task_category} with {risk_level} risk."]

    return RiskClassification(
        risk_level=risk_level,
        category=task_category,
        requires_human_approval=True,
        auto_selectable=True,
        reasons=tuple(reasons),
    )


def select_engineering_tasks(
    issues: list[dict[str, Any]],
    workspace: str,
    *,
    max_tasks: int = 3,
    max_files_per_task: int = 1,
) -> list[EngineeringTaskProposal]:
    if not issues or max_tasks < 1 or max_files_per_task < 1:
        return []

    proposals_map: dict[str, dict[str, Any]] = {}

    for issue in issues:
        if not isinstance(issue, dict):
            continue
        classification = classify_issue(issue, workspace)
        if not classification.auto_selectable:
            continue

        raw_path = str(issue.get("file_path") or "").strip().replace("\\", "/")
        if not raw_path:
            continue
        file_path = _canonical_rel_path(workspace, raw_path)

        issue_id = str(
            issue.get("key") or issue.get("id") or issue.get("issue_id") or "ISSUE-UNKNOWN"
        )
        message = str(
            issue.get("message") or issue.get("description") or "Engineering issue detected."
        )

        if file_path not in proposals_map:
            proposals_map[file_path] = {
                "issue_ids": [],
                "messages": [],
                "risk": classification,
                "category": classification.category,
            }

        entry = proposals_map[file_path]
        if issue_id not in entry["issue_ids"]:
            entry["issue_ids"].append(issue_id)
        entry["messages"].append(message)

    proposals: list[EngineeringTaskProposal] = []

    for file_path, data in proposals_map.items():
        sorted_issue_ids = tuple(sorted(data["issue_ids"]))
        raw_seed = "".join(sorted_issue_ids) + file_path
        hasher = hashlib.sha256(raw_seed.encode("utf-8"))
        task_id = f"FIX-{hasher.hexdigest()[:8].upper()}"

        combined_desc = " ".join(data["messages"])
        fenced_desc = fence_untrusted_text(
            f"issue_description_{task_id}",
            combined_desc,
            max_chars=1500,
        )

        title = f"Fix {data['category']} in {file_path}"
        risk = data["risk"]

        # Priority scoring: lint=50, quality=40, test=30, docs=20, maintainability=10
        cat_scores = {
            "lint_defect": 50,
            "code_quality": 40,
            "regression_test": 30,
            "documentation": 20,
            "maintainability": 10,
        }
        base_score = cat_scores.get(data["category"], 10)
        risk_bonus = 10 if risk.risk_level == "medium" else 5
        priority_score = base_score + risk_bonus + min(len(sorted_issue_ids), 10)

        allowed_files = (file_path,)[:max_files_per_task]

        proposals.append(
            EngineeringTaskProposal(
                task_id=task_id,
                title=title,
                risk=risk,
                issue_ids=sorted_issue_ids,
                allowed_files=allowed_files,
                description_fenced=fenced_desc,
                max_files=max_files_per_task,
                priority_score=priority_score,
            )
        )

    proposals.sort(key=lambda p: (-p.priority_score, p.task_id))
    return proposals[:max_tasks]


def summarize_blocked_issues(
    issues: list[dict[str, Any]],
    workspace: str,
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    if not issues:
        return summaries

    for issue in issues:
        if not isinstance(issue, dict):
            continue
        classification = classify_issue(issue, workspace)
        if not classification.auto_selectable or classification.risk_level == "blocked":
            issue_id = str(
                issue.get("key") or issue.get("id") or issue.get("issue_id") or "UNKNOWN"
            )
            file_path = str(issue.get("file_path") or "").strip().replace("\\", "/")
            summaries.append({
                "issue_id": issue_id,
                "file_path": file_path,
                "risk_level": classification.risk_level,
                "category": classification.category,
                "reasons": list(classification.reasons),
                "rule": str(issue.get("rule") or ""),
                "severity": str(issue.get("severity") or ""),
            })
    return summaries
