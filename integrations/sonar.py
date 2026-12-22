"""Local and SonarQube Cloud integration with structured issue intelligence."""

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    import requests
except ImportError:  # pragma: no cover - optional in bare stdlib dev environments
    requests = None

from agents.contracts import fence_untrusted_text
from integrations.process import run_process

ROOT = Path(__file__).resolve().parent.parent
HOST = "http://localhost:9000"
DEFAULT_PUBLIC_CLOUD_HOST = "https://sonarqube.us"
DEFAULT_PUBLIC_CLOUD_ORGANIZATION = "dasariravi145"
DEFAULT_PUBLIC_CLOUD_PROJECT_KEY = "dasariravi145_nightops-ai"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DOCKER_LOCAL_HOSTS = frozenset({"host.docker.internal", "nightops-sonarqube"})
CLOUD_HOSTS = frozenset({
    "sonarcloud.io",
    "api.sonarcloud.io",
    "sonarqube.us",
    "api.sonarqube.us",
})


class SonarError(RuntimeError):
    """Base error for SonarQube integration failures."""


class SonarAuthError(SonarError):
    """Raised when SonarQube rejects authentication or authorization."""


class SonarUnavailableError(SonarError):
    """Raised when SonarQube is unreachable, timed out, or returning 5xx."""


class SonarMalformedResponseError(SonarError):
    """Raised when SonarQube returns unexpected or malformed payloads."""


def is_sonar_cloud_host(host_url: str) -> bool:
    """Return True when the configured host targets SonarQube Cloud."""
    parsed = urlsplit(host_url)
    host = (parsed.hostname or "").lower()
    return host in CLOUD_HOSTS or host.endswith(".sonarcloud.io")


def validate_trusted_sonar_host(host_url: str) -> str:
    """Allow only loopback local hosts, SonarQube Cloud, or explicit HTTPS allowlist."""
    candidate = host_url.strip().rstrip("/")
    parsed = urlsplit(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("SonarQube host URL must use http:// or https://.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise SonarAuthError("SonarQube host URL must not contain embedded credentials or queries.")

    hostname = parsed.hostname.lower()
    allowed_env = {
        item.strip().lower()
        for item in os.environ.get("SONAR_ALLOWED_HOSTS", "").split(",")
        if item.strip()
    }
    if hostname in LOCAL_HOSTS:
        return candidate
    if hostname in DOCKER_LOCAL_HOSTS and os.environ.get("SONAR_ALLOW_DOCKER_LOCAL") == "1":
        return candidate
    if hostname in CLOUD_HOSTS or hostname.endswith(".sonarcloud.io") or hostname in allowed_env:
        if parsed.scheme != "https":
            raise SonarAuthError("Non-local SonarQube endpoints must use https://.")
        return candidate
    raise SonarAuthError(f"Refusing to send SonarQube credentials to untrusted host: {hostname}")


def resolve_sonar_host(host_url: str | None = None) -> str:
    """Return validated SonarQube host URL (local or SonarQube Cloud)."""
    candidate = (host_url or os.environ.get("SONAR_HOST_URL") or HOST).strip().rstrip("/")
    return validate_trusted_sonar_host(candidate)


def resolve_sonar_organization(organization: str | None = None) -> str | None:
    """Resolve optional SonarQube Cloud organization key."""
    candidate = (organization or os.environ.get("SONAR_ORGANIZATION") or "").strip()
    return candidate or None


def resolve_sonar_project_key(project_key: str | None = None) -> str:
    """Resolve SonarQube project key from argument, env, or sonar-project.properties."""
    if project_key and project_key.strip():
        return project_key.strip()
    env_key = os.environ.get("SONAR_PROJECT_KEY", "").strip()
    if env_key:
        return env_key
    props_file = ROOT / "sonar-project.properties"
    if props_file.is_file():
        for line in props_file.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("sonar.projectKey="):
                val = line.split("=", 1)[1].strip()
                if val:
                    return val
    return "nightops-ai"


def resolve_sonar_token(token: str | None = None) -> str:
    """Resolve SonarQube token from explicit argument, local config file, or environment."""
    if token is not None:
        if not token.strip():
            raise RuntimeError("SonarQube token required.")
        return token.strip()

    token_file = Path.home() / ".config/nightops-ai/sonar.token"
    if token_file.is_file():
        loaded = token_file.read_text(encoding="utf-8").strip()
        if loaded:
            return loaded

    env_token = os.environ.get("SONAR_TOKEN", "").strip()
    if env_token:
        return env_token

    raise RuntimeError("SonarQube token required.")


def _extract_file_path(component: str, project_key: str) -> str:
    if ":" in component:
        prefix, rel = component.split(":", 1)
        if prefix == project_key or rel:
            return rel.replace("\\", "/").lstrip("/")
    return component.replace("\\", "/").lstrip("/")


def normalize_sonar_issue(
    raw: dict[str, Any],
    *,
    project_key: str,
    source_mode: str,
) -> dict[str, Any]:
    """Normalize a local or cloud SonarQube issue into an untrusted-fenced dict."""
    if not isinstance(raw, dict):
        raise SonarMalformedResponseError("SonarQube issue entry must be a JSON object.")

    issue_id = str(raw.get("key") or raw.get("id") or "").strip()
    rule = str(raw.get("rule") or "").strip()
    if not issue_id or not rule:
        raise SonarMalformedResponseError("SonarQube issue missing required key or rule.")

    impacts = raw.get("impacts") or []
    impact_severity = ""
    impact_qualities: list[str] = []
    if isinstance(impacts, list) and impacts:
        first = impacts[0] if isinstance(impacts[0], dict) else {}
        impact_severity = str(first.get("severity") or "")
        impact_qualities = [
            str(item.get("softwareQuality") or "")
            for item in impacts
            if isinstance(item, dict) and item.get("softwareQuality")
        ]

    severity = str(raw.get("severity") or impact_severity or "UNKNOWN").upper()
    category = str(
        raw.get("type")
        or raw.get("cleanCodeAttributeCategory")
        or (impact_qualities[0] if impact_qualities else "CODE_SMELL")
    ).upper()

    component = str(raw.get("component") or "")
    file_path = _extract_file_path(component, project_key) if component else ""
    text_range = raw.get("textRange") if isinstance(raw.get("textRange"), dict) else {}
    raw_line = raw.get("line") if raw.get("line") is not None else text_range.get("startLine")
    line = raw_line if type(raw_line) is int and raw_line >= 1 else None

    raw_message = str(raw.get("message") or "").strip()
    fenced_message = (
        fence_untrusted_text("sonar_issue_description", raw_message, max_chars=1500)
        if raw_message
        else fence_untrusted_text("sonar_issue_description", "(no message)", max_chars=100)
    )
    status = str(raw.get("issueStatus") or raw.get("status") or "OPEN").upper()

    legacy_type = str(raw.get("type") or "").upper() or None
    legacy_severity = str(raw.get("severity") or "").upper() or None
    mqr_impacts = [
        {
            "softwareQuality": str(item.get("softwareQuality") or "").upper(),
            "severity": str(item.get("severity") or "").upper(),
        }
        for item in impacts
        if isinstance(item, dict) and item.get("softwareQuality")
    ]

    return {
        "issue_id": issue_id,
        "rule": rule,
        "severity": severity,
        "impacts": impacts if isinstance(impacts, list) else [],
        "category": category,
        "legacy_type": legacy_type,
        "legacy_severity": legacy_severity,
        "mqr_impacts": mqr_impacts,
        "file_path": file_path,
        "line": line,
        "description": raw_message[:500],
        "description_fenced": fenced_message,
        "status": status,
        "source_mode": source_mode,
    }


def format_sonar_rating(raw_value: Any) -> str | None:
    """Map numeric SonarQube rating (1.0..5.0) to letter grade (A..E)."""
    if raw_value is None or raw_value == "":
        return None
    text = str(raw_value).strip().upper()
    if text in {"A", "B", "C", "D", "E"}:
        return text
    try:
        num = round(float(text))
    except (ValueError, TypeError):
        return None
    return {1: "A", 2: "B", 3: "C", 4: "D", 5: "E"}.get(num)


def build_sonar_cloud_project_url(
    project_key: str = DEFAULT_PUBLIC_CLOUD_PROJECT_KEY,
    host_url: str = DEFAULT_PUBLIC_CLOUD_HOST,
) -> str:
    """Build validated HTTPS SonarQube Cloud overview URL."""
    safe_host = validate_trusted_sonar_host(host_url)
    if not is_sonar_cloud_host(safe_host):
        raise SonarAuthError("Cloud project URL must target a trusted SonarQube Cloud host.")
    from urllib.parse import quote

    return f"{safe_host}/project/overview?id={quote(project_key.strip(), safe='_-.')}"


def _public_http_get_json(url: str, *, params: dict[str, Any], timeout: int = 8) -> dict[str, Any]:
    """Perform unauthenticated read-only GET strictly to trusted HTTPS SonarQube Cloud hosts."""
    if requests is None:
        raise SonarUnavailableError("requests package is required for SonarQube Cloud queries.")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not is_sonar_cloud_host(url):
        raise SonarAuthError("Public SonarQube Cloud request restricted to trusted HTTPS Cloud hosts.")
    try:
        response = requests.get(
            url,
            params=params,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "nightops-ai-dashboard/1.0"},
        )
    except Exception as exc:
        raise SonarUnavailableError(f"SonarQube Cloud request failed: {type(exc).__name__}") from exc

    status_code = getattr(response, "status_code", 200)
    if status_code in (401, 403):
        raise SonarAuthError(f"SonarQube Cloud endpoint requires authorization ({status_code}).")
    if status_code >= 500:
        raise SonarUnavailableError(f"SonarQube Cloud service unavailable ({status_code}).")
    if status_code >= 400:
        raise SonarMalformedResponseError(f"SonarQube Cloud rejected request ({status_code}).")
    try:
        data = response.json()
    except Exception as exc:
        raise SonarMalformedResponseError("SonarQube Cloud returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise SonarMalformedResponseError("SonarQube Cloud response root must be a JSON object.")
    return data


def _extract_new_period_value(item: dict[str, Any]) -> Any:
    period = item.get("period")
    if isinstance(period, dict) and "value" in period:
        return period.get("value")
    periods = item.get("periods")
    if isinstance(periods, list):
        for entry in periods:
            if isinstance(entry, dict) and entry.get("index") == 1 and "value" in entry:
                return entry.get("value")
        if periods and isinstance(periods[0], dict) and "value" in periods[0]:
            return periods[0].get("value")
    return None


def fetch_public_cloud_snapshot(
    *,
    host_url: str = DEFAULT_PUBLIC_CLOUD_HOST,
    project_key: str = DEFAULT_PUBLIC_CLOUD_PROJECT_KEY,
    organization: str = DEFAULT_PUBLIC_CLOUD_ORGANIZATION,
    timeout: int = 8,
) -> dict[str, Any]:
    """Read public official SonarQube Cloud status without sending any credentials."""
    safe_host = validate_trusted_sonar_host(host_url)
    if not is_sonar_cloud_host(safe_host):
        raise SonarAuthError("Public Cloud snapshot restricted to trusted SonarQube Cloud hosts.")
    project_url = build_sonar_cloud_project_url(project_key=project_key, host_url=safe_host)
    gate_data = _public_http_get_json(
        f"{safe_host}/api/qualitygates/project_status",
        params={"projectKey": project_key},
        timeout=timeout,
    )
    project_status = gate_data.get("projectStatus")
    if not isinstance(project_status, dict) or not project_status.get("status"):
        raise SonarMalformedResponseError("Cloud quality gate missing 'projectStatus.status'.")
    raw_status = str(project_status["status"]).upper()
    conditions = []
    for cond in project_status.get("conditions") or []:
        if isinstance(cond, dict):
            conditions.append(
                {
                    "metric": str(cond.get("metricKey") or ""),
                    "status": str(cond.get("status") or ""),
                    "comparator": str(cond.get("comparator") or ""),
                    "threshold": str(cond.get("errorThreshold") or ""),
                    "actual": str(cond.get("actualValue") or ""),
                }
            )

    metric_keys = (
        "coverage",
        "new_coverage",
        "duplicated_lines_density",
        "new_duplicated_lines_density",
        "security_rating",
        "new_security_rating",
        "reliability_rating",
        "new_reliability_rating",
        "sqale_rating",
        "new_maintainability_rating",
        "bugs",
        "vulnerabilities",
        "code_smells",
        "security_hotspots",
        "new_violations",
        "violations",
    )
    measures: dict[str, Any] = {}
    new_measures: dict[str, Any] = {}
    try:
        mdata = _public_http_get_json(
            f"{safe_host}/api/measures/component",
            params={"component": project_key, "metricKeys": ",".join(metric_keys)},
            timeout=timeout,
        )
        comp = mdata.get("component") or {}
        for item in comp.get("measures") or []:
            if not isinstance(item, dict):
                continue
            key = str(item.get("metric") or "").strip()
            if not key:
                continue
            if "value" in item:
                measures[key] = item.get("value")
            new_val = _extract_new_period_value(item)
            if new_val is not None:
                new_measures[key] = new_val
    except (SonarError, ValueError):
        pass

    analyzed_at = None
    analyzed_commit = None
    try:
        adata = _public_http_get_json(
            f"{safe_host}/api/project_analyses/search",
            params={"project": project_key, "ps": 1},
            timeout=timeout,
        )
        analyses = adata.get("analyses") or []
        if analyses and isinstance(analyses[0], dict):
            analyzed_at = analyses[0].get("date")
            rev = analyses[0].get("revision")
            if isinstance(rev, str) and rev.strip():
                analyzed_commit = rev.strip()
    except (SonarError, ValueError):
        pass

    issues_items: list[dict[str, Any]] = []
    issues_total = 0
    try:
        idata = _public_http_get_json(
            f"{safe_host}/api/issues/search",
            params={"componentKeys": project_key, "resolved": "false", "ps": 50},
            timeout=timeout,
        )
        raw_issues = idata.get("issues") or []
        issues_total = int(idata.get("total") or len(raw_issues))
        for raw_iss in raw_issues[:50]:
            try:
                issues_items.append(
                    normalize_sonar_issue(
                        raw_iss,
                        project_key=project_key,
                        source_mode="cloud",
                    )
                )
            except SonarMalformedResponseError:
                continue
    except (SonarError, ValueError):
        pass

    return {
        "source_mode": "cloud",
        "configured": True,
        "available": True,
        "connection_status": "connected",
        "status": "passed" if raw_status == "OK" else "blocked",
        "host_url": safe_host,
        "organization": organization,
        "project_key": project_key,
        "project_url": project_url,
        "analyzed_at": analyzed_at,
        "analyzed_commit": analyzed_commit,
        "quality_gate": {
            "source_mode": "cloud",
            "project_key": project_key,
            "raw_status": raw_status,
            "passed": raw_status == "OK",
            "status": "passed" if raw_status == "OK" else "blocked",
            "conditions": conditions,
        },
        "measures": measures,
        "new_measures": new_measures,
        "security_rating": format_sonar_rating(measures.get("security_rating")),
        "new_security_rating": format_sonar_rating(new_measures.get("new_security_rating")),
        "issues_total": issues_total,
        "issues_list": issues_items,
    }


def _http_get_json(
    url: str,
    *,
    params: dict[str, Any],
    token: str,
    use_bearer: bool,
    timeout: int = 15,
) -> dict[str, Any]:
    if requests is None:
        raise SonarUnavailableError("requests package is required for SonarQube API calls.")

    headers = {"Accept": "application/json"}
    kwargs: dict[str, Any] = {"params": params, "timeout": timeout, "headers": headers}
    if use_bearer:
        headers["Authorization"] = f"Bearer {token}"
    else:
        kwargs["auth"] = (token, "")

    try:
        response = requests.get(url, **kwargs)
    except Exception as exc:
        raise SonarUnavailableError(
            f"SonarQube request failed: {type(exc).__name__}"
        ) from exc

    status_code = getattr(response, "status_code", 200)
    if status_code in (401, 403):
        raise SonarAuthError(f"SonarQube authentication/authorization failed ({status_code}).")
    if status_code >= 500:
        raise SonarUnavailableError(f"SonarQube service unavailable ({status_code}).")
    if status_code >= 400:
        raise SonarMalformedResponseError(f"SonarQube rejected request ({status_code}).")

    if hasattr(response, "raise_for_status"):
        try:
            response.raise_for_status()
        except Exception as exc:
            raise SonarUnavailableError(
                f"SonarQube HTTP error: {type(exc).__name__}"
            ) from exc

    try:
        data = response.json()
    except Exception as exc:
        raise SonarMalformedResponseError("SonarQube returned invalid JSON.") from exc

    if not isinstance(data, dict):
        raise SonarMalformedResponseError("SonarQube response root must be a JSON object.")
    return data


class SonarAdapter:
    """Controlled SonarQube interface supporting local Server and SonarQube Cloud."""

    def __init__(
        self,
        host_url: str | None = None,
        *,
        organization: str | None = None,
        project_key: str | None = None,
    ) -> None:
        self.host_url = resolve_sonar_host(host_url)
        self.cloud = is_sonar_cloud_host(self.host_url)
        self.organization = resolve_sonar_organization(organization)
        self.project_key = resolve_sonar_project_key(project_key)

    def get_version(self) -> str:
        if requests is None:
            raise RuntimeError("requests package is required for SonarQube checks.")
        response = requests.get(f"{self.host_url}/api/system/status", timeout=10)
        response.raise_for_status()
        data = response.json()

        if data["status"] != "UP":
            raise RuntimeError("SonarQube is not ready.")

        return data["version"]

    def fetch_issues(
        self,
        *,
        token: str | None = None,
        page_size: int = 100,
        max_pages: int = 10,
        timeout: int = 15,
    ) -> dict[str, Any]:
        """Retrieve paginated unresolved issues from local SonarQube or SonarQube Cloud."""
        if not 1 <= page_size <= 500:
            raise ValueError("page_size must be between 1 and 500.")
        if not 1 <= max_pages <= 50:
            raise ValueError("max_pages must be between 1 and 50.")

        resolved_token = resolve_sonar_token(token)
        if self.cloud and not self.organization:
            raise SonarAuthError(
                "SONAR_ORGANIZATION is required for SonarQube Cloud queries."
            )

        source_mode = "cloud" if self.cloud else "local"
        collected: list[dict[str, Any]] = []
        total: int | None = None

        for page in range(1, max_pages + 1):
            params: dict[str, Any] = {
                "resolved": "false",
                "ps": page_size,
                "p": page,
            }
            if self.cloud:
                params["projects"] = self.project_key
                params["organization"] = self.organization
            else:
                params["componentKeys"] = self.project_key

            data = _http_get_json(
                f"{self.host_url}/api/issues/search",
                params=params,
                token=resolved_token,
                use_bearer=self.cloud,
                timeout=timeout,
            )

            raw_issues = data.get("issues")
            if not isinstance(raw_issues, list):
                raise SonarMalformedResponseError("SonarQube response missing 'issues' list.")

            paging = data.get("paging")
            if isinstance(paging, dict) and type(paging.get("total")) is int:
                total = paging["total"]
            elif type(data.get("total")) is int:
                total = data["total"]

            for item in raw_issues:
                collected.append(
                    normalize_sonar_issue(
                        item,
                        project_key=self.project_key,
                        source_mode=source_mode,
                    )
                )

            if not raw_issues:
                break
            if total is not None and len(collected) >= total:
                break
            if len(raw_issues) < page_size:
                break

        return {
            "source_mode": source_mode,
            "host_url": self.host_url,
            "project_key": self.project_key,
            "organization": self.organization,
            "total": len(collected) if total is None else total,
            "fetched": len(collected),
            "issues": collected,
        }

    def fetch_quality_gate(
        self,
        *,
        token: str | None = None,
        timeout: int = 15,
    ) -> dict[str, Any]:
        """Retrieve quality gate status and conditions without weakening gate rules."""
        resolved_token = resolve_sonar_token(token)
        if self.cloud and not self.organization:
            raise SonarAuthError(
                "SONAR_ORGANIZATION is required for SonarQube Cloud queries."
            )

        params: dict[str, Any] = {"projectKey": self.project_key}
        if self.cloud and self.organization:
            params["organization"] = self.organization

        data = _http_get_json(
            f"{self.host_url}/api/qualitygates/project_status",
            params=params,
            token=resolved_token,
            use_bearer=self.cloud,
            timeout=timeout,
        )

        project_status = data.get("projectStatus")
        if not isinstance(project_status, dict) or not project_status.get("status"):
            raise SonarMalformedResponseError(
                "SonarQube quality gate response missing 'projectStatus.status'."
            )

        raw_status = str(project_status["status"]).upper()
        conditions_raw = project_status.get("conditions")
        conditions = []
        if isinstance(conditions_raw, list):
            for cond in conditions_raw:
                if isinstance(cond, dict):
                    conditions.append(
                        {
                            "metric": str(cond.get("metricKey") or ""),
                            "status": str(cond.get("status") or ""),
                            "comparator": str(cond.get("comparator") or ""),
                            "threshold": str(cond.get("errorThreshold") or ""),
                            "actual": str(cond.get("actualValue") or ""),
                        }
                    )

        return {
            "source_mode": "cloud" if self.cloud else "local",
            "project_key": self.project_key,
            "raw_status": raw_status,
            "passed": raw_status == "OK",
            "status": "passed" if raw_status == "OK" else "blocked",
            "conditions": conditions,
        }

    def fetch_measures(
        self,
        *,
        token: str | None = None,
        metric_keys: tuple[str, ...] = (
            "coverage",
            "new_coverage",
            "duplicated_lines_density",
            "bugs",
            "vulnerabilities",
            "code_smells",
            "security_hotspots",
            "sqale_index",
            "ncloc",
            "reliability_rating",
            "security_rating",
            "sqale_rating",
        ),
        timeout: int = 15,
    ) -> dict[str, Any]:
        """Retrieve component measures (overall/new coverage, duplication, debt)."""
        resolved_token = resolve_sonar_token(token)
        if self.cloud and not self.organization:
            raise SonarAuthError(
                "SONAR_ORGANIZATION is required for SonarQube Cloud queries."
            )

        params: dict[str, Any] = {
            "component": self.project_key,
            "metricKeys": ",".join(metric_keys),
        }
        data = _http_get_json(
            f"{self.host_url}/api/measures/component",
            params=params,
            token=resolved_token,
            use_bearer=self.cloud,
            timeout=timeout,
        )
        comp = data.get("component")
        if not isinstance(comp, dict):
            raise SonarMalformedResponseError("SonarQube measures response missing 'component'.")

        metrics: dict[str, Any] = {}
        new_metrics: dict[str, Any] = {}
        for item in comp.get("measures") or []:
            if not isinstance(item, dict):
                continue
            key = str(item.get("metric") or "").strip()
            if not key:
                continue
            if "value" in item:
                metrics[key] = item.get("value")
            new_val = _extract_new_period_value(item)
            if new_val is not None:
                new_metrics[key] = new_val

        return {
            "source_mode": "cloud" if self.cloud else "local",
            "project_key": self.project_key,
            "metrics": metrics,
            "new_metrics": new_metrics,
        }

    def analyze(self, token: str | None = None) -> dict:
        resolved_token = resolve_sonar_token(token)

        env = {**os.environ, "SONAR_TOKEN": resolved_token}
        if self.host_url != HOST:
            env["SONAR_HOST_URL"] = self.host_url
        if self.cloud and self.organization:
            env["SONAR_ORGANIZATION"] = self.organization

        result = run_process(
            ["pysonar"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )

        passed = result.returncode == 0 and "QUALITY GATE STATUS: PASSED" in result.stdout

        return {
            "status": "passed" if passed else "blocked",
            "exit_code": result.returncode,
        }
