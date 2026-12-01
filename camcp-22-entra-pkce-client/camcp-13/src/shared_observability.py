"""Safe JSON observability contract for CAMCP agent and policy services."""
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

LOGGER = logging.getLogger("camcp")
SENSITIVE_FIELDS = frozenset({
    "authorization", "access_token", "refresh_token", "id_token", "api_key",
    "password", "secret", "client_secret", "cookie", "set-cookie",
    "private_key", "token", "prompt", "response_body", "tool_arguments",
})
PATTERNS = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/-]+"),
    re.compile(r"(?i)(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]+"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
]


def scrub(value: Any, depth: int = 0) -> Any:
    if depth > 8:
        return "[DEPTH_LIMIT]"
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if str(k).lower() in SENSITIVE_FIELDS
                         else scrub(v, depth + 1)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, depth + 1) for v in value[:100]]
    if isinstance(value, str):
        for pattern in PATTERNS:
            value = pattern.sub("[REDACTED]", value)
        return value[:4096]
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return "[UNSUPPORTED_VALUE]"


def policy_event(*, correlation_id: str, tenant_id: str, decision: str,
                 policy_version: str, tool_id: str | None = None) -> dict[str, Any]:
    if decision not in {"ALLOW", "DENY", "RESTRICT", "INDETERMINATE"}:
        raise ValueError("Unsupported policy decision")
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "POLICY_DECISION",
        "correlation_id": correlation_id,
        "tenant_id": tenant_id,
        "decision": decision,
        "policy_version": policy_version,
        "tool_id": tool_id,
    }


def emit(event: dict[str, Any]) -> None:
    LOGGER.info(json.dumps(scrub(event), separators=(",", ":"), allow_nan=False))
