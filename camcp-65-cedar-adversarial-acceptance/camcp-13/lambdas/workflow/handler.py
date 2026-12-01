"""No external side effects yet. SQS partial batch failures for bounded work."""
import json
import logging
import re

LOG = logging.getLogger("camcp.workflow")
LOG.setLevel(logging.INFO)
SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def process(record):
    # EventBridge SQS target yields outer envelope with 'detail' field.
    event = json.loads(record["body"])
    if event.get("source") != "camcp.execution" or event.get("detail-type") != "WorkflowRequested":
        raise ValueError("unrecognized event type")
    detail = event.get("detail")
    if not isinstance(detail, dict):
        raise ValueError("missing detail")
    correlation_id = detail.get("correlation_id")
    tenant_id = detail.get("tenant_id")
    if not all(isinstance(x, str) and SAFE_ID.fullmatch(x) for x in [correlation_id, tenant_id]):
        raise ValueError("invalid routing metadata")
    if detail.get("test_mode") == "force_retry":
        raise RuntimeError("intentional test failure")
    # Do not log the full event, tool arguments, user data or tokens.
    LOG.info(json.dumps({"event_type": "WORKFLOW_ACCEPTED", "correlation_id": correlation_id,
                         "tenant_id": tenant_id}, separators=(",", ":")))


def handler(event, context):
    failed = []
    for record in event.get("Records", []):
        try:
            process(record)
        except (ValueError, KeyError, TypeError, RuntimeError, json.JSONDecodeError) as exc:
            LOG.warning(json.dumps({"event_type": "WORKFLOW_RETRY", "error_type": type(exc).__name__}))
            failed.append({"itemIdentifier": record["messageId"]})
    return {"batchItemFailures": failed}
