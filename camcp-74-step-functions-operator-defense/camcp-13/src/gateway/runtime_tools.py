"""CAMCP-28: AgentCore Lambda target entrypoint. No identity is accepted from tool args.

AgentCore Lambda tool targets pass the *arguments map* as event, and selected
 tool metadata in context.client_context.custom. Unknown or ambiguous invocation
 data is rejected before dispatch.
"""
import json
import re

APPROVED = frozenset(("whoami", "gateway_status"))
TARGET_TOOL_DELIMITER = "___"
CORRELATION_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")

class ToolInvocationError(ValueError):
    pass


def _metadata(context):
    client = getattr(context, "client_context", None)
    custom = getattr(client, "custom", None)
    if not isinstance(custom, dict):
        raise ToolInvocationError("Gateway invocation context required")
    if custom.get("bedrockAgentCoreMessageVersion") != "1.0":
        raise ToolInvocationError("Unsupported Gateway message version")
    tool_label = custom.get("bedrockAgentCoreToolName")
    if not isinstance(tool_label, str) or tool_label.count(TARGET_TOOL_DELIMITER) != 1:
        raise ToolInvocationError("Expected qualified Gateway tool name")
    prefix, name = tool_label.split(TARGET_TOOL_DELIMITER, 1)
    if not prefix or name not in APPROVED:
        raise ToolInvocationError("Unapproved Gateway tool")
    for key in ("bedrockAgentCoreGatewayId", "bedrockAgentCoreTargetId"):
        value = custom.get(key)
        if not isinstance(value, str) or not CORRELATION_RE.fullmatch(value):
            raise ToolInvocationError("Missing or invalid Gateway target metadata")
    return name, custom


def _tool_arguments(event):
    if not isinstance(event, dict) or event:
        raise ToolInvocationError("Tools accept an empty JSON argument object only")


def _emit_minimal_event(name, custom, outcome):
    # Never serialize inbound event, headers, prompt, claims, token or entire context.
    request_id = custom.get("bedrockAgentCoreAwsRequestId")
    safe_request_id = request_id if isinstance(request_id, str) and CORRELATION_RE.fullmatch(request_id) else "redacted"
    print(json.dumps({"event_type": "camcp.demo_invocation", "tool": name,
                      "outcome": outcome, "request_id": safe_request_id}, separators=(",", ":")))


def handle_gateway_invocation(event, context):
    name, custom = _metadata(context)
    _tool_arguments(event)
    _emit_minimal_event(name, custom, "success")
    if name == "whoami":
        # JWT claims and principal are not propagated to this target at CAMCP-28.
        return {"tool": "whoami", "identity_status": "not_forwarded",
                "note": "Verified principal is enforced upstream; no user claims available to target"}
    return {"tool": "gateway_status", "status": "healthy", "environment": "dev",
            "identity_status": "not_forwarded"}
