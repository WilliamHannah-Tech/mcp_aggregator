"""CAMCP-29: fail-closed AgentCore MCP REQUEST interceptor core.

Authentication only, not current entitlement or individual tool authorization.
Do not attach GatewayTargets until CAMCP-30/31/32 have been integrated and tested.
"""
from typing import Mapping

from src.identity.verified_principal import AuthenticationDenied


class InterceptorDenied(ValueError):
    pass


def _deny():
    # Constant, non-reflective JSON-RPC error; never include original event/token.
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayResponse": {
            "statusCode": 403,
            "body": {"jsonrpc": "2.0", "id": None,
                     "error": {"code": -32001, "message": "Access denied"}},
        }},
    }


def _bearer(headers):
    if not isinstance(headers, Mapping):
        raise InterceptorDenied()
    matches = [(key, val) for key, val in headers.items()
               if isinstance(key, str) and key.lower() == "authorization"]
    if len(matches) != 1:
        raise InterceptorDenied()
    value = matches[0][1]
    if not isinstance(value, str) or not value.startswith("Bearer "):
        raise InterceptorDenied()
    token = value[7:]
    if not token or token.strip() != token or len(token) > 16384 or " " in token:
        raise InterceptorDenied()
    return token


def inspect_request(event, verifier, freshness_gate=None, tool_policy_enabled=False):
    """Validate trusted inbound bearer; no role/identity propagated to targets.

    Discovery-only by default. CAMCP-32 tool calls require explicit opt-in,
    live freshness, exact tool/argument policy and a verified user principal.
    Failure in any dependency = DENY.
    """
    try:
        if not isinstance(event, dict) or event.get("interceptorInputVersion") != "1.0":
            raise InterceptorDenied()
        mcp = event.get("mcp")
        if not isinstance(mcp, dict):
            raise InterceptorDenied()
        req = mcp.get("gatewayRequest")
        if not isinstance(req, dict) or req.get("httpMethod") != "POST" or req.get("path") != "/mcp":
            raise InterceptorDenied()
        body = req.get("body")
        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            raise InterceptorDenied()
        method = body.get("method")
        discovery = ("initialize", "tools/list", "notifications/initialized", "ping")
        if method not in discovery and not (method == "tools/call" and tool_policy_enabled):
            raise InterceptorDenied()
        # Refuse batch semantics and unknown nested JSONRPC request ids.
        if "id" in body and not isinstance(body["id"], (int, str)):
            raise InterceptorDenied()
        bearer = _bearer(req.get("headers"))
        principal = verifier.authenticate(bearer)
        if principal.identity_kind != "delegated_user" or not principal.roles:
            raise InterceptorDenied()
        # CAMCP-30 mode: require current-role intersection AND shared emergency
        # revocation check. Live errors must DENY even for tools/list.
        if tool_policy_enabled and freshness_gate is None:
            raise InterceptorDenied()
        checked = None
        if freshness_gate is not None:
            # tools/call is always sensitive, so fresh Graph roles and shared
            # revocation are checked before the tool's policy evaluation.
            checked = freshness_gate.authorize(principal, sensitive=(method != 'ping'))
            if not checked.effective_roles:
                raise InterceptorDenied()
        if method == 'tools/call':
            if not tool_policy_enabled or checked is None:
                raise InterceptorDenied()
            from src.gateway.tool_authorization import require_demo_tool_permission
            require_demo_tool_permission(method, body.get('params'), checked.effective_roles)
        # Do not copy client headers, raw request or unverified identity into outputs.
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayRequest": {"body": body}}}
    except Exception:
        # Fail closed even for unexpected JWKS or verifier/service errors.
        return _deny()
