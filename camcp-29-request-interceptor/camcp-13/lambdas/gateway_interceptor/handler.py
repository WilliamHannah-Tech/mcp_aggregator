"""CAMCP-29 AgentCore REQUEST interceptor. Never log event or token."""
import json
import os
from src.gateway.identity_interceptor import inspect_request
from src.identity.verified_principal import EntraTokenVerifier

_verifier = None


def _get_verifier():
    global _verifier
    if _verifier is None:
        approved = {x.strip() for x in os.environ["CAMCP_APPROVED_CLIENTS"].split(",") if x.strip()}
        _verifier = EntraTokenVerifier(
            tenant_id=os.environ["CAMCP_ENTRA_TENANT_ID"],
            api_app_id=os.environ["CAMCP_ENTRA_API_APP_ID"],
            allowed_client_ids=approved,
        )
    return _verifier


def handler(event, context):
    try:
        decision = inspect_request(event, _get_verifier())
    except Exception:
        decision = {"interceptorOutputVersion": "1.0", "mcp": {
            "transformedGatewayResponse": {"statusCode": 403, "body": {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Access denied"}}}}}
    # Constant structured log: no principal, token, caller payload, headers or ID.
    outcome = "deny" if "transformedGatewayResponse" in decision["mcp"] else "allow_discovery_only"
    print(json.dumps({"component": "camcp29", "event": "interceptor_decision", "result": outcome}))
    return decision
