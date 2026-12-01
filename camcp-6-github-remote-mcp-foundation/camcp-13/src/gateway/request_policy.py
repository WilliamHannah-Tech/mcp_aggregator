"""A deny-by-default *contract* for pre-tool authorization.

Not integrated with deployed Gateway. Never treat this module as an interceptor
or grant access until the trusted implementation is wired and live-tested.
"""
import json
from dataclasses import dataclass

ALLOWED_DEMO_TOOLS = frozenset({'whoami', 'gateway_status'})

@dataclass(frozen=True)
class Decision:
    permitted: bool
    reason: str
    tool: str | None = None


def inspect_mcp_request(event):
    try:
        request = event['mcp']['gatewayRequest']['body']
        if not isinstance(request, dict) or request.get('jsonrpc') != '2.0':
            return Decision(False, 'malformed_request')
        method = request.get('method')
        if method == 'tools/list':
            return Decision(False, 'identity_adapter_not_active')
        if method != 'tools/call':
            return Decision(False, 'unsupported_method')
        params = request.get('params', {})
        if not isinstance(params, dict):
            return Decision(False, 'malformed_params')
        tool = params.get('name')
        if not isinstance(tool, str) or tool not in ALLOWED_DEMO_TOOLS:
            return Decision(False, 'unapproved_tool')
        return Decision(False, 'identity_adapter_not_active', tool)
    except (KeyError, TypeError, AttributeError):
        return Decision(False, 'malformed_request')


def deny_interceptor_response(event):
    """AWS request-interceptor response shape for denied requests only.

    No raw tokens or request details in result or log output.
    """
    decision = inspect_mcp_request(event)
    request = event.get('mcp', {}).get('gatewayRequest', {}).get('body', {})
    request_id = request.get('id') if isinstance(request, dict) else None
    if isinstance(request_id, bool) or not (isinstance(request_id, (str, int)) or request_id is None):
        request_id = None
    return {
        'interceptorOutputVersion': '1.0',
        'mcp': {'transformedGatewayResponse': {
            'statusCode': 403,
            'body': {'jsonrpc': '2.0', 'id': request_id,
                     'error': {'code': -32001, 'message': 'Unauthorized MCP request'}}
        }}
    }
