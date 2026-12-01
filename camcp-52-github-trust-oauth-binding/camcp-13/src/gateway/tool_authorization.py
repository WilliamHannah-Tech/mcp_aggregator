"""CAMCP-32 bounded authorization for the initial demonstration MCP target.

This is not Cedar or a generic policy language. A deny-by-default local
policy for exactly two read-only tools, applied after authenticated JWT and
live entitlement checks. Never trust roles/identity supplied in MCP params.
"""
from dataclasses import dataclass
from typing import FrozenSet

TOOLS = frozenset({'CAMCPDemo___whoami', 'CAMCPDemo___gateway_status'})
ROLES = frozenset({'MCP_Reader', 'MCP_Developer', 'MCP_Admin'})

class ToolDenied(PermissionError):
    pass

@dataclass(frozen=True)
class ToolDecision:
    method: str
    tool: str
    effect: str
    policy_id: str = 'CAMCP32_DEMO_V1'


def require_demo_tool_permission(method, params, effective_roles):
    """Raise ToolDenied unless exact known read-only tool, empty arguments.

    This check needs a FreshEntitlement.effective_roles result created at the
    trusted interceptor, not role claims embedded in untrusted payloads.
    """
    if method != 'tools/call' or not isinstance(params, dict):
        raise ToolDenied('Access denied')
    if set(params) != {'name', 'arguments'}:
        raise ToolDenied('Access denied')
    tool = params.get('name')
    if not isinstance(tool, str) or tool not in TOOLS:
        raise ToolDenied('Access denied')
    args = params.get('arguments')
    if type(args) is not dict or args:
        raise ToolDenied('Access denied')
    if not isinstance(effective_roles, (frozenset, set)) or not effective_roles:
        raise ToolDenied('Access denied')
    if not effective_roles.issubset(ROLES):
        raise ToolDenied('Access denied')
    return ToolDecision(method=method, tool=tool, effect='ALLOW')
