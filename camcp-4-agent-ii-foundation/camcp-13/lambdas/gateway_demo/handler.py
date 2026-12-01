"""CAMCP-28 production handler: AgentCore target metadata must come from context."""
from src.gateway.runtime_tools import handle_gateway_invocation

def handler(event, context):
    return handle_gateway_invocation(event, context)
