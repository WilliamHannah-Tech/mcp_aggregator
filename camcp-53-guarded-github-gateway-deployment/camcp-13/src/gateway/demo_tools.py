"""CAMCP-3 non-sensitive tool target; no caller-provided identity is trusted."""
import os
import json
import uuid
from datetime import datetime, timezone

TOOLS = frozenset({'whoami', 'gateway_status'})

def clean_request(event):
    if not isinstance(event, dict):
        raise ValueError('Expected object')
    # AgentCore Lambda tool target passes a top-level tool name and tool args.
    # Never use caller-supplied IDs as verified user identity.
    name = event.get('toolName') or event.get('name')
    if name not in TOOLS:
        raise ValueError('Unknown tool')
    args = event.get('arguments', {})
    if not isinstance(args, dict) or args:
        raise ValueError('Demo tools accept no arguments')
    return name

def handle(event, context=None):
    name = clean_request(event)
    # Deliberately do not echo arbitrary event, Authorization header, JWT, user attributes.
    response = {'tool': name, 'environment': 'dev', 'status': 'healthy'}
    if name == 'whoami':
        # Context is intentionally not present yet; identity injection requires trusted adapter.
        response = {'tool': name, 'identity_status': 'not_forwarded',
                    'note': 'Verified identity must come from trusted pre-tool adapter'}
    print(json.dumps({'event_type': 'demo_tool_invoked', 'tool': name, 'result': 'ok'}))
    return response
