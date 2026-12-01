"""CAMCP-29 AgentCore REQUEST interceptor. Never log event or token."""
import json
import os
from src.gateway.identity_interceptor import inspect_request
from src.identity.verified_principal import EntraTokenVerifier

_verifier = None
_freshness_gate = None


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


def _get_freshness_gate():
    global _freshness_gate
    if _freshness_gate is None:
        import boto3
        from src.identity.entitlement_freshness import FreshnessGate
        from src.identity.live_adapters import (MicrosoftGraphCredential,
                 LiveGraphAssignments, StrongDynamoRevocationReader)
        import json
        tenant=os.environ['CAMCP_ENTRA_TENANT_ID']
        creds=MicrosoftGraphCredential(
            tenant_id=tenant,
            secret_arn=os.environ['CAMCP_GRAPH_SECRET_ARN'],
            secrets_client=boto3.client('secretsmanager'))
        roles=json.loads(os.environ['CAMCP_ROLE_IDS_JSON'])
        assign=LiveGraphAssignments(
            tenant_id=tenant,
            resource_sp_id=os.environ['CAMCP_GATEWAY_SERVICE_PRINCIPAL_ID'],
            role_ids=roles,credential=creds)
        revocation=StrongDynamoRevocationReader(
            tenant_id=tenant,
            table=boto3.resource('dynamodb').Table(os.environ['CAMCP_REVOCATION_TABLE']))
        _freshness_gate=FreshnessGate(assignment_reader=assign,
                                      revocation_reader=revocation,ttl_seconds=30)
    return _freshness_gate


def handler(event, context):
    try:
        if os.getenv('CAMCP_REQUIRE_FRESHNESS') == 'true':
            decision = inspect_request(event, _get_verifier(), _get_freshness_gate(),
                                       tool_policy_enabled=os.getenv('CAMCP_ENABLE_TOOL_POLICY') == 'true')
        else:
            # CAMCP-29 compatibility mode, still denies all tools/call.
            decision = inspect_request(event, _get_verifier())
    except Exception:
        decision = {"interceptorOutputVersion": "1.0", "mcp": {
            "transformedGatewayResponse": {"statusCode": 403, "body": {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32001, "message": "Access denied"}}}}}
    # Only platform-generated AWS correlation IDs are logged after strict
    # character/length checks. Never log event data, token, params or identity.
    import re
    aws_id = getattr(context, 'aws_request_id', None)
    correlation = aws_id if (isinstance(aws_id, str) and
        re.fullmatch(r'[a-zA-Z0-9-]{1,80}', aws_id)) else 'unavailable'
    denied = 'transformedGatewayResponse' in decision['mcp']
    print(json.dumps({'component': 'camcp32', 'event': 'tool_policy_decision',
        'policy_id': 'CAMCP32_DEMO_V1', 'effect': 'DENY' if denied else 'ALLOW',
        'aws_request_id': correlation}))
    return decision
