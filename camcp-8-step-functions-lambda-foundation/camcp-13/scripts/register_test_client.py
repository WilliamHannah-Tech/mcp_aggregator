"""CAMCP-22: plan/create/verify a single-tenant public Entra PKCE test client.

Requires Azure CLI delegated Microsoft Graph permissions for mutation. No tokens saved.
"""
import argparse
import json
import sys
import urllib.parse
import uuid
from pathlib import Path

from scripts.register_gateway_api import GraphClient, get_graph_token, validate_tenant

NAME = 'CAMCP Test Client - Dev'
REDIRECT = 'http://localhost'
SCOPE = 'MCP.Access'


def resource_scope(api_app):
    if api_app.get('signInAudience') != 'AzureADMyOrg':
        raise ValueError('Gateway API must be single-tenant')
    scopes = [s for s in (api_app.get('api') or {}).get('oauth2PermissionScopes', [])
              if s.get('value') == SCOPE and s.get('isEnabled')]
    if len(scopes) != 1:
        raise ValueError('Expected exactly one enabled MCP.Access delegated scope')
    if f"api://{api_app['appId']}" not in (api_app.get('identifierUris') or []):
        raise ValueError('Gateway API identifier URI is not configured')
    return scopes[0]['id']


def payload(api_client_id, scope_id):
    return {
        'displayName': NAME,
        'signInAudience': 'AzureADMyOrg',
        'isFallbackPublicClient': True,
        'publicClient': {'redirectUris': [REDIRECT]},
        'requiredResourceAccess': [{
            'resourceAppId': api_client_id,
            'resourceAccess': [{'id': scope_id, 'type': 'Scope'}],
        }],
    }


def verify(client, api_client_id, scope_id):
    requested = client.get('requiredResourceAccess') or []
    return {
        'single_tenant': client.get('signInAudience') == 'AzureADMyOrg',
        'public_client_enabled': client.get('isFallbackPublicClient') is True,
        'loopback_redirect_present': REDIRECT in (client.get('publicClient') or {}).get('redirectUris', []),
        'mcp_api_permission_declared': any(
            r.get('resourceAppId', '').lower() == api_client_id.lower()
            and {'id': scope_id, 'type': 'Scope'} in (r.get('resourceAccess') or [])
            for r in requested
        ),
    }


def query_by_app_id(client, app_id):
    app_id = str(uuid.UUID(app_id))
    result = client.request('GET', '/applications?$filter=' + urllib.parse.quote(f"appId eq '{app_id}'", safe='')
                            + '&$select=id,appId,displayName,identifierUris,api,signInAudience')
    matches = result.get('value') or []
    if len(matches) != 1:
        raise RuntimeError('Gateway API appId must resolve to exactly one application')
    return matches[0]


def find_client(client):
    query = urllib.parse.quote(f"displayName eq '{NAME}'", safe='')
    result = client.request('GET', '/applications?$filter=' + query +
                            '&$select=id,appId,displayName,signInAudience,publicClient,isFallbackPublicClient,requiredResourceAccess')
    matches = result.get('value') or []
    if len(matches) > 1:
        raise RuntimeError('Multiple test clients with same name; refusing ambiguous action')
    return matches[0] if matches else None


def run(argv=None):
    p = argparse.ArgumentParser(description='CAMCP-22 Entra PKCE desktop test client')
    p.add_argument('--tenant', required=True)
    p.add_argument('--gateway-api-id', required=True, help='CAMCP-20 Gateway API application client GUID')
    p.add_argument('--scope-id', help='Required only for offline plan: live mode resolves it from Graph')
    p.add_argument('--apply', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--confirm-name', default='')
    p.add_argument('--out', default='evidence/camcp22-client.json')
    args = p.parse_args(argv)
    tenant = validate_tenant(args.tenant)
    api_id = str(uuid.UUID(args.gateway_api_id))
    if args.apply and args.verify:
        p.error('--apply and --verify are mutually exclusive')
    if args.apply and args.confirm_name != NAME:
        p.error(f'--apply requires --confirm-name "{NAME}"')
    if not (args.apply or args.verify):
        scope_id = str(uuid.UUID(args.scope_id)) if args.scope_id else '<MCP.Access scope GUID from CAMCP-20>'
        print(json.dumps({'mode': 'OFFLINE_PLAN', 'tenant': tenant,
                          'application': NAME, 'required_action': 'Create public client in Entra',
                          'payload': payload(api_id, scope_id),
                          'notes': ['Do not use a client secret',
                                    'Admin consent is distinct from declaring API permission',
                                    'Entra assignments are distinct from client API permission']}, indent=2))
        return 0
    if Path(args.out).exists():
        p.error('Evidence file already exists; choose new --out')
    graph = GraphClient(get_graph_token(tenant))
    api = query_by_app_id(graph, api_id)
    scope_id = resource_scope(api)
    existing = find_client(graph)
    if args.apply:
        if existing:
            raise RuntimeError('Client with same name already exists. Refusing overwrite; run --verify')
        created = graph.request('POST', '/applications', payload(api_id, scope_id))
        client_id = created['id']
    else:
        if not existing:
            raise RuntimeError('Client not found; nothing to verify')
        client_id = existing['id']
    app = graph.request('GET', f'/applications/{client_id}?$select=id,appId,displayName,signInAudience,publicClient,isFallbackPublicClient,requiredResourceAccess')
    checks = verify(app, api_id, scope_id)
    evidence = {'tenant_id': tenant, 'test_client_app_id': app['appId'],
                'test_client_object_id': app['id'], 'gateway_api_app_id': api_id,
                'gateway_scope_id': scope_id,
                'requested_scope': f'api://{api_id}/{SCOPE}',
                'redirect_uri': REDIRECT, 'checks': checks, 'verified': all(checks.values()),
                'admin_consent': 'NOT_VERIFIED', 'live_user_token': 'NOT_TESTED'}
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    print(f"Evidence saved to {target}; configuration checks {'PASS' if evidence['verified'] else 'FAIL'}")
    return 0 if evidence['verified'] else 2


if __name__ == '__main__':
    try:
        sys.exit(run())
    except (ValueError, RuntimeError, KeyError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
