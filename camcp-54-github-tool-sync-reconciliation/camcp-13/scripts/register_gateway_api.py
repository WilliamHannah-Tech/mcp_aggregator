"""CAMCP-20: safely plan/create/verify Entra API app via Microsoft Graph.

Prerequisite: `az login --tenant <tenant-guid>` with sufficient Graph permissions.
No Graph token, JWT, or secret is written to disk or printed.
"""
import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

GRAPH = 'https://graph.microsoft.com/v1.0'
NAME = 'CAMCP Gateway API - Dev'
SCOPE = 'MCP.Access'
GUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')


def validate_tenant(tenant):
    if not GUID_RE.fullmatch(tenant):
        raise ValueError('Tenant must be a GUID; common/organizations is not allowed')
    return str(uuid.UUID(tenant))


def app_payload(scope_id):
    return {
        'displayName': NAME,
        'signInAudience': 'AzureADMyOrg',
        'api': {
            'requestedAccessTokenVersion': 2,
            'oauth2PermissionScopes': [{
                'id': str(uuid.UUID(scope_id)),
                'value': SCOPE,
                'type': 'Admin',
                'isEnabled': True,
                'adminConsentDisplayName': 'Access the CAMCP gateway',
                'adminConsentDescription': 'Allow this client to call the CAMCP Gateway API as the signed-in user.',
            }],
        },
    }


def get_graph_token(tenant):
    proc = subprocess.run(
        ['az', 'account', 'get-access-token', '--tenant', tenant,
         '--resource-type', 'ms-graph', '--output', 'json'],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode:
        raise RuntimeError('Azure CLI Graph authentication failed; run az login and verify permissions')
    return json.loads(proc.stdout)['accessToken']


class GraphClient:
    def __init__(self, token):
        self.token = token

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode('utf-8')
        req = urllib.request.Request(
            GRAPH + path, data=data, method=method,
            headers={'Authorization': 'Bearer ' + self.token,
                     'Accept': 'application/json',
                     'Content-Type': 'application/json'},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            # Do not echo server response or bearer credentials; it can contain sensitive context.
            raise RuntimeError(f'Microsoft Graph {method} failed, HTTP {exc.code}') from None


def find_existing(client):
    expression = urllib.parse.quote(f"displayName eq '{NAME}'", safe='')
    result = client.request('GET', '/applications?$filter=' + expression + '&$select=id,appId,displayName,identifierUris,api,signInAudience')
    return result.get('value', [])


def verify_app(app):
    api = app.get('api') or {}
    scopes = api.get('oauth2PermissionScopes') or []
    return {
        'single_tenant': app.get('signInAudience') == 'AzureADMyOrg',
        'access_token_v2': api.get('requestedAccessTokenVersion') == 2,
        'mcp_scope_enabled': any(s.get('value') == SCOPE and s.get('isEnabled') for s in scopes),
        'identifier_uri': f"api://{app['appId']}" in (app.get('identifierUris') or []),
    }


def run(argv=None):
    parser = argparse.ArgumentParser(description='CAMCP-20 Entra Gateway API registration')
    parser.add_argument('--tenant', required=True, help='Entra tenant GUID')
    parser.add_argument('--out', default='evidence/entra-gateway-api.json')
    parser.add_argument('--scope-id', help='Stable GUID for the delegated API scope; optional on first creation')
    parser.add_argument('--apply', action='store_true', help='Create API app in tenant; default is offline plan')
    parser.add_argument('--verify', action='store_true', help='Read-only Graph verification')
    parser.add_argument('--confirm-name', help='Must exactly match the app display name for --apply')
    args = parser.parse_args(argv)
    tenant = validate_tenant(args.tenant)
    if args.apply or args.verify:
        if Path(args.out).exists():
            parser.error('Output evidence path exists; choose a new --out before any Graph call')
    if args.apply and args.verify:
        parser.error('Select either --apply or --verify')
    if args.apply and args.confirm_name != NAME:
        parser.error('--apply requires --confirm-name exactly equal to "' + NAME + '"')
    if args.scope_id:
        scope_id = str(uuid.UUID(args.scope_id))
    else:
        scope_id = str(uuid.uuid4())

    if not (args.apply or args.verify):
        print(json.dumps({'mode': 'OFFLINE_PLAN', 'tenant': tenant, 'app': NAME,
                          'request': app_payload(scope_id),
                          'post_create_identifier_uri': 'api://<returned-appId>',
                          'note': 'Generated scope GUID must be preserved on actual creation.'}, indent=2))
        return 0

    client = GraphClient(get_graph_token(tenant))
    existing = find_existing(client)
    if len(existing) > 1:
        raise RuntimeError('Multiple matching application names: refusing ambiguous mutation')
    if args.verify:
        if not existing:
            raise RuntimeError('Application is absent; no changes made')
        app = existing[0]
    else:
        if existing:
            raise RuntimeError('Application already exists: refusing overwrite; run --verify')
        # No client secret or user assignment is created here.
        app = client.request('POST', '/applications', app_payload(scope_id))
        try:
            client.request('PATCH', '/applications/' + app['id'],
                           {'identifierUris': ['api://' + app['appId']]})
        except RuntimeError:
            print('App was created but identifierUri patch failed. Inspect app in Entra; do not rerun create.', file=sys.stderr)
            raise
    # Read authoritative state rather than trusting POST response.
    app = client.request('GET', '/applications/' + app['id'] + '?$select=id,appId,displayName,identifierUris,api,signInAudience')
    checks = verify_app(app)
    result = {
        'tenant_id': tenant,
        'application_object_id': app['id'],
        'application_client_id': app['appId'],
        'application_id_uri': 'api://' + app['appId'],
        'scope': SCOPE,
        'scope_id': next((s['id'] for s in (app.get('api') or {}).get('oauth2PermissionScopes', []) if s.get('value') == SCOPE), None),
        'openid_configuration': f'https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration',
        'checks': checks,
        'verified': all(checks.values()),
        'next': 'CAMCP-21: app roles and Enterprise application assignment',
    }
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise RuntimeError('Evidence file already exists; choose a new --out to avoid overwriting history')
    output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(f"Recorded nonsecret metadata in {output}; verification={'PASS' if result['verified'] else 'FAIL'}")
    return 0 if result['verified'] else 2


if __name__ == '__main__':
    try:
        sys.exit(run())
    except (ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
