"""Interactive local Entra sign-in with MSAL's built-in PKCE.

This tool never persists or prints bearer tokens; the gateway validates tokens.
Install: pip install 'msal>=1.31,<2'
"""
import argparse
import json
import sys
import uuid
import urllib.request
import urllib.error


def inspect_unverified_claims(access_token):
    """Unverified JWT payload used for diagnostics ONLY; never authorize on this."""
    import base64
    middle = access_token.split('.')[1]
    decoded = base64.urlsafe_b64decode(middle + '=' * (-len(middle) % 4))
    claims = json.loads(decoded)
    return {k: claims.get(k) for k in ('aud', 'tid', 'azp', 'scp', 'roles', 'ver')}


def run(argv=None):
    p = argparse.ArgumentParser(description='CAMCP-22 interactive PKCE login smoke test')
    p.add_argument('--tenant', required=True)
    p.add_argument('--client-id', required=True)
    p.add_argument('--gateway-api-id', required=True)
    p.add_argument('--gateway-url', help='Optional HTTPS protected MCP gateway endpoint, CAMCP-23 onwards')
    args = p.parse_args(argv)
    tenant = str(uuid.UUID(args.tenant))
    client_id = str(uuid.UUID(args.client_id))
    api_id = str(uuid.UUID(args.gateway_api_id))
    if args.gateway_url and not args.gateway_url.startswith('https://'):
        p.error('Gateway URL must be HTTPS')
    try:
        import msal
    except ImportError as exc:
        raise RuntimeError('Install MSAL: pip install "msal>=1.31,<2"') from exc
    app = msal.PublicClientApplication(client_id, authority=f'https://login.microsoftonline.com/{tenant}')
    result = app.acquire_token_interactive(scopes=[f'api://{api_id}/MCP.Access'], port=0)
    if 'access_token' not in result:
        print('Interactive login failed. Check app registration, consent, client role and tenant.', file=sys.stderr)
        return 1
    token = result['access_token']
    try:
        claims = inspect_unverified_claims(token)
    except (ValueError, IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError('Returned token is not an inspectable JWT; use resource validation') from exc
    # Claims here have NOT been cryptographically verified. Only a gateway should trust them.
    print(json.dumps({'login': 'TOKEN_OBTAINED', 'claims_unverified_diagnostic_only': claims}, indent=2))
    if (claims.get('aud') or '').lower() not in (api_id.lower(), f'api://{api_id}'.lower()):
        print('Unexpected token audience (diagnostic); do not send to gateway.', file=sys.stderr)
        return 2
    if claims.get('tid') != tenant or 'MCP.Access' not in (claims.get('scp') or '').split():
        print('Unexpected tenant or scope (diagnostic); do not send to gateway.', file=sys.stderr)
        return 2
    if args.gateway_url:
        # Only a trusted HTTPS gateway URL supplied explicitly by the operator.
        request = urllib.request.Request(args.gateway_url, headers={'Authorization': 'Bearer ' + token}, method='GET')
        try:
            with urllib.request.urlopen(request, timeout=15) as resp:
                print(json.dumps({'gateway_http_status': resp.status}))
        except urllib.error.HTTPError as exc:
            print(json.dumps({'gateway_http_status': exc.code, 'note': 'Target endpoint might require MCP POST transport'}))
            return 1
    return 0


if __name__ == '__main__':
    try:
        sys.exit(run())
    except (RuntimeError, ValueError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        sys.exit(1)
