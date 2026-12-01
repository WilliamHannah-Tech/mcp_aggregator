"""Render a safe AgentCore authorizer configuration (offline, no credentials)."""
import argparse
import json
from src.identity.gateway_contract import GatewayIdentitySettings


def main():
    parser = argparse.ArgumentParser(description='CAMCP-23 authorizer configuration preview')
    parser.add_argument('--tenant-id', required=True)
    parser.add_argument('--api-client-id', required=True)
    parser.add_argument('--scope', default='MCP.Access')
    args = parser.parse_args()
    settings = GatewayIdentitySettings(args.tenant_id, args.api_client_id, args.scope)
    print(json.dumps(settings.configuration(), indent=2, sort_keys=True))
    print('Note: azp app client and roles are NOT established by this preview.', file=__import__('sys').stderr)


if __name__ == '__main__':
    main()
