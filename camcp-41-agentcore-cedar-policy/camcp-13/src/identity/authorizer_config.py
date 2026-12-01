"""Render AgentCore CUSTOM_JWT inbound authorizer settings; no cloud changes."""
import json
from uuid import UUID

def guid(value: str) -> str:
    return str(UUID(value))

def gateway_authorizer(*, tenant_id: str, api_client_id: str, allowed_clients: list[str], scope: str = 'MCP.Access') -> dict:
    tenant=guid(tenant_id)
    api=guid(api_client_id)
    clients=[guid(x) for x in allowed_clients]
    if not clients:
        raise ValueError('At least one approved client is required')
    if not scope or ' ' in scope:
        raise ValueError('Invalid scope')
    return {
      'authorizerType':'CUSTOM_JWT',
      'authorizerConfiguration':{'customJWTAuthorizer':{
        'discoveryUrl':f'https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration',
        'allowedAudience':[api],
        # Entra v2 uses azp for client identity. Enforce azp explicitly in trusted policy code.
        'allowedScopes':[scope],
      }}
    }
