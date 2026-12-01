"""Deterministic, offline Entra -> AgentCore authorizer contract.

Does NOT parse or trust unverified access tokens.
"""
from dataclasses import dataclass
from uuid import UUID
import re


def normalize_guid(raw: str) -> str:
    normalized = str(UUID(str(raw)))
    if normalized == '00000000-0000-0000-0000-000000000000':
        raise ValueError('All-zero GUID is not permitted')
    return normalized


@dataclass(frozen=True)
class GatewayIdentitySettings:
    tenant_id: str
    api_client_id: str
    scope: str = 'MCP.Access'

    def __post_init__(self):
        object.__setattr__(self, 'tenant_id', normalize_guid(self.tenant_id))
        object.__setattr__(self, 'api_client_id', normalize_guid(self.api_client_id))
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9._-]{0,99}', self.scope):
            raise ValueError('Invalid delegated scope')

    @property
    def discovery_url(self):
        return f'https://login.microsoftonline.com/{self.tenant_id}/v2.0/.well-known/openid-configuration'

    @property
    def issuer(self):
        return f'https://login.microsoftonline.com/{self.tenant_id}/v2.0'

    def configuration(self):
        return {
            'authorizerType': 'CUSTOM_JWT',
            'authorizerConfiguration': {'customJWTAuthorizer': {
                'discoveryUrl': self.discovery_url,
                'allowedAudience': [self.api_client_id],
                'allowedScopes': [self.scope],
            }},
        }
