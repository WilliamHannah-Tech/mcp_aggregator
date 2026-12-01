"""CAMCP-24: verify raw Entra access JWT before deriving a policy principal.

Entry point: EntraTokenVerifier.authenticate(raw_bearer). Never accept client-provided
JSON claims as a principal. Deployment must put this inside an IAM-protected
trusted authorization boundary; this code is not automatically wired to AgentCore.
"""
from dataclasses import dataclass
from typing import FrozenSet
from uuid import UUID
import jwt
from jwt import PyJWKClient
from jwt.exceptions import PyJWTError


class AuthenticationDenied(ValueError):
    """Intentionally generic; do not reveal the reason or bearer token."""


def guid(value):
    if not isinstance(value, str):
        raise ValueError('Invalid GUID')
    result = str(UUID(value))
    if result == '00000000-0000-0000-0000-000000000000':
        raise ValueError('Zero GUID')
    return result


ROLE_NAMES = frozenset({'MCP_Reader', 'MCP_Developer', 'MCP_Admin'})


@dataclass(frozen=True)
class VerifiedPrincipal:
    """Opaque, sanitized authorization input; contains NO JWT or secrets."""
    tenant_id: str
    user_object_id: str
    client_app_id: str
    subject: str
    roles: FrozenSet[str]
    scopes: FrozenSet[str]
    issuer: str
    audience: str
    expires_at: int
    identity_kind: str = 'delegated_user'

    def has_role(self, role: str) -> bool:
        return role in self.roles


class EntraTokenVerifier:
    """Signature/issuer/audience/time validation and fail-closed entitlement gate.

    `jwks_client` injection is for offline tests only; production MUST use the
    trusted Microsoft OIDC JWKS endpoint and must not use URL/keys from a token.
    """
    def __init__(self, *, tenant_id: str, api_app_id: str,
                 allowed_client_ids: set[str], scope: str = 'MCP.Access',
                 jwks_client=None, leeway_seconds: int = 30):
        self.tenant_id = guid(tenant_id)
        self.api_app_id = guid(api_app_id)
        self.allowed_client_ids = frozenset(guid(x) for x in allowed_client_ids)
        if not self.allowed_client_ids:
            raise ValueError('At least one explicitly approved client is required')
        if not scope or any(ch.isspace() for ch in scope):
            raise ValueError('One delegated scope required')
        if not isinstance(leeway_seconds, int) or not 0 <= leeway_seconds <= 60:
            raise ValueError('Clock skew must be between 0 and 60 seconds')
        self.scope = scope
        self.leeway_seconds = leeway_seconds
        self.issuer = f'https://login.microsoftonline.com/{self.tenant_id}/v2.0'
        self.jwks_url = f'https://login.microsoftonline.com/{self.tenant_id}/discovery/v2.0/keys'
        self.jwks_client = jwks_client or PyJWKClient(
            self.jwks_url, cache_jwk_set=True, lifespan=300, timeout=5)

    def authenticate(self, bearer_token: str) -> VerifiedPrincipal:
        if not isinstance(bearer_token, str) or not bearer_token or len(bearer_token) > 16384:
            raise AuthenticationDenied('Access denied')
        if bearer_token.startswith('Bearer ') or bearer_token.count('.') != 2:
            raise AuthenticationDenied('Access denied')
        try:
            signing_key = self.jwks_client.get_signing_key_from_jwt(bearer_token)
            claims = jwt.decode(
                bearer_token,
                signing_key.key,
                algorithms=['RS256'],
                audience=self.api_app_id,
                issuer=self.issuer,
                leeway=self.leeway_seconds,
                options={'require': ['iss','aud','exp','nbf','iat','tid','oid','azp','scp','roles','sub','ver']},
            )
            if claims['ver'] != '2.0' or guid(claims['tid']) != self.tenant_id:
                raise AuthenticationDenied('Access denied')
            if claims.get('idtyp') == 'app':
                raise AuthenticationDenied('Access denied')
            client_app_id = guid(claims['azp'])
            if client_app_id not in self.allowed_client_ids:
                raise AuthenticationDenied('Access denied')
            scopes_raw = claims['scp']
            if not isinstance(scopes_raw, str):
                raise AuthenticationDenied('Access denied')
            scopes = frozenset(scopes_raw.split())
            if self.scope not in scopes:
                raise AuthenticationDenied('Access denied')
            roles_raw = claims['roles']
            if not isinstance(roles_raw, list) or not all(isinstance(r, str) for r in roles_raw):
                raise AuthenticationDenied('Access denied')
            roles = frozenset(roles_raw).intersection(ROLE_NAMES)
            if not roles:
                raise AuthenticationDenied('Access denied')
            subject = claims['sub']
            if not isinstance(subject, str) or not subject or len(subject) > 256:
                raise AuthenticationDenied('Access denied')
            expires_at = claims['exp']
            if type(expires_at) is not int:
                raise AuthenticationDenied('Access denied')
            return VerifiedPrincipal(
                tenant_id=self.tenant_id,
                user_object_id=guid(claims['oid']),
                client_app_id=client_app_id,
                subject=subject,
                roles=roles,
                scopes=scopes,
                issuer=self.issuer,
                audience=self.api_app_id,
                expires_at=expires_at,
            )
        except (PyJWTError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise AuthenticationDenied('Access denied') from exc


def sanitized_principal(principal: VerifiedPrincipal) -> dict:
    """For policy input ONLY; do not log sub/object ID or any bearer token."""
    if not isinstance(principal, VerifiedPrincipal):
        raise AuthenticationDenied('Access denied')
    return {
        'tenant_id': principal.tenant_id,
        'user_object_id': principal.user_object_id,
        'client_app_id': principal.client_app_id,
        'roles': sorted(principal.roles),
        'identity_kind': principal.identity_kind,
    }
