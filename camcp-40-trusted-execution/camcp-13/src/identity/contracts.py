"""CAMCP-2 identity boundary. Only construct from cryptographically verified claims."""
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Any
from uuid import UUID

class EntraRole(str, Enum):
    MCP_READER = "MCP_Reader"
    MCP_DEVELOPER = "MCP_Developer"
    MCP_ADMIN = "MCP_Admin"

class IdentityError(ValueError):
    pass

@dataclass(frozen=True)
class IdentityContext:
    tenant_id: str
    object_id: str
    client_id: str
    roles: tuple[EntraRole, ...]
    delegated_scopes: tuple[str, ...]
    token_subject: str


def _uuid(value: object, field: str) -> str:
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError) as e:
        raise IdentityError(f"Missing or invalid {field}") from e


def from_verified_claims(claims: Mapping[str, Any], *, tenant_id: str,
                         allowed_client_ids: set[str], required_scope: str = 'MCP.Access') -> IdentityContext:
    """Requires preverified signature, issuer, expiry, and API audience upstream.

    DOES NOT validate JWT cryptography; never call on decoded, unverified user input.
    """
    expected_tenant = _uuid(tenant_id, 'expected tenant')
    actual_tenant = _uuid(claims.get('tid'), 'tid')
    if actual_tenant != expected_tenant:
        raise IdentityError('Tenant mismatch')
    client = _uuid(claims.get('azp'), 'azp')
    allowed = {_uuid(v,'client') for v in allowed_client_ids}
    if client not in allowed:
        raise IdentityError('Unapproved client application')
    scopes = tuple(str(claims.get('scp') or '').split())
    if required_scope not in scopes:
        raise IdentityError('Required delegated scope missing')
    raw_roles = claims.get('roles')
    if not isinstance(raw_roles, list):
        raise IdentityError('App role assignment missing')
    accepted = tuple(sorted({EntraRole(v) for v in raw_roles if v in EntraRole._value2member_map_}, key=lambda r:r.value))
    if not accepted:
        raise IdentityError('No authorized application role')
    oid = _uuid(claims.get('oid'), 'oid')
    sub = claims.get('sub')
    if not isinstance(sub,str) or not sub:
        raise IdentityError('Missing sub claim')
    if claims.get('idtyp') == 'app':
        raise IdentityError('Application token used in user-delegated flow')
    return IdentityContext(expected_tenant,oid,client,accepted,scopes,sub)
