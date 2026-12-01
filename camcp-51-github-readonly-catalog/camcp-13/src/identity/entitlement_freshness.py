"""CAMCP-25 current-role authorization; NOT wired to AgentCore yet."""
from dataclasses import dataclass
from time import monotonic
from typing import Callable, FrozenSet, Mapping
from .verified_principal import VerifiedPrincipal, ROLE_NAMES, guid

class EntitlementDenied(PermissionError):
    pass

@dataclass(frozen=True)
class FreshEntitlement:
    principal: VerifiedPrincipal
    effective_roles: FrozenSet[str]
    checked_at: float

class FreshnessGate:
    """Trust only CAMCP-24 principals; refresh roles and check deny marker.

    revocation_reader MUST access a strongly consistent trusted store on every
    call. assignment_reader MUST query approved Graph data, not token claims.
    """
    def __init__(self, *, assignment_reader: Callable, revocation_reader: Callable,
                 ttl_seconds: int = 30, clock: Callable = monotonic):
        if not callable(assignment_reader) or not callable(revocation_reader):
            raise ValueError('Both readers are required')
        if type(ttl_seconds) is not int or not 0 <= ttl_seconds <= 60:
            raise ValueError('TTL outside policy')
        self.assignment_reader = assignment_reader
        self.revocation_reader = revocation_reader
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self.cache = {}

    def invalidate(self, tenant_id: str, user_oid: str):
        self.cache.pop((guid(tenant_id), guid(user_oid)), None)

    def authorize(self, principal: VerifiedPrincipal, *, sensitive=False):
        if not isinstance(principal, VerifiedPrincipal) or principal.identity_kind != 'delegated_user':
            raise EntitlementDenied('Access denied')
        key = (guid(principal.tenant_id), guid(principal.user_object_id))
        try:
            marker = self.revocation_reader(*key)
            if type(marker) is not bool or marker:
                raise EntitlementDenied('Access denied')
            now = self.clock()
            cached = self.cache.get(key)
            if sensitive or not self.ttl_seconds or cached is None or now >= cached[0]:
                result = self.assignment_reader(*key)
                if not isinstance(result, (set, frozenset)) or not all(isinstance(v, str) for v in result):
                    raise EntitlementDenied('Access denied')
                if not result.issubset(ROLE_NAMES):
                    raise EntitlementDenied('Access denied')
                roles = frozenset(result)
                self.cache[key] = (now + self.ttl_seconds, roles)
            else:
                roles = cached[1]
            effective = frozenset(roles.intersection(principal.roles))
            if not effective:
                raise EntitlementDenied('Access denied')
            return FreshEntitlement(principal, effective, now)
        except Exception as exc:
            raise EntitlementDenied('Access denied') from exc

class GraphAssignmentReader:
    """Translate Graph app-role assignments to current CAMCP role names.

    fetch_page accepts a pinned Graph URL, returns parsed JSON, and must use
    a dedicated approved Graph credential. No bearer token is stored here.
    """
    ROOT = 'https://graph.microsoft.com/v1.0'
    def __init__(self, *, resource_sp_id: str, role_ids: Mapping[str,str],
                 fetch_page: Callable, max_pages: int = 25):
        self.resource_sp_id = guid(resource_sp_id)
        if not role_ids or set(role_ids) - ROLE_NAMES:
            raise ValueError('Invalid role map')
        self.ids = {guid(v): k for k,v in role_ids.items()}
        if len(self.ids) != len(role_ids) or not callable(fetch_page):
            raise ValueError('Invalid Graph adapter')
        if type(max_pages) is not int or not 1 <= max_pages <= 50:
            raise ValueError('Invalid max pages')
        self.fetch_page = fetch_page
        self.max_pages = max_pages

    def __call__(self, tenant_id: str, user_oid: str):
        guid(tenant_id)
        url = f'{self.ROOT}/users/{guid(user_oid)}/appRoleAssignments?$count=true'
        seen, roles = set(), set()
        for _ in range(self.max_pages):
            if not url.startswith(self.ROOT + '/') or url in seen:
                raise EntitlementDenied('Access denied')
            seen.add(url)
            body = self.fetch_page(url)
            if not isinstance(body, dict) or not isinstance(body.get('value'), list):
                raise EntitlementDenied('Access denied')
            for item in body['value']:
                if not isinstance(item, dict):
                    raise EntitlementDenied('Access denied')
                if guid(item.get('resourceId')) == self.resource_sp_id:
                    role_id = guid(item.get('appRoleId'))
                    if role_id not in self.ids:
                        raise EntitlementDenied('Access denied')
                    roles.add(self.ids[role_id])
            url = body.get('@odata.nextLink')
            if url is None:
                return frozenset(roles)
            if not isinstance(url, str) or not url.startswith(self.ROOT + '/'):
                raise EntitlementDenied('Access denied')
        raise EntitlementDenied('Access denied')
