"""CAMCP-48: offline reference for request-bound downstream credential isolation.

Only IAM-isolated service code can implement ProtectedIsolationSource. Python model
instances and callback names do NOT authenticate their provenance. This file
never reads, returns, or forwards an access/refresh token.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import GrantMode, TrustDenied, TrustState
from .contract_v1 import RegistryContractV1, safe_endpoint
from .gateway_binding import ApprovedGatewayBinding

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_OPERATION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$')
_SCOPE = re.compile(r'^[A-Za-z0-9._:/-]{1,150}$')

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class SubjectKind(str, Enum):
    USER = 'USER'
    WORKLOAD = 'WORKLOAD'

class DownstreamIntent(Strict):
    """Sole client/queue message input; no principal, tenant, provider, route or tokens."""
    target_id: str
    operation_ref: str
    requested_scopes: tuple[str, ...] = ()

    @model_validator(mode='after')
    def validate_intent(self):
        if (not _ID.fullmatch(self.target_id) or not _OPERATION.fullmatch(self.operation_ref) or
            not self.requested_scopes or len(self.requested_scopes) != len(set(self.requested_scopes)) or
            not all(_SCOPE.fullmatch(x) for x in self.requested_scopes)):
            raise ValueError('invalid intent')
        return self

class CurrentPrincipal(Strict):
    """Protected adapter output, NOT validated by mere Python construction."""
    tenant_id: str
    principal_id: str
    kind: SubjectKind
    currently_authorized: bool
    emergency_revoked: bool
    authorization_revision: int = Field(ge=1)
    authorization_checked_at: int = Field(ge=1)
    approved_targets: tuple[str, ...]

    @model_validator(mode='after')
    def validate_identity(self):
        if not _ID.fullmatch(self.tenant_id) or not _ID.fullmatch(self.principal_id):
            raise ValueError('invalid identity')
        if len(self.approved_targets) != len(set(self.approved_targets)) or not all(_ID.fullmatch(x) for x in self.approved_targets):
            raise ValueError('invalid targets')
        return self

class CredentialAssociation(Strict):
    """Metadata receipt from trusted credential broker; never token values."""
    tenant_id: str
    principal_id: str
    kind: SubjectKind
    target_id: str
    credential_provider_arn: str
    audience: str
    scopes: tuple[str, ...]
    grant: GrantMode
    registry_revision: int = Field(ge=1)
    issued_at: int = Field(ge=1)
    expires_at: int = Field(ge=1)
    association_ref: str
    consent_current: bool

    @model_validator(mode='after')
    def validate_association(self):
        if not all(_ID.fullmatch(x) for x in (self.tenant_id,self.principal_id,self.target_id)):
            raise ValueError('invalid association')
        if (not _OPERATION.fullmatch(self.association_ref) or
            not self.issued_at < self.expires_at or len(self.scopes) != len(set(self.scopes)) or
            not all(_SCOPE.fullmatch(x) for x in self.scopes)):
            raise ValueError('invalid association lifetime or scopes')
        if safe_endpoint(self.audience) != self.audience:
            raise ValueError('unsafe audience')
        return self

class IsolatedCallPlan(Strict):
    """Non-bearer audit/plan output. Must not serve as a durable dispatch permit."""
    operation_sha256: str
    target_id: str
    gateway_arn: str
    scopes: tuple[str, ...]
    registry_revision: int
    authorization_revision: int
    kind: SubjectKind
    grant: GrantMode
    audience: str
    approved_provider_arn: str
    execution_permitted_by_this_plan: bool = False
    broker_exchange_performed: bool = False
    live_egress_verified: bool = False

class ProtectedIsolationSource(Protocol):
    """These methods must be backed by separately authenticated, fresh sources."""
    def current_principal(self, *, execution_ref: str) -> CurrentPrincipal: ...
    def current_contract(self, *, tenant_id: str, target_id: str) -> RegistryContractV1: ...
    def approved_binding(self, *, tenant_id: str, target_id: str) -> ApprovedGatewayBinding: ...
    def credential_association(self, *, tenant_id: str, principal_id: str,
                               target_id: str, kind: SubjectKind) -> CredentialAssociation: ...


def plan_isolated_call(*, execution_ref: str, intent: DownstreamIntent,
                       source: ProtectedIsolationSource,
                       gateway_arn: str, approved_hosts: frozenset[str],
                       approved_authorities: frozenset[str],
                       now_epoch: int | None = None, max_auth_age_seconds: int = 30) -> IsolatedCallPlan:
    """Get fresh server-side identity/registry/provider receipt on EVERY execution/retry.

    There is no client-asserted tenant or principal argument. No tokens, network
    calls or actual AWS IAM enforcement. A production executor MUST recheck before
    separately acquiring credentials, then bind the exact payload and block egress.
    """
    try:
        if (not isinstance(intent, DownstreamIntent) or not isinstance(execution_ref, str) or
            not _OPERATION.fullmatch(execution_ref) or not (1 <= max_auth_age_seconds <= 30)):
            raise ValueError('invalid input')
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        p = source.current_principal(execution_ref=execution_ref)
        if (not isinstance(p, CurrentPrincipal) or p.emergency_revoked or not p.currently_authorized or
            p.authorization_checked_at > now or now-p.authorization_checked_at > max_auth_age_seconds or
            intent.target_id not in p.approved_targets):
            raise ValueError('invalid principal/current entitlement')
        c = source.current_contract(tenant_id=p.tenant_id,target_id=intent.target_id)
        b = source.approved_binding(tenant_id=p.tenant_id,target_id=intent.target_id)
        a = source.credential_association(tenant_id=p.tenant_id,principal_id=p.principal_id,
                                          target_id=intent.target_id,kind=p.kind)
        if not (isinstance(c,RegistryContractV1) and isinstance(b,ApprovedGatewayBinding) and
                isinstance(a,CredentialAssociation)):
            raise ValueError('untrusted source records')
        r = c.record
        if not (r.tenant_id == b.tenant_id == a.tenant_id == p.tenant_id and
                r.target_id == b.target_id == a.target_id == intent.target_id and
                a.principal_id == p.principal_id and a.kind == p.kind and
                r.state == TrustState.ACTIVE and r.approved_at_epoch <= now < r.expires_at_epoch and
                now < b.expires_at_epoch and b.gateway_arn == gateway_arn and
                c.registry_version == r.revision == b.registry_revision == a.registry_revision and
                r.endpoint == b.approved_endpoint == a.audience and
                safe_endpoint(r.endpoint) == r.endpoint and
                r.issuer_authority in approved_authorities and b.approved_by in approved_authorities and
                r.endpoint.split('/')[2].split(':')[0] in approved_hosts):
            raise ValueError('tenant/target/authority/audience/revision mismatch')
        if p.kind is SubjectKind.USER:
            if r.grant != GrantMode.DELEGATED_OAUTH or p.principal_id not in r.approved_subjects:
                raise ValueError('no delegated access')
        elif p.kind is SubjectKind.WORKLOAD:
            if r.grant != GrantMode.SERVICE_OAUTH or r.approved_subjects:
                raise ValueError('no service access')
        else:
            raise ValueError('unknown subject kind')
        if not (r.grant == b.approved_grant == a.grant and r.credential_provider_arn and
                r.credential_provider_arn == b.approved_provider_arn == a.credential_provider_arn and
                a.consent_current and a.issued_at <= now < a.expires_at and
                a.issued_at >= r.approved_at_epoch and
                set(intent.requested_scopes).issubset(set(r.scopes).intersection(b.approved_scopes).intersection(a.scopes))):
            raise ValueError('credential grant, provider, lifetime or scope mismatch')
        operation_sha = hashlib.sha256((execution_ref+'\x00'+intent.operation_ref+'\x00'+intent.target_id).encode()).hexdigest()
        return IsolatedCallPlan(operation_sha256=operation_sha,target_id=intent.target_id,gateway_arn=gateway_arn,
            scopes=tuple(sorted(intent.requested_scopes)),registry_revision=r.revision,
            authorization_revision=p.authorization_revision,kind=p.kind,grant=r.grant,
            audience=r.endpoint,approved_provider_arn=r.credential_provider_arn)
    except Exception:
        raise TrustDenied() from None
