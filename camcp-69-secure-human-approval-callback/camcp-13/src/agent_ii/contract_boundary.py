"""CAMCP-35: versioned Agent II boundary and deterministic wire-format helpers.

Security invariant: network JSON is never an authoritative identity or label.
Only IAM-isolated, verified CAMCP-24/25 adapters may call bind_trusted_request.
This Python type check is defense in depth, not an unforgeable proof of trust.
"""
from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
from typing import FrozenSet
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from src.identity.entitlement_freshness import FreshEntitlement
from src.agent_ii.contracts import (
    AIRoute, DataClassification, FallbackStrategy, OrganizationPolicy,
    PolicyDecision, PolicyEffect, PolicyRequest, RoutingStatus,
    UserRoutePreference,
)

CONTRACT_VERSION = 'camcp.agent-ii.v1'


class ClassificationAuthority(str, Enum):
    GOVERNANCE_REGISTRY = 'GOVERNANCE_REGISTRY'
    TRUSTED_DATA_CATALOG = 'TRUSTED_DATA_CATALOG'


@dataclass(frozen=True)
class TrustedClassification:
    """Supplied by a protected classifier, NEVER from MCP client JSON.

    Classification authenticity/source-provenance checks belong to CAMCP-36.
    """
    label: DataClassification
    authority: ClassificationAuthority
    reference: str


class UntrustedToolIntent(BaseModel):
    """Permitted user-supplied fields. The identity and data class are absent."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    request_id: str = Field(min_length=8, max_length=120, pattern=r'^[A-Za-z0-9_-]+$')
    requested_tool: str = Field(min_length=1, max_length=150, pattern=r'^[A-Za-z0-9_.:-]+___[A-Za-z0-9_.:-]+$')
    capability: str = Field(min_length=1, max_length=100, pattern=r'^[A-Za-z0-9_.:-]+$')
    preference: UserRoutePreference = UserRoutePreference.ORGANIZATION_DEFAULT
    fallback: FallbackStrategy = FallbackStrategy.NONE
    preferred_route: AIRoute | None = None


class TrustedProviderSnapshot(BaseModel):
    """Trusted inventory: available routes are not selectable via user request."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    available_routes: FrozenSet[AIRoute]
    inventory_version: str = Field(min_length=1, max_length=80, pattern=r'^[A-Za-z0-9_.:-]+$')


class DecisionWireV1(BaseModel):
    """Stable external decision contract; no subject, bearer, prompt or raw content."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    schema_version: str = Field(default=CONTRACT_VERSION, frozen=True)
    policy_version: str = Field(min_length=1, max_length=80)
    request_id: str = Field(min_length=8, max_length=120, pattern=r'^[A-Za-z0-9_-]+$')
    effect: PolicyEffect
    routing_status: RoutingStatus
    selected_route: AIRoute | None = None
    reason_code: str = Field(min_length=1, max_length=100, pattern=r'^[A-Z0-9_]+$')
    obligations: tuple[str, ...] = ()
    considered_routes: tuple[AIRoute, ...] = ()

    @model_validator(mode='after')
    def security_invariants(self):
        if self.schema_version != CONTRACT_VERSION:
            raise ValueError('Unsupported decision contract version')
        if len(self.obligations) != len(set(self.obligations)):
            raise ValueError('Repeated obligation')
        if any(not o or len(o) > 80 or not o.replace('_', '').isalnum() or o != o.upper() for o in self.obligations):
            raise ValueError('Invalid obligation identifier')
        if len(self.considered_routes) != len(set(self.considered_routes)):
            raise ValueError('Repeated route')
        if self.effect in (PolicyEffect.DENY, PolicyEffect.INDETERMINATE):
            if self.selected_route is not None or self.routing_status == RoutingStatus.SELECTED:
                raise ValueError('Denied/indeterminate decision cannot select a route')
        if self.routing_status == RoutingStatus.SELECTED:
            if self.effect not in (PolicyEffect.ALLOW, PolicyEffect.RESTRICT) or self.selected_route is None:
                raise ValueError('Selected route requires ALLOW or RESTRICT')
            if self.selected_route not in self.considered_routes:
                raise ValueError('Selected route must be considered')
        elif self.selected_route is not None:
            raise ValueError('Nonselected decisions cannot contain a route')
        if self.routing_status == RoutingStatus.NO_VIABLE_ROUTE and self.effect != PolicyEffect.DENY:
            raise ValueError('No viable route must deny')
        if self.effect == PolicyEffect.RESTRICT and not self.obligations:
            raise ValueError('Restricted decision requires obligations')
        return self


def bind_trusted_request(*, intent: UntrustedToolIntent,
                         entitlement: FreshEntitlement,
                         classification: TrustedClassification,
                         providers: TrustedProviderSnapshot) -> PolicyRequest:
    """Called ONLY inside trusted pre-tool authorization service.

    This binder does not verify Graph or classify data. It consumes outputs
    of their trusted adapters and fails closed on invalid/empty inputs.
    """
    if type(intent) is not UntrustedToolIntent or type(entitlement) is not FreshEntitlement:
        raise PermissionError('Untrusted policy input')
    if type(classification) is not TrustedClassification or type(providers) is not TrustedProviderSnapshot:
        raise PermissionError('Untrusted policy input')
    principal = entitlement.principal
    if principal.identity_kind != 'delegated_user' or not principal.tenant_id or not principal.user_object_id:
        raise PermissionError('Untrusted principal')
    if not entitlement.effective_roles or not entitlement.effective_roles.issubset(principal.roles):
        raise PermissionError('Invalid entitlement')
    if not isinstance(classification.label, DataClassification) or not isinstance(classification.authority, ClassificationAuthority):
        raise PermissionError('Untrusted classification')
    if not isinstance(classification.reference, str) or not 1 <= len(classification.reference) <= 160:
        raise PermissionError('Invalid classification reference')
    return PolicyRequest(
        request_id=intent.request_id,
        verified_principal_id=f'{principal.tenant_id}:{principal.user_object_id}',
        effective_roles=entitlement.effective_roles,
        classification=classification.label,
        requested_tool=intent.requested_tool,
        capability=intent.capability,
        preference=intent.preference,
        fallback=intent.fallback,
        preferred_route=intent.preferred_route,
        available_routes=providers.available_routes,
    )


def decision_to_wire(decision: PolicyDecision) -> DecisionWireV1:
    """Normalize model output and validate invariants before transmitting."""
    if type(decision) is not PolicyDecision:
        raise TypeError('Expected trusted evaluator PolicyDecision')
    # Use dump mode python so enums remain typed during Pydantic validation.
    return DecisionWireV1.model_validate({**decision.model_dump(mode='python'),
                                          'schema_version': CONTRACT_VERSION})


def canonical_json(model: BaseModel) -> str:
    """Stable JSON encoding for nonsecret policy evidence; no lossy default=str."""
    if not isinstance(model, (DecisionWireV1, OrganizationPolicy)):
        raise TypeError('Unsupported wire object')
    def normalize(value):
        if isinstance(value, Enum):
            return value.value
        if isinstance(value, (set, frozenset)):
            return sorted((normalize(item) for item in value), key=lambda x: json.dumps(x, sort_keys=True))
        if isinstance(value, (list, tuple)):
            return [normalize(item) for item in value]
        if isinstance(value, dict):
            return {str(k): normalize(v) for k,v in value.items()}
        return value
    return json.dumps(normalize(model.model_dump(mode='python')), ensure_ascii=True, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)


def policy_digest(policy: OrganizationPolicy) -> str:
    return sha256(canonical_json(policy).encode('utf-8')).hexdigest()


def read_decision_wire(raw: str) -> DecisionWireV1:
    """For audit/display only. A received decision is NOT an execution permit."""
    if not isinstance(raw, str) or len(raw) > 32_768:
        raise ValueError('Invalid wire payload')
    return DecisionWireV1.model_validate_json(raw)


@dataclass(frozen=True)
class ApprovedPolicySnapshot:
    """Deep-copy-by-value policy snapshot; never retain mutable model dictionaries.

    Hash alone is an integrity check, NOT a digital signature or deployment approval.
    Caller must source the policy from an approved, authenticated registry.
    """
    canonical_payload: str
    sha256_hex: str

    @classmethod
    def from_approved_policy(cls, policy: OrganizationPolicy) -> 'ApprovedPolicySnapshot':
        if type(policy) is not OrganizationPolicy:
            raise TypeError('Requires trusted OrganizationPolicy')
        payload = canonical_json(policy)
        return cls(payload, sha256(payload.encode('utf-8')).hexdigest())

    def load(self) -> OrganizationPolicy:
        if sha256(self.canonical_payload.encode('utf-8')).hexdigest() != self.sha256_hex:
            raise PermissionError('Policy snapshot integrity failure')
        return OrganizationPolicy.model_validate_json(self.canonical_payload)
