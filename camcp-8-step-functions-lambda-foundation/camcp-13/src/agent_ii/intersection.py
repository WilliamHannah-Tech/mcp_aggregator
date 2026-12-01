"""CAMCP-37: policy intersection. LOCAL REFERENCE ONLY, not an enforcement service.

The caller must be a protected authorization adapter. Never accept policy snapshots,
FreshEntitlement, ResolvedClassification or provider inventory directly from MCP JSON.
"""
from dataclasses import dataclass
from enum import Enum
from typing import FrozenSet
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.agent_ii.contracts import AIRoute, PolicyEffect, RoutingStatus, PolicyDecision
from src.agent_ii.contract_boundary import (ApprovedPolicySnapshot, TrustedProviderSnapshot,
    UntrustedToolIntent, bind_trusted_request, TrustedClassification)
from src.agent_ii.classification import ResolvedClassification
from src.agent_ii.engine import evaluate, PREFERENCE_ROUTES
from src.identity.entitlement_freshness import FreshEntitlement


class IntersectionDenied(PermissionError):
    """Authorization failure; external responses should be generic."""


class TenantPolicy(BaseModel):
    """An authenticated organization registry supplies these restrictions."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    tenant_id: str = Field(min_length=1, max_length=80, pattern=r'^[A-Za-z0-9_-]+$')
    version: str = Field(min_length=1, max_length=80)
    allowed_tools: FrozenSet[str]
    allowed_capabilities: FrozenSet[str]
    allowed_routes: FrozenSet[AIRoute]
    denied_tools: FrozenSet[str] = frozenset()
    role_tools: dict[str, FrozenSet[str]]

    @model_validator(mode='after')
    def valid_bindings(self):
        if self.denied_tools & self.allowed_tools:
            # Deny overrides should not appear in allow inventory at publication.
            raise ValueError('Contradictory tenant policy')
        if any(k not in {'MCP_Reader', 'MCP_Developer', 'MCP_Admin'}
               or not v.issubset(self.allowed_tools) for k,v in self.role_tools.items()):
            raise ValueError('Invalid tenant role grant')
        return self


@dataclass(frozen=True)
class IntersectionResult:
    decision: PolicyDecision
    organization_policy_digest: str
    tenant_policy_version: str
    classification_lineage_digest: str
    provider_inventory_version: str
    # Informational only: this object is NEVER a bearer-like execution permit.


def intersect(*, intent: UntrustedToolIntent, entitlement: FreshEntitlement,
              classification: ResolvedClassification, providers: TrustedProviderSnapshot,
              organization: ApprovedPolicySnapshot, tenant_policy: TenantPolicy) -> IntersectionResult:
    """Compute the intersection of all trust-root inputs. Fail closed on any doubt.

    Caller must verify signed JWT, current Graph assignment, revocation, authoritative
    classification and registry-sourced policy on EVERY privileged execution path.
    """
    if (type(intent) is not UntrustedToolIntent or type(entitlement) is not FreshEntitlement
        or type(classification) is not ResolvedClassification
        or type(providers) is not TrustedProviderSnapshot
        or type(organization) is not ApprovedPolicySnapshot
        or type(tenant_policy) is not TenantPolicy):
        raise IntersectionDenied('Access denied')
    try:
        principal = entitlement.principal
        if (principal.identity_kind != 'delegated_user'
            or principal.tenant_id != classification.tenant_id
            or principal.tenant_id != tenant_policy.tenant_id):
            raise IntersectionDenied('Access denied')
        if not entitlement.effective_roles or not entitlement.effective_roles.issubset(principal.roles):
            raise IntersectionDenied('Access denied')
        org = organization.load()
        if intent.requested_tool in tenant_policy.denied_tools:
            raise IntersectionDenied('Access denied')
        if (intent.requested_tool not in tenant_policy.allowed_tools
            or intent.capability not in tenant_policy.allowed_capabilities
            or not any(intent.requested_tool in tenant_policy.role_tools.get(role, frozenset())
                       for role in entitlement.effective_roles)):
            raise IntersectionDenied('Access denied')
        route_inventory = frozenset(providers.available_routes & tenant_policy.allowed_routes)
        # User-selected preference can narrow allowed routes but never expand them.
        route_inventory &= PREFERENCE_ROUTES[intent.preference]
        scoped_providers = TrustedProviderSnapshot(available_routes=route_inventory,
                                                    inventory_version=providers.inventory_version)
        req = bind_trusted_request(intent=intent, entitlement=entitlement,
                                   classification=classification.to_trusted_classification(),
                                   providers=scoped_providers)
        decision = evaluate(req, org)
        return IntersectionResult(decision=decision,
                                  organization_policy_digest=organization.sha256_hex,
                                  tenant_policy_version=tenant_policy.version,
                                  classification_lineage_digest=classification.lineage_digest,
                                  provider_inventory_version=providers.inventory_version)
    except IntersectionDenied:
        raise
    except Exception as exc:
        raise IntersectionDenied('Access denied') from exc


def execution_allowed(result: IntersectionResult) -> bool:
    """RESTRICT and INDETERMINATE do not authorize execution."""
    if type(result) is not IntersectionResult:
        return False
    return result.decision.effect == PolicyEffect.ALLOW and result.decision.routing_status == RoutingStatus.SELECTED
