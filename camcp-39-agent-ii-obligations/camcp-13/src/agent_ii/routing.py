"""CAMCP-38: deterministic, fail-closed inference route planning (local reference).

No model invocation is performed. Health/failure observations and trusted policy objects
must be sourced from IAM-isolated adapters, never untrusted MCP/LLM payloads.
"""
from dataclasses import dataclass
from enum import Enum
from typing import FrozenSet
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.agent_ii.contracts import (AIRoute, FallbackStrategy, PolicyDecision,
                                    PolicyEffect, RoutingStatus)
from src.agent_ii.contract_boundary import (ApprovedPolicySnapshot, TrustedProviderSnapshot,
                                            UntrustedToolIntent)
from src.agent_ii.classification import ResolvedClassification
from src.agent_ii.engine import CLASSIFICATION_ROUTES, PREFERENCE_ROUTES, ROUTE_ORDER
from src.agent_ii.intersection import TenantPolicy, IntersectionDenied, intersect
from src.identity.entitlement_freshness import FreshEntitlement

MAX_HEALTH_AGE_SECONDS = 30


class ProviderState(str, Enum):
    AVAILABLE = 'AVAILABLE'
    DEGRADED = 'DEGRADED'
    UNAVAILABLE = 'UNAVAILABLE'
    UNKNOWN = 'UNKNOWN'


class TrustedHealthSnapshot(BaseModel):
    """Trusted inventory checker result. Unknown and degraded providers fail closed."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    inventory_version: str = Field(min_length=1, max_length=80)
    observed_at_epoch: int = Field(ge=1)
    # All enum routes must be explicitly represented; no implicit healthy defaults.
    states: dict[AIRoute, ProviderState]

    @model_validator(mode='after')
    def all_routes_present(self):
        if set(self.states) != set(AIRoute):
            raise ValueError('Every route needs a health observation')
        return self


@dataclass(frozen=True)
class RoutingPlan:
    """Informational-only policy decision, not a bearer-like execution grant."""
    decision: PolicyDecision
    eligible_routes: tuple[AIRoute, ...]
    failed_routes: tuple[AIRoute, ...]
    organization_policy_digest: str
    tenant_policy_version: str
    classification_lineage_digest: str
    provider_inventory_version: str
    health_observed_at_epoch: int
    # Requires an independently authorized executor with CAMCP-39 obligations.


def _deny(intent: UntrustedToolIntent, policy_version: str, reason: str,
          status: RoutingStatus = RoutingStatus.BLOCKED) -> PolicyDecision:
    return PolicyDecision(policy_version=policy_version, request_id=intent.request_id,
                          effect=PolicyEffect.DENY, routing_status=status,
                          selected_route=None, reason_code=reason)


def plan_route(*, intent: UntrustedToolIntent, entitlement: FreshEntitlement,
               classification: ResolvedClassification, providers: TrustedProviderSnapshot,
               health: TrustedHealthSnapshot, organization: ApprovedPolicySnapshot,
               tenant_policy: TenantPolicy, now_epoch: int,
               failed_routes: FrozenSet[AIRoute] = frozenset()) -> RoutingPlan:
    """Re-evaluate the full trust intersection after each provider failure.

    The trusted executor owns `failed_routes`. If a previously selected provider
    fails, it MUST recheck fresh roles, emergency revoke, classification and
    policy before calling this planner again, and must NEVER promote a route
    outside the original classification/organization/tenant restrictions.

    This function does not itself refresh any source, nor execute inference.
    """
    if (type(intent) is not UntrustedToolIntent or type(entitlement) is not FreshEntitlement
        or type(classification) is not ResolvedClassification
        or type(providers) is not TrustedProviderSnapshot
        or type(health) is not TrustedHealthSnapshot
        or type(organization) is not ApprovedPolicySnapshot
        or type(tenant_policy) is not TenantPolicy
        or type(now_epoch) is not int or type(failed_routes) is not frozenset
        or any(type(r) is not AIRoute for r in failed_routes)):
        raise IntersectionDenied('Access denied')
    try:
        org = organization.load()
        # Fail closed before any selected route is considered.
        if (health.inventory_version != providers.inventory_version
            or now_epoch < health.observed_at_epoch
            or now_epoch - health.observed_at_epoch > MAX_HEALTH_AGE_SECONDS):
            raise IntersectionDenied('Access denied')
        if failed_routes and intent.fallback == FallbackStrategy.NONE:
            # Never retry/fallback implicitly after a failed attempt.
            result = intersect(intent=intent, entitlement=entitlement, classification=classification,
                               providers=providers, organization=organization, tenant_policy=tenant_policy)
            return RoutingPlan(_deny(intent, result.decision.policy_version, 'FALLBACK_DISABLED'),
                               (), tuple(r for r in ROUTE_ORDER if r in failed_routes),
                               result.organization_policy_digest, result.tenant_policy_version,
                               result.classification_lineage_digest, result.provider_inventory_version,
                               health.observed_at_epoch)
        healthy = frozenset(r for r in AIRoute if health.states[r] == ProviderState.AVAILABLE)
        # Explicit parentheses keep provider failures out of the approved set.
        eligible = ((healthy & providers.available_routes & org.allowed_routes
                     & tenant_policy.allowed_routes & CLASSIFICATION_ROUTES[classification.label]
                     & PREFERENCE_ROUTES[intent.preference]) - failed_routes)
        filtered = TrustedProviderSnapshot(available_routes=eligible,
                                           inventory_version=providers.inventory_version)
        result = intersect(intent=intent, entitlement=entitlement, classification=classification,
                           providers=filtered, organization=organization, tenant_policy=tenant_policy)
        decision = result.decision
        ordered = tuple(r for r in ROUTE_ORDER if r in eligible)
        if decision.selected_route is not None and decision.selected_route not in ordered:
            raise IntersectionDenied('Access denied')
        # If a provider fails and no alternative survives, deny with a stable reason.
        if failed_routes and decision.routing_status == RoutingStatus.NO_VIABLE_ROUTE:
            decision = _deny(intent, decision.policy_version, 'NO_SAFE_FALLBACK', RoutingStatus.NO_VIABLE_ROUTE)
        return RoutingPlan(decision=decision, eligible_routes=ordered,
                           failed_routes=tuple(r for r in ROUTE_ORDER if r in failed_routes),
                           organization_policy_digest=result.organization_policy_digest,
                           tenant_policy_version=result.tenant_policy_version,
                           classification_lineage_digest=result.classification_lineage_digest,
                           provider_inventory_version=result.provider_inventory_version,
                           health_observed_at_epoch=health.observed_at_epoch)
    except IntersectionDenied:
        raise
    except Exception as exc:
        raise IntersectionDenied('Access denied') from exc
