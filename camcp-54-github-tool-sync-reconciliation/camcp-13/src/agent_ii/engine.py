"""Deterministic, deny-by-default Agent II reference evaluator.

IMPORTANT: this evaluator is NOT installed on AgentCore/Cedar or the SQS worker.
Call only with a verified principal and CURRENT effective entitlement produced by
CAMCP-24/25 trusted adapters; never deserialize a client-supplied PolicyRequest
as proof of identity. Tool permissions still enforced separately at the Gateway.
"""
from .contracts import (
 AIRoute, DataClassification, UserRoutePreference, PolicyEffect,
 RoutingStatus, FallbackStrategy, PolicyRequest, OrganizationPolicy, PolicyDecision)

ROUTE_ORDER=(AIRoute.COMPANY_ONPREM_LLM,AIRoute.COMPANY_CLOUD_LLM,AIRoute.EXTERNAL_FM)

CLASSIFICATION_ROUTES={
 **{DataClassification(f"E{i}"): frozenset(AIRoute) for i in range(1,7)},
 DataClassification.E7: frozenset({AIRoute.COMPANY_CLOUD_LLM,AIRoute.COMPANY_ONPREM_LLM}),
 DataClassification.E8: frozenset({AIRoute.COMPANY_ONPREM_LLM}),
 DataClassification.E9: frozenset({AIRoute.COMPANY_ONPREM_LLM}),
}
PREFERENCE_ROUTES={
 UserRoutePreference.ORGANIZATION_DEFAULT:frozenset(AIRoute),
 UserRoutePreference.COMPANY_ONLY:frozenset({AIRoute.COMPANY_CLOUD_LLM,AIRoute.COMPANY_ONPREM_LLM}),
 UserRoutePreference.ONPREM_ONLY:frozenset({AIRoute.COMPANY_ONPREM_LLM}),
}

def evaluate(req:PolicyRequest, org:OrganizationPolicy)->PolicyDecision:
    def result(effect, status, reason, route=None, obligations=(), considered=()):
        return PolicyDecision(policy_version=org.version,request_id=req.request_id,effect=effect,
          routing_status=status,selected_route=route,reason_code=reason,
          obligations=tuple(obligations),considered_routes=tuple(considered))
    try:
        if req.requested_tool not in org.allowed_tools:
            return result(PolicyEffect.DENY,RoutingStatus.BLOCKED,"TOOL_NOT_IN_INVENTORY")
        if req.capability not in org.allowed_capabilities or req.capability not in org.tool_capabilities.get(req.requested_tool,frozenset()):
            return result(PolicyEffect.DENY,RoutingStatus.BLOCKED,"CAPABILITY_NOT_PERMITTED")
        if not any(req.requested_tool in org.role_tools.get(role,frozenset()) for role in req.effective_roles):
            return result(PolicyEffect.DENY,RoutingStatus.BLOCKED,"ROLE_TOOL_DENIED")
        candidates=(org.allowed_routes & CLASSIFICATION_ROUTES[req.classification] & PREFERENCE_ROUTES[req.preference] & req.available_routes)
        ordered=tuple(r for r in ROUTE_ORDER if r in candidates)
        if not ordered:
            return result(PolicyEffect.DENY,RoutingStatus.NO_VIABLE_ROUTE,"NO_AUTHORIZED_AVAILABLE_ROUTE")
        if req.preferred_route is not None:
            if req.preferred_route in candidates:
                selected=req.preferred_route
            elif req.fallback==FallbackStrategy.NEXT_VIABLE:
                selected=ordered[0]
            else:
                return result(PolicyEffect.DENY,RoutingStatus.BLOCKED,"PREFERRED_ROUTE_UNAVAILABLE",considered=ordered)
        else:
            selected=ordered[0]
        obligations=("AUDIT_DECISION","REDACT_SECRETS")
        restricted=req.requested_tool in org.restricted_tools or req.classification in (DataClassification.E7,DataClassification.E8,DataClassification.E9)
        if req.classification in (DataClassification.E8,DataClassification.E9):
            obligations+=("ONPREM_ONLY","PROHIBIT_EXTERNAL_EGRESS")
        elif req.classification==DataClassification.E7:
            obligations+=("COMPANY_INFERENCE_ONLY",)
        if req.requested_tool in org.restricted_tools:
            obligations+=("REQUIRE_APPROVAL",)
        return result(PolicyEffect.RESTRICT if restricted else PolicyEffect.ALLOW,
          RoutingStatus.SELECTED,"AUTHORIZED_WITH_OBLIGATIONS" if restricted else "AUTHORIZED",
          route=selected, obligations=obligations,considered=ordered)
    except (ValueError, TypeError, KeyError, AttributeError):
        return result(PolicyEffect.INDETERMINATE,RoutingStatus.BLOCKED,"EVALUATION_ERROR")

def enforce(decision:PolicyDecision, fulfilled_obligations:frozenset[str]=frozenset())->AIRoute:
    """Restriction is NOT permission until all obligations are enforced."""
    if decision.effect==PolicyEffect.ALLOW and decision.routing_status==RoutingStatus.SELECTED and decision.selected_route:
        return decision.selected_route
    if (decision.effect==PolicyEffect.RESTRICT and decision.routing_status==RoutingStatus.SELECTED
         and decision.selected_route and set(decision.obligations).issubset(fulfilled_obligations)):
        return decision.selected_route
    raise PermissionError("Policy denied or unmet obligations")
