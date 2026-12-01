"""CAMCP-76 trusted model routing registry. OFFLINE policy review only.

This module never initializes a model, queries an LLM, connects to cloud, or grants
permission to execute. Typed source facts require an authenticated IAM-isolated adapter.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .route_foundation import Classification, LEVEL, RouteKind, RouteIntent, ProtectedRouteSource, ProtectedRoute, _revalidated, select_route

KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
REGION = re.compile(r"[a-z]{2}-[a-z]+-\d\Z")

class ModelPolicyDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

class ModelIntent(Strict):
    """Caller can reference an operation; never request provider or authorization."""
    operation_ref: str
    tool_name: str
    tool_args_sha256: str
    requires_planning: bool
    @model_validator(mode="after")
    def valid(self):
        if not KEY.fullmatch(self.operation_ref) or not KEY.fullmatch(self.tool_name) or not SHA.fullmatch(self.tool_args_sha256):
            raise ValueError("invalid operation")
        return self

class RegisteredModel(Strict):
    model_key: str
    provider: Literal["bedrock", "google_vertexai", "local"]
    pinned_model_id: str
    endpoint_id: str
    deployment_region: str
    allowed_environments: tuple[Literal["DEV","STAGING","PROD"], ...]
    max_classification: Classification
    max_output_tokens: int = Field(ge=1, le=16384)
    max_input_tokens: int = Field(ge=1, le=65536)
    max_time_ms: int = Field(ge=100, le=120000)
    max_cost_microusd: int = Field(ge=1, le=200000000)
    enabled: bool
    reviewed: bool
    logging_safe: bool
    allows_fallback: bool
    @model_validator(mode="after")
    def valid(self):
        if not KEY.fullmatch(self.model_key): raise ValueError("bad model key")
        if not (self.pinned_model_id and 1<=len(self.pinned_model_id)<=170 and re.fullmatch(r"[A-Za-z0-9_./:-]+", self.pinned_model_id)):
            raise ValueError("bad model ID")
        if not KEY.fullmatch(self.endpoint_id) or not REGION.fullmatch(self.deployment_region):
            raise ValueError("bad approved endpoint/region")
        if not self.allowed_environments or len(set(self.allowed_environments))!=len(self.allowed_environments):
            raise ValueError("invalid environment list")
        return self

class ModelRegistry(Strict):
    tenant_id: str
    registry_revision: int = Field(ge=1)
    policy_revision: int = Field(ge=1)
    approved_region: str
    entries: tuple[RegisteredModel, ...]
    @model_validator(mode="after")
    def valid(self):
        if not self.tenant_id or len(self.tenant_id)>120 or not REGION.fullmatch(self.approved_region):
            raise ValueError("invalid tenant/region")
        if not (1<=len(self.entries)<=32): raise ValueError("empty/oversize model registry")
        keys=[m.model_key for m in self.entries]
        ids=[(m.provider,m.pinned_model_id,m.endpoint_id) for m in self.entries]
        if len(set(keys))!=len(keys) or len(set(ids))!=len(ids):
            raise ValueError("duplicate model")
        return self

class TrustedModelPolicy(Strict):
    operation_ref: str
    tenant_id: str
    subject_id: str
    environment: Literal["DEV", "STAGING", "PROD"]
    classification: Classification
    data_residency_region: str
    current_identity_verified: bool
    current_entitlements: bool
    revoked: bool
    cedar_enforce: bool
    repository_allowed: bool
    broker_user_bound: bool
    policy_service_healthy: bool
    selected_model_key: str
    fallback_order: tuple[str, ...]
    max_input_tokens: int = Field(ge=1,le=65536)
    max_output_tokens: int = Field(ge=1,le=16384)
    max_time_ms: int = Field(ge=100,le=120000)
    max_cost_microusd: int = Field(ge=1,le=200000000)
    observed_epoch: int = Field(ge=1)
    @model_validator(mode="after")
    def valid(self):
        if not KEY.fullmatch(self.operation_ref) or not KEY.fullmatch(self.selected_model_key):
            raise ValueError("invalid bound operation")
        if not self.tenant_id or not self.subject_id or len(self.tenant_id)>120 or len(self.subject_id)>120:
            raise ValueError("missing identity")
        if not REGION.fullmatch(self.data_residency_region):
            raise ValueError("invalid residency")
        if len(self.fallback_order)>5 or len(set(self.fallback_order))!=len(self.fallback_order) or any(not KEY.fullmatch(x) for x in self.fallback_order):
            raise ValueError("invalid fallbacks")
        if self.selected_model_key in self.fallback_order:
            raise ValueError("fallback repeats primary")
        return self

class ModelBindingReview(Strict):
    mode: Literal["OFFLINE_MODEL_POLICY_REVIEW_ONLY"] = "OFFLINE_MODEL_POLICY_REVIEW_ONLY"
    route: RouteKind
    model_key: str|None
    fallback_keys: tuple[str,...]
    registry_revision: int|None
    policy_revision: int|None
    input_token_limit: int
    output_token_limit: int
    timeout_ms: int
    cost_limit_microusd: int
    plan_sha256: str|None
    model_client_created: Literal[False]=False
    llm_called: Literal[False]=False
    mcp_called: Literal[False]=False
    execution_permitted: Literal[False]=False
    provider_credentials_verified_live: Literal[False]=False

class ProtectedModelSource(Protocol):
    def current_policy(self, operation_ref:str)->TrustedModelPolicy: ...
    def current_registry(self, tenant_id:str)->ModelRegistry: ...

def _trusted(v,typ):
    if type(v) is not typ or set(vars(v)) != set(typ.model_fields) or v.__pydantic_extra__:
        raise ModelPolicyDenied("Access denied")
    try:
        if typ is ModelRegistry:
            for m in v.entries: _trusted(m,RegisteredModel)
        return typ.model_validate(v.model_dump(mode="python"))
    except Exception as exc:
        raise ModelPolicyDenied("Access denied") from exc

def _eligible(m:RegisteredModel, p:TrustedModelPolicy, r:ModelRegistry)->bool:
    return all((m.enabled, m.reviewed, m.logging_safe, p.environment in m.allowed_environments,
        LEVEL[p.classification]<=LEVEL[m.max_classification], m.deployment_region==p.data_residency_region,
        m.deployment_region==r.approved_region, m.max_input_tokens>=p.max_input_tokens,
        m.max_output_tokens>=p.max_output_tokens, m.max_time_ms>=p.max_time_ms,
        m.max_cost_microusd>=p.max_cost_microusd))

def review_model_route(intent:ModelIntent, route_source:ProtectedRouteSource, model_source:ProtectedModelSource, *, now_epoch:int)->ModelBindingReview:
    """Check trusted model policy; no provider API access or fallback execution."""
    try:
        i=_trusted(intent,ModelIntent)
        receipt=select_route(RouteIntent(operation_ref=i.operation_ref,tool_name=i.tool_name,
            tool_args_sha256=i.tool_args_sha256,requires_planning=i.requires_planning),route_source,now_epoch=now_epoch)
        if receipt.route is RouteKind.DIRECT_MCP:
            # Zero reads from model registry, zero LLM budgets.
            return ModelBindingReview(route=receipt.route,model_key=None,fallback_keys=(),
                registry_revision=None,policy_revision=None,input_token_limit=0,
                output_token_limit=0,timeout_ms=0,cost_limit_microusd=0,plan_sha256=None)
        if receipt.route is not RouteKind.GRAPH_PLAN or receipt.model_key is None:
            raise ModelPolicyDenied("Access denied")
        initial_route=_revalidated(route_source.current_route(i.operation_ref),ProtectedRoute)
        p=_trusted(model_source.current_policy(i.operation_ref),TrustedModelPolicy)
        r=_trusted(model_source.current_registry(p.tenant_id),ModelRegistry)
        if (p.operation_ref!=i.operation_ref or p.tenant_id!=r.tenant_id or
            p.tenant_id!=initial_route.tenant_id or p.subject_id!=initial_route.subject_id or
            p.classification!=initial_route.classification or p.environment!=initial_route.environment or
            r.policy_revision!=initial_route.policy_revision):
            raise ModelPolicyDenied("Access denied")
        if (p.operation_ref!=i.operation_ref or p.tenant_id!=r.tenant_id or
            p.selected_model_key!=receipt.model_key or p.max_output_tokens>receipt.token_budget or
            p.max_input_tokens>receipt.token_budget or
            p.observed_epoch>now_epoch or now_epoch-p.observed_epoch>5 or
            p.revoked or not all((p.current_identity_verified,p.current_entitlements,p.cedar_enforce,
              p.repository_allowed,p.broker_user_bound,p.policy_service_healthy)) or
            p.max_cost_microusd<=0):
            raise ModelPolicyDenied("Access denied")
        entries={m.model_key:m for m in r.entries}
        primary=entries.get(p.selected_model_key)
        if primary is None or not _eligible(primary,p,r):
            raise ModelPolicyDenied("Access denied")
        if p.fallback_order and not primary.allows_fallback:
            raise ModelPolicyDenied("Access denied")
        for key in p.fallback_order:
            m=entries.get(key)
            if m is None or not _eligible(m,p,r): raise ModelPolicyDenied("Access denied")
            # Never fallback across different residency, classification or trust boundaries;
            # same provider is NOT required if both providers independently reviewed.
        # Re-read authoritative policy/registry and initial route after planning.
        p2=_trusted(model_source.current_policy(i.operation_ref),TrustedModelPolicy)
        r2=_trusted(model_source.current_registry(p.tenant_id),ModelRegistry)
        final_route_snapshot=_revalidated(route_source.current_route(i.operation_ref),ProtectedRoute)
        route2=select_route(RouteIntent(operation_ref=i.operation_ref,tool_name=i.tool_name,
            tool_args_sha256=i.tool_args_sha256,requires_planning=True),route_source,now_epoch=now_epoch)
        if p2!=p or r2!=r or final_route_snapshot!=initial_route or route2.route is not RouteKind.GRAPH_PLAN or route2.model_key!=receipt.model_key or route2.operation_fingerprint!=receipt.operation_fingerprint:
            raise ModelPolicyDenied("Access denied")
        stable=json.dumps({"route":receipt.operation_fingerprint,"model":p.selected_model_key,
            "fallbacks":p.fallback_order,"registry_revision":r.registry_revision,"policy_revision":r.policy_revision,
            "budgets":[p.max_input_tokens,p.max_output_tokens,p.max_time_ms,p.max_cost_microusd]},sort_keys=True,separators=(",",":"))
        return ModelBindingReview(route=receipt.route,model_key=p.selected_model_key,
            fallback_keys=p.fallback_order,registry_revision=r.registry_revision,
            policy_revision=r.policy_revision,input_token_limit=p.max_input_tokens,
            output_token_limit=p.max_output_tokens,timeout_ms=p.max_time_ms,
            cost_limit_microusd=p.max_cost_microusd,plan_sha256=hashlib.sha256(stable.encode()).hexdigest())
    except ModelPolicyDenied: raise
    except Exception as exc: raise ModelPolicyDenied("Access denied") from exc

def lambda_handler(event,context):
    return {"decision":"DENIED","mode":"OFFLINE_MODEL_POLICY_REVIEW_ONLY"}
