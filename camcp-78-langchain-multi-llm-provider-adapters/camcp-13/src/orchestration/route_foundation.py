"""CAMCP-9: fail-closed Agent II LangGraph/LangChain planning boundary.

Local contract simulation ONLY: no Entra/Cedar verification, MCP calls, LLM calls or graph runtime.
A trusted deployment adapter, not the user/agent, MUST construct ProtectedRoute.
"""
from __future__ import annotations
import hashlib
import json
import re
from enum import Enum
from typing import Protocol, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

_SHA = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")

class RouteDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

class Classification(str, Enum):
    PUBLIC="PUBLIC"
    INTERNAL="INTERNAL"
    CONFIDENTIAL="CONFIDENTIAL"
    RESTRICTED="RESTRICTED"

LEVEL={Classification.PUBLIC:0, Classification.INTERNAL:1, Classification.CONFIDENTIAL:2, Classification.RESTRICTED:3}

class RouteKind(str, Enum):
    DIRECT_MCP="DIRECT_MCP"
    GRAPH_PLAN="GRAPH_PLAN"

class RouteIntent(Strict):
    """ONLY caller-supplied fields. Never accept role, provider, policy, permission or route."""
    operation_ref: str
    tool_name: str
    tool_args_sha256: str
    requires_planning: bool
    @model_validator(mode="after")
    def checked(self):
        if not _ID.fullmatch(self.operation_ref) or not _ID.fullmatch(self.tool_name) or not _SHA.fullmatch(self.tool_args_sha256):
            raise ValueError("invalid operation or argument reference")
        return self

class ApprovedModel(Strict):
    model_key: str
    provider: Literal["bedrock", "google_vertexai", "local"]
    model_id: str
    max_classification: Classification
    allowed_environments: tuple[Literal["DEV", "STAGING", "PROD"], ...]
    max_output_tokens: int = Field(ge=1,le=16384)
    @model_validator(mode="after")
    def checked(self):
        if not _ID.fullmatch(self.model_key) or not self.model_id or len(self.model_id)>140 or not re.fullmatch(r"[A-Za-z0-9_./:-]+",self.model_id):
            raise ValueError("invalid pinned model")
        if not self.allowed_environments or len(set(self.allowed_environments))!=len(self.allowed_environments):
            raise ValueError("invalid environments")
        return self

class ProtectedRoute(Strict):
    """Trusted adapter result; Pydantic validates SHAPE, not provenance or JWT signatures."""
    operation_ref: str
    tool_name: str
    tool_args_sha256: str
    tenant_id: str
    subject_id: str
    environment: Literal["DEV", "STAGING", "PROD"]
    classification: Classification
    actor_verified: bool
    current_entitlements: bool
    revoked: bool
    agent_ii_route_allowed: bool
    cedar_mode: Literal["ENFORCE", "LOG_ONLY", "MISSING"]
    cedar_permit: bool
    repository_scope_allowed: bool
    tool_catalog_active: bool
    tool_exactly_registered: bool
    oauth_user_bound: bool
    dependencies_healthy: bool
    allow_graph_planning: bool
    allowed_models: tuple[ApprovedModel,...]
    selected_model_key: str | None
    max_graph_steps: int = Field(ge=1, le=16)
    max_llm_calls: int = Field(ge=0, le=8)
    token_budget: int = Field(ge=0,le=65536)
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    @model_validator(mode="after")
    def checked(self):
        if not _ID.fullmatch(self.operation_ref) or not _ID.fullmatch(self.tool_name) or not _SHA.fullmatch(self.tool_args_sha256):
            raise ValueError("bad bound operation")
        if not self.tenant_id or not self.subject_id or len(self.tenant_id)>120 or len(self.subject_id)>120:
            raise ValueError("identity absent")
        keys=[m.model_key for m in self.allowed_models]
        if len(keys)!=len(set(keys)):
            raise ValueError("duplicated model key")
        return self

class RouteReceipt(Strict):
    decision: Literal["OFFLINE_REVIEW_ONLY"]="OFFLINE_REVIEW_ONLY"
    route: RouteKind
    operation_fingerprint: str
    model_key: str | None
    graph_steps_budget: int
    llm_calls_budget: int
    token_budget: int
    llm_called: Literal[False]=False
    mcp_called: Literal[False]=False
    graph_executed: Literal[False]=False
    execution_permitted: Literal[False]=False
    live_authorization_verified: Literal[False]=False

class ProtectedRouteSource(Protocol):
    def current_route(self, operation_ref: str) -> ProtectedRoute: ...

def _revalidated(instance, typ):
    if type(instance) is not typ or set(vars(instance)) != set(typ.model_fields) or instance.__pydantic_extra__:
        raise RouteDenied("Access denied")
    try:
        if typ is ProtectedRoute:
            for child in instance.allowed_models:
                _revalidated(child, ApprovedModel)
        return typ.model_validate(instance.model_dump(mode="python"))
    except Exception as exc:
        raise RouteDenied("Access denied") from exc

def select_route(intent: RouteIntent, source: ProtectedRouteSource, *, now_epoch: int) -> RouteReceipt:
    """Deterministic branch; returns NO executable permits, provider clients or tool calls."""
    try:
        i=_revalidated(intent, RouteIntent)
        a=_revalidated(source.current_route(i.operation_ref), ProtectedRoute)
        if a.operation_ref!=i.operation_ref or a.tool_name!=i.tool_name or a.tool_args_sha256!=i.tool_args_sha256:
            raise RouteDenied("Access denied")
        if now_epoch < a.observed_epoch or now_epoch-a.observed_epoch>5:
            raise RouteDenied("Access denied")
        if not all((a.actor_verified,a.current_entitlements,not a.revoked,a.agent_ii_route_allowed,
                    a.cedar_mode=="ENFORCE",a.cedar_permit,a.repository_scope_allowed,
                    a.tool_catalog_active,a.tool_exactly_registered,a.oauth_user_bound,a.dependencies_healthy)):
            raise RouteDenied("Access denied")
        h=hashlib.sha256(json.dumps({"op":i.operation_ref,"tool":i.tool_name,"args":i.tool_args_sha256,
                                     "policy":a.policy_revision}, sort_keys=True,separators=(",", ":")).encode()).hexdigest()
        if not i.requires_planning:
            return RouteReceipt(route=RouteKind.DIRECT_MCP, operation_fingerprint=h, model_key=None,
                                graph_steps_budget=0,llm_calls_budget=0,token_budget=0)
        if not a.allow_graph_planning or a.max_llm_calls<1 or a.token_budget<1 or a.selected_model_key is None:
            raise RouteDenied("Access denied")
        selected=[m for m in a.allowed_models if m.model_key==a.selected_model_key]
        if len(selected)!=1:
            raise RouteDenied("Access denied")
        model=selected[0]
        _revalidated(model, ApprovedModel)
        if a.environment not in model.allowed_environments or LEVEL[a.classification]>LEVEL[model.max_classification]:
            raise RouteDenied("Access denied")
        return RouteReceipt(route=RouteKind.GRAPH_PLAN, operation_fingerprint=h, model_key=model.model_key,
                            graph_steps_budget=a.max_graph_steps, llm_calls_budget=a.max_llm_calls,
                            token_budget=a.token_budget)
    except RouteDenied:
        raise
    except Exception as exc:
        raise RouteDenied("Access denied") from exc

def lambda_handler(event, context):
    """Fail-closed placeholder. Never return a real route decision from an untrusted event."""
    return {"decision":"DENIED", "mode":"OFFLINE_CONTRACT_ONLY"}
