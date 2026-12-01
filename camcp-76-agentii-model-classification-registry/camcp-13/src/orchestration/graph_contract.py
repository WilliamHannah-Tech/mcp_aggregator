"""CAMCP-75: local-only LangGraph state and plan validation contracts.

No graph runtime, MCP client, model or cloud call. Plans and approvals MUST be supplied
by an independently authenticated adapter; Pydantic verifies shape, never provenance.
"""
from __future__ import annotations
import hashlib
import json
import re
from enum import Enum
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .route_foundation import RouteIntent, ProtectedRouteSource, RouteKind, RouteDenied, select_route

IDENT = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")

class GraphDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",frozen=True,strict=True)

class GraphRequest(Strict):
    """Public values: no caller role, authorization, selected model, or tool args."""
    operation_ref: str
    tool_name: str
    tool_args_sha256: str
    requires_planning: bool
    @model_validator(mode="after")
    def valid(self):
        if not IDENT.fullmatch(self.operation_ref) or not IDENT.fullmatch(self.tool_name) or not SHA.fullmatch(self.tool_args_sha256):
            raise ValueError("bad operation binding")
        return self

class ToolBinding(Strict):
    """Reviewed protected catalog entry, including an exact digest of the actual bytes."""
    target: str
    tool: str
    args_sha256: str
    permission_revision: int=Field(ge=1)
    resource_scope_verified: bool
    user_consent_current: bool
    write_operation: bool
    @model_validator(mode="after")
    def valid(self):
        if not IDENT.fullmatch(self.target) or not IDENT.fullmatch(self.tool) or not SHA.fullmatch(self.args_sha256):
            raise ValueError("unreviewed tool binding")
        return self

class PlanStep(Strict):
    step_id: str
    target: str
    tool: str
    args_sha256: str
    depends_on: tuple[str,...] = ()
    @model_validator(mode="after")
    def valid(self):
        if not IDENT.fullmatch(self.step_id) or not IDENT.fullmatch(self.target) or not IDENT.fullmatch(self.tool) or not SHA.fullmatch(self.args_sha256):
            raise ValueError("bad graph step")
        if len(self.depends_on)>8 or len(self.depends_on)!=len(set(self.depends_on)) or any(not IDENT.fullmatch(d) for d in self.depends_on):
            raise ValueError("bad graph dependencies")
        return self

class ProtectedPlan(Strict):
    """Protected tool manifest and reviewed plan; not an authenticated token."""
    operation_ref: str
    root_tool: str
    root_args_sha256: str
    policy_revision: int=Field(ge=1)
    model_key: str
    model_output_validated: bool
    current_user_authorization: bool
    current_cedar_enforce: bool
    healthy: bool
    observed_epoch: int=Field(ge=1)
    permitted_tools: tuple[ToolBinding,...]
    steps: tuple[PlanStep,...]
    @model_validator(mode="after")
    def valid(self):
        if not IDENT.fullmatch(self.operation_ref) or not IDENT.fullmatch(self.root_tool) or not SHA.fullmatch(self.root_args_sha256) or not IDENT.fullmatch(self.model_key):
            raise ValueError("bad protected plan")
        if not (1 <= len(self.steps) <= 16) or not (1 <= len(self.permitted_tools) <= 16):
            raise ValueError("invalid graph size")
        return self

class ResultEnvelope(Strict):
    """Validated metadata only; never contains raw LLM output, tool results or secrets."""
    operation_fingerprint: str
    result_sha256: str
    result_type: Literal["MCP_REFERENCE", "GRAPH_REFERENCE"]
    status: Literal["REVIEW_ONLY"] = "REVIEW_ONLY"
    @model_validator(mode="after")
    def valid(self):
        if not SHA.fullmatch(self.operation_fingerprint) or not SHA.fullmatch(self.result_sha256):
            raise ValueError("invalid result hash")
        return self

class GraphReview(Strict):
    mode: Literal["OFFLINE_GRAPH_CONTRACT_ONLY"]="OFFLINE_GRAPH_CONTRACT_ONLY"
    route: RouteKind
    operation_fingerprint: str
    step_count: int=Field(ge=0,le=16)
    model_key: str|None
    max_graph_steps: int=Field(ge=0,le=16)
    max_llm_calls: int=Field(ge=0,le=8)
    max_tokens: int=Field(ge=0,le=65536)
    plan_sha256: str|None
    plan_provenance_verified_live: Literal[False]=False
    graph_executed: Literal[False]=False
    llm_called: Literal[False]=False
    mcp_called: Literal[False]=False
    tool_execution_allowed: Literal[False]=False
    live_authorization_verified: Literal[False]=False

class GraphSource(Protocol):
    def current_plan(self, operation_ref: str) -> ProtectedPlan: ...

def _checked(value, expected):
    if type(value) is not expected or set(vars(value)) != set(expected.model_fields) or value.__pydantic_extra__:
        raise GraphDenied("Access denied")
    try:
        if expected is ProtectedPlan:
            for x in value.steps: _checked(x,PlanStep)
            for x in value.permitted_tools: _checked(x,ToolBinding)
        return expected.model_validate(value.model_dump(mode="python"))
    except Exception as exc:
        raise GraphDenied("Access denied") from exc

def review_graph(request: GraphRequest, route_source: ProtectedRouteSource, graph_source: GraphSource, *, now_epoch: int) -> GraphReview:
    """DIRECT_MCP never reads the plan; planning evaluates each proposed step against a protected allowlist.

    All outputs are non-executable. A live graph worker MUST reauthorize every step
    at the real outbound dispatch boundary, including resumes and retries.
    """
    try:
        r=_checked(request,GraphRequest)
        receipt=select_route(RouteIntent(operation_ref=r.operation_ref,tool_name=r.tool_name,
              tool_args_sha256=r.tool_args_sha256,requires_planning=r.requires_planning),route_source,now_epoch=now_epoch)
        if receipt.route is RouteKind.DIRECT_MCP:
            return GraphReview(route=RouteKind.DIRECT_MCP,operation_fingerprint=receipt.operation_fingerprint,
                step_count=0,model_key=None,max_graph_steps=0,max_llm_calls=0,max_tokens=0,plan_sha256=None)
        if receipt.route is not RouteKind.GRAPH_PLAN or receipt.model_key is None:
            raise GraphDenied("Access denied")
        p=_checked(graph_source.current_plan(r.operation_ref),ProtectedPlan)
        route_snapshot=route_source.current_route(r.operation_ref)
        # Recheck the policy revision and identity freshness after fetching the plan;
        # this cannot eliminate TOCTOU: live execution needs a final authoritative check.
        from .route_foundation import _revalidated, ProtectedRoute, LEVEL, ApprovedModel
        a=_revalidated(route_snapshot,ProtectedRoute)
        if (a.operation_ref!=r.operation_ref or a.tool_name!=r.tool_name or
            a.tool_args_sha256!=r.tool_args_sha256 or a.policy_revision!=p.policy_revision or
            a.revoked or not a.actor_verified or not a.current_entitlements or
            a.cedar_mode!="ENFORCE" or not a.cedar_permit or not a.oauth_user_bound or
            not a.dependencies_healthy or not a.repository_scope_allowed or
            not a.agent_ii_route_allowed or not a.allow_graph_planning or
            not a.tool_catalog_active or not a.tool_exactly_registered or
            now_epoch < a.observed_epoch or now_epoch-a.observed_epoch>5 or
            a.selected_model_key!=p.model_key):
            raise GraphDenied("Access denied")
        # A newly downgraded model entitlement/environment/classification must invalidate
        # a plan even if the model key and top-level policy revision did not change.
        updated_models=[m for m in a.allowed_models if m.model_key==receipt.model_key]
        if len(updated_models)!=1:
            raise GraphDenied("Access denied")
        selected=_revalidated(updated_models[0],ApprovedModel)
        if a.environment not in selected.allowed_environments or LEVEL[a.classification]>LEVEL[selected.max_classification]:
            raise GraphDenied("Access denied")
        if (p.operation_ref!=r.operation_ref or p.root_tool!=r.tool_name or
            p.root_args_sha256!=r.tool_args_sha256 or p.model_key!=receipt.model_key or
            not all((p.model_output_validated,p.current_user_authorization,p.current_cedar_enforce,p.healthy)) or
            now_epoch<p.observed_epoch or now_epoch-p.observed_epoch>5 or
            len(p.steps)>receipt.graph_steps_budget):
            raise GraphDenied("Access denied")
        bindings={(x.target,x.tool,x.args_sha256):x for x in p.permitted_tools}
        if len(bindings)!=len(p.permitted_tools): raise GraphDenied("Access denied")
        seen=set()
        for step in p.steps:
            if step.step_id in seen or any(d not in seen for d in step.depends_on):
                raise GraphDenied("Access denied")
            entry=bindings.get((step.target,step.tool,step.args_sha256))
            if (entry is None or entry.permission_revision!=a.policy_revision or
                not entry.resource_scope_verified or not entry.user_consent_current or
                entry.write_operation):
                raise GraphDenied("Access denied")
            seen.add(step.step_id)
        if not any(s.tool==r.tool_name and s.args_sha256==r.tool_args_sha256 for s in p.steps):
            raise GraphDenied("Access denied")
        normalized=json.dumps([x.model_dump(mode="json") for x in p.steps],sort_keys=True,separators=(",",":"))
        return GraphReview(route=RouteKind.GRAPH_PLAN,operation_fingerprint=receipt.operation_fingerprint,
            step_count=len(p.steps),model_key=receipt.model_key,max_graph_steps=receipt.graph_steps_budget,
            max_llm_calls=receipt.llm_calls_budget,max_tokens=receipt.token_budget,
            plan_sha256=hashlib.sha256(normalized.encode()).hexdigest())
    except (RouteDenied,GraphDenied) as exc:
        raise GraphDenied("Access denied") from exc
    except Exception as exc:
        raise GraphDenied("Access denied") from exc

def lambda_handler(event,context):
    """Never generate a graph authorization decision from an untrusted Lambda event."""
    return {"decision":"DENIED","mode":"OFFLINE_GRAPH_CONTRACT_ONLY"}
