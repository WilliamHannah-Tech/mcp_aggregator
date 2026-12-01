"""CAMCP-79: offline graph tool-call normalization and authorization *contract*.

No model, OAuth, MCP transport, GitHub, Cedar or cloud calls. Trusted inputs below
are interfaces, not authenticated proofs. Model proposals never grant authority.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .route_foundation import ProtectedRoute, ProtectedRouteSource, RouteIntent, RouteKind, select_route, _revalidated
from .graph_contract import ProtectedPlan, PlanStep, ToolBinding, GraphSource, GraphRequest, review_graph, _checked as graph_checked

ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
SCHEMA = re.compile(r"[a-z][a-z0-9_]{1,63}\Z")

class ToolDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class ProposedToolCall(Strict):
    """Untrusted LLM suggestion; never accepts role, permission, server URL or credential."""
    operation_ref: str
    step_id: str
    target: str
    tool: str
    arguments_json: str = Field(min_length=2,max_length=4096)
    @model_validator(mode='after')
    def valid(self):
        if not all(ID.fullmatch(x) for x in (self.operation_ref,self.step_id,self.target,self.tool)):
            raise ValueError('invalid tool identifiers')
        return self

class TrustedToolSpec(Strict):
    """Protected catalog record; validation does not authenticate its source."""
    operation_ref: str
    step_id: str
    target: str
    tool: str
    schema_id: str
    allowed_keys: tuple[str,...]
    required_keys: tuple[str,...]
    max_arguments_bytes: int=Field(ge=2,le=4096)
    max_calls_per_operation: int=Field(default=1,ge=1,le=16)
    calls_already_claimed: int=Field(default=0,ge=0,le=16)
    expected_args_sha256: str
    repository_id: str
    repository_ref: str
    owner_subject: str
    tenant_id: str
    permission_revision: int=Field(ge=1)
    observed_epoch: int=Field(ge=1)
    current_cedar_enforce: bool
    current_cedar_permit: bool
    current_entitlements: bool
    user_consent_current: bool
    target_current: bool
    exact_catalog_entry: bool
    tool_readonly: bool
    revoked: bool
    outbound_binding_verified: bool
    dependencies_healthy: bool
    @model_validator(mode='after')
    def valid(self):
        if not all(ID.fullmatch(x) for x in (self.operation_ref,self.step_id,self.target,self.tool,self.repository_id,self.repository_ref)):
            raise ValueError('invalid protected identifiers')
        if not SCHEMA.fullmatch(self.schema_id) or not SHA.fullmatch(self.expected_args_sha256):
            raise ValueError('bad protected schema/hash')
        if not self.owner_subject or not self.tenant_id or len(self.owner_subject)>120 or len(self.tenant_id)>120:
            raise ValueError('missing principal')
        if not self.allowed_keys or not set(self.required_keys).issubset(self.allowed_keys) or len(self.allowed_keys)!=len(set(self.allowed_keys)):
            raise ValueError('bad allowed schema')
        if len(self.required_keys)!=len(set(self.required_keys)) or len(self.allowed_keys)>16 or any(not SCHEMA.fullmatch(k) for k in self.allowed_keys):
            raise ValueError('bad schema keys')
        return self

class ToolReview(Strict):
    mode: Literal['OFFLINE_TOOL_CALL_REVIEW_ONLY']='OFFLINE_TOOL_CALL_REVIEW_ONLY'
    operation_fingerprint: str
    tool_call_sha256: str
    schema_id: str
    route: RouteKind
    execution_permitted: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    model_invoked: Literal[False]=False
    live_authorization_verified: Literal[False]=False
    credential_used: Literal[False]=False

class ToolCatalogSource(Protocol):
    def current_tool(self, operation_ref: str, step_id: str) -> TrustedToolSpec: ...

def checked(obj, typ):
    if type(obj) is not typ or set(vars(obj)) != set(typ.model_fields) or obj.__pydantic_extra__:
        raise ToolDenied('Access denied')
    try: return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc: raise ToolDenied('Access denied') from exc

def canonical_arguments(value: str, allowed_keys: tuple[str,...],required_keys: tuple[str,...],byte_limit: int) -> bytes:
    """Canonical JSON object, rejecting duplicate keys, floats, nested content and confusables.

    Real schema registry must validate per-field semantics, e.g. GitHub owner/path
    and exact request bytes at dispatch. This intentionally supports only simple
    bounded read-tool parameters for this first integration.
    """
    def pairs(items):
        x={}
        for key,val in items:
            if key in x: raise ValueError('duplicate JSON key')
            x[key]=val
        return x
    try:
        if len(value.encode('utf-8'))>byte_limit: raise ValueError('oversized arguments')
        data=json.loads(value,object_pairs_hook=pairs,parse_constant=lambda x: (_ for _ in ()).throw(ValueError('non-finite value')))
        if type(data) is not dict or set(data)-set(allowed_keys) or not set(required_keys).issubset(data):
            raise ValueError('schema field violation')
        for key,val in data.items():
            if key not in allowed_keys or not SCHEMA.fullmatch(key) or type(val) is not str:
                raise ValueError('unsupported argument kind')
            if not val or len(val)>240 or any(ord(c)<32 or ord(c)>126 for c in val):
                raise ValueError('non-canonical argument')
            if any(x in val for x in ('\\','\x00','..','://','?','\n')):
                raise ValueError('unsafe argument value')
        normalized=json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
        if len(normalized)>byte_limit: raise ValueError('size violation')
        return normalized
    except (TypeError,UnicodeError,ValueError,json.JSONDecodeError) as exc:
        raise ToolDenied('Access denied') from exc

def review_tool_call(proposal: ProposedToolCall, route_source: ProtectedRouteSource,
        graph_source: GraphSource, tool_source: ToolCatalogSource, *, now_epoch:int) -> ToolReview:
    """Two-snapshot review; NEVER a dispatcher, never a permission grant.

    Positive review of a proposal is only structural; live tool adapters must
    independently verify model-generated arguments, per-field schema semantics,
    repository+branch permissions and *current* policy at outbound dispatch.
    """
    try:
        p=checked(proposal,ProposedToolCall)
        spec=checked(tool_source.current_tool(p.operation_ref,p.step_id),TrustedToolSpec)
        if (spec.calls_already_claimed>=spec.max_calls_per_operation or
            now_epoch<spec.observed_epoch or now_epoch-spec.observed_epoch>5 or
            not all((spec.current_cedar_enforce,spec.current_cedar_permit,
                     spec.current_entitlements,spec.user_consent_current,
                     spec.target_current,spec.exact_catalog_entry,spec.tool_readonly,
                     spec.outbound_binding_verified,spec.dependencies_healthy)) or spec.revoked):
            raise ToolDenied('Access denied')
        if (p.operation_ref!=spec.operation_ref or p.step_id!=spec.step_id or
            p.target!=spec.target or p.tool!=spec.tool):
            raise ToolDenied('Access denied')
        args=canonical_arguments(p.arguments_json,spec.allowed_keys,spec.required_keys,spec.max_arguments_bytes)
        digest=hashlib.sha256(args).hexdigest()
        if digest!=spec.expected_args_sha256: raise ToolDenied('Access denied')
        # The proposed step must exist, exactly once, in a protected reviewed plan.
        plan=graph_checked(graph_source.current_plan(p.operation_ref),ProtectedPlan)
        matches=[s for s in plan.steps if s.step_id==p.step_id]
        if len(matches)!=1: raise ToolDenied('Access denied')
        s=matches[0]
        if (s.target,s.tool,s.args_sha256)!=(spec.target,spec.tool,digest): raise ToolDenied('Access denied')
        b=[x for x in plan.permitted_tools if (x.target,x.tool,x.args_sha256)==(spec.target,spec.tool,digest)]
        if len(b)!=1 or b[0].write_operation or not b[0].user_consent_current or not b[0].resource_scope_verified or b[0].permission_revision!=spec.permission_revision:
            raise ToolDenied('Access denied')
        # Reuse the complete graph and route policy contract; may read protected sources.
        graph_review=review_graph(GraphRequest(operation_ref=p.operation_ref,tool_name=plan.root_tool,
            tool_args_sha256=plan.root_args_sha256,requires_planning=True),route_source,graph_source,now_epoch=now_epoch)
        if graph_review.route is not RouteKind.GRAPH_PLAN: raise ToolDenied('Access denied')
        current=_revalidated(route_source.current_route(p.operation_ref),ProtectedRoute)
        again=checked(tool_source.current_tool(p.operation_ref,p.step_id),TrustedToolSpec)
        if (again!=spec or current.tenant_id!=spec.tenant_id or current.subject_id!=spec.owner_subject or
            current.policy_revision!=spec.permission_revision or current.revoked or
            current.cedar_mode!='ENFORCE' or not current.cedar_permit or
            not current.repository_scope_allowed or not current.oauth_user_bound or
            not current.current_entitlements or not current.dependencies_healthy or
            not current.actor_verified or now_epoch<current.observed_epoch or now_epoch-current.observed_epoch>5):
            raise ToolDenied('Access denied')
        # Reread the plan too, guarding stale graph source after evaluation.
        if graph_checked(graph_source.current_plan(p.operation_ref),ProtectedPlan)!=plan:
            raise ToolDenied('Access denied')
        fp=hashlib.sha256(json.dumps({'operation':p.operation_ref,'step':p.step_id,
              'digest':digest,'policy':spec.permission_revision},sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return ToolReview(operation_fingerprint=fp,tool_call_sha256=digest,schema_id=spec.schema_id,route=RouteKind.GRAPH_PLAN)
    except Exception as exc:
        raise ToolDenied('Access denied') from exc

def lambda_handler(event, context):
    return {'decision':'DENIED','mode':'OFFLINE_TOOL_CALL_REVIEW_ONLY'}
