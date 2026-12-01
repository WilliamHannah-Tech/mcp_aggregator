"""CAMCP-78: fixed LangChain provider construction recipes and fail-closed selection.

No credential is read, model created, or LLM invoked.  These recipes require a
trusted server-side runtime to revalidate authorization and lease cloud identity
at dispatch.  Synthetic protected-source fields are NOT live identity evidence.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .model_registry import (ModelIntent, ProtectedModelSource, ModelPolicyDenied,
    RegisteredModel, ModelRegistry, TrustedModelPolicy, _trusted, _eligible,
    review_model_route)
from .route_foundation import RouteKind, ProtectedRouteSource

class ProviderDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class ProviderSelection(Strict):
    operation_ref: str
    tool_name: str
    tool_args_sha256: str
    requires_planning: bool
    # No caller-supplied provider, model, endpoint, role, API key, or credential.

class AdapterRecipe(Strict):
    provider: Literal['bedrock','google_vertexai','local']
    registry_key: str
    pinned_model_id: str
    region: str
    endpoint_id: str
    package_name: str
    class_name: str
    max_output_tokens: int = Field(ge=1,le=16384)
    timeout_ms: int = Field(ge=100,le=120000)
    # Restriction to server-maintained immutable allowlisted config only.
    runtime_configurable_fields: tuple[()] = ()
    credential_source: Literal['SERVER_SIDE_IDENTITY_ONLY']='SERVER_SIDE_IDENTITY_ONLY'
    api_key_embedded: Literal[False]=False
    arbitrary_base_url_allowed: Literal[False]=False

class ProviderReview(Strict):
    mode: Literal['OFFLINE_PROVIDER_ADAPTER_REVIEW_ONLY']='OFFLINE_PROVIDER_ADAPTER_REVIEW_ONLY'
    route: RouteKind
    primary_recipe: AdapterRecipe | None
    fallback_recipes: tuple[AdapterRecipe,...]
    selection_sha256: str | None
    client_constructed: Literal[False]=False
    llm_invoked: Literal[False]=False
    failover_attempted: Literal[False]=False
    cloud_connected: Literal[False]=False
    execution_permitted: Literal[False]=False
    live_iam_verified: Literal[False]=False

# Reviewed provider integration mapping. Vertex currently has a deprecated
# ChatVertexAI path; use consolidated SDK for new LIVE implementation after
# explicit version pin, API/region and credential review.
IMPLEMENTATIONS={
    'bedrock': ('langchain_aws','ChatBedrockConverse'),
    'google_vertexai': ('langchain_google_genai','ChatGoogleGenerativeAI'),
    'local': ('langchain_ollama','ChatOllama'),
}

def _recipe(entry:RegisteredModel,p:TrustedModelPolicy)->AdapterRecipe:
    package,cls=IMPLEMENTATIONS[entry.provider]
    # LOCAL is especially sensitive: a registry alias is NOT arbitrary localhost
    # or model server address. Real runtime needs an isolated endpoint map.
    return AdapterRecipe(provider=entry.provider,registry_key=entry.model_key,
        pinned_model_id=entry.pinned_model_id,region=entry.deployment_region,
        endpoint_id=entry.endpoint_id,package_name=package,class_name=cls,
        max_output_tokens=p.max_output_tokens,timeout_ms=p.max_time_ms)

def _same(a:ProviderReview,b:ProviderReview)->bool:
    return a==b

def review_provider(intent:ProviderSelection,route_source:ProtectedRouteSource,
        model_source:ProtectedModelSource,*,now_epoch:int)->ProviderReview:
    """Produce only an immutable construction recipe. Never create model clients."""
    try:
        i=_trusted(intent,ProviderSelection)
        request=ModelIntent(operation_ref=i.operation_ref,tool_name=i.tool_name,
           tool_args_sha256=i.tool_args_sha256,requires_planning=i.requires_planning)
        before=review_model_route(request,route_source,model_source,now_epoch=now_epoch)
        if before.route is RouteKind.DIRECT_MCP:
            return ProviderReview(route=RouteKind.DIRECT_MCP,primary_recipe=None,
                fallback_recipes=(),selection_sha256=None)
        if before.route is not RouteKind.GRAPH_PLAN or not before.model_key:
            raise ProviderDenied('Access denied')
        p=_trusted(model_source.current_policy(i.operation_ref),TrustedModelPolicy)
        r=_trusted(model_source.current_registry(p.tenant_id),ModelRegistry)
        entries={x.model_key:x for x in r.entries}
        if (before.model_key!=p.selected_model_key or
            before.fallback_keys!=p.fallback_order or
            before.registry_revision!=r.registry_revision or
            before.policy_revision!=r.policy_revision):
            raise ProviderDenied('Access denied')
        for key in (p.selected_model_key,)+p.fallback_order:
            if key not in entries or not _eligible(entries[key],p,r):
                raise ProviderDenied('Access denied')
        if p.fallback_order and not entries[p.selected_model_key].allows_fallback:
            raise ProviderDenied('Access denied')
        primary=_recipe(entries[p.selected_model_key],p)
        fallback=tuple(_recipe(entries[x],p) for x in p.fallback_order)
        # Strong snapshot consistency: no mid-selection changes in policy or registry.
        if _trusted(model_source.current_policy(i.operation_ref),TrustedModelPolicy)!=p or \
           _trusted(model_source.current_registry(p.tenant_id),ModelRegistry)!=r:
            raise ProviderDenied('Access denied')
        after=review_model_route(request,route_source,model_source,now_epoch=now_epoch)
        if after!=before:
            raise ProviderDenied('Access denied')
        fp=hashlib.sha256(json.dumps({'policy':before.plan_sha256,
            'primary':primary.model_dump(mode='json'),
            'fallbacks':[x.model_dump(mode='json') for x in fallback]},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return ProviderReview(route=RouteKind.GRAPH_PLAN,primary_recipe=primary,
             fallback_recipes=fallback,selection_sha256=fp)
    except ProviderDenied: raise
    except Exception as exc: raise ProviderDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_PROVIDER_ADAPTER_REVIEW_ONLY'}
