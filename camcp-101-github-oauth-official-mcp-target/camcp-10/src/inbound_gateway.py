"""CAMCP-100: local cryptographic AgentCore Gateway inbound-review harness.

No AWS SDK, Entra discovery, HTTP request, external token acquisition or cloud calls.
Real JWT signature verified with CAMCP-92 pinned *local test* RSA keys only.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .jwt_boundary import ProtectedAuth, KeySource, verify_stage

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z0-9_./:-]{4,160}\Z')
REGION=re.compile(r'[a-z]{2}-[a-z]+-[0-9]\Z')
class GatewayDenied(ValueError):pass
class Strict(BaseModel):
    model_config=ConfigDict(frozen=True,strict=True,extra='forbid')

class GatewayInventory(Strict):
    operation_ref:str
    gateway_ref:str
    target_ref:str
    aws_account_ref:str
    aws_region:str
    tenant_ref:str
    employee_ref:str
    client_ref:str
    discovery_url:str
    issuer:str
    allowed_audience:str
    allowed_scope:str
    gateway_auth_type:Literal['CUSTOM_JWT']='CUSTOM_JWT'
    protocol_type:Literal['MCP']='MCP'
    policy_revision:int=Field(ge=1)
    observed_epoch:int=Field(ge=1)
    expires_epoch:int=Field(ge=1)
    registered:bool
    direct_gateway_bypass_blocked:bool
    no_direct_mcp_bypass:bool
    target_readonly:bool
    source_current:bool
    original_employee_active:bool
    @model_validator(mode='after')
    def check(self):
        names=(self.operation_ref,self.gateway_ref,self.target_ref,self.aws_account_ref,self.tenant_ref,self.employee_ref,self.client_ref)
        if any(not REF.fullmatch(s) or '..' in s.split('/') or '\\' in s for s in names):raise ValueError('bad protected ref')
        if not REGION.fullmatch(self.aws_region):raise ValueError('bad region')
        if not self.issuer.startswith('https://') or not self.discovery_url.startswith('https://') or self.discovery_url!=self.issuer.rstrip('/')+'/.well-known/openid-configuration':
            raise ValueError('untrusted discovery URL')
        if not self.allowed_audience.startswith('api://') or not REF.fullmatch(self.allowed_scope):raise ValueError('invalid audience/scope')
        if self.expires_epoch<=self.observed_epoch:raise ValueError('bad expiry')
        return self

class GatewayRequest(Strict):
    operation_ref:str
    gateway_ref:str
    target_ref:str
    action:Literal['inspect_catalog','repo_metadata_read','invoke_mcp','create_issue','delete_issue']
    trace_sha256:str
    @model_validator(mode='after')
    def check(self):
        if not SHA.fullmatch(self.trace_sha256):raise ValueError('bad trace')
        if any(not REF.fullmatch(x) for x in (self.operation_ref,self.gateway_ref,self.target_ref)):raise ValueError('bad request')
        return self

class GatewayReceipt(Strict):
    mode:Literal['LOCAL_GATEWAY_CRYPTOGRAPHIC_REVIEW_ONLY']='LOCAL_GATEWAY_CRYPTOGRAPHIC_REVIEW_ONLY'
    operation_ref:str
    gateway_ref:str
    target_ref:str
    trace_sha256:str
    policy_revision:int
    token_sha256:str
    inventory_sha256:str
    local_rsa_signature_checked:Literal[True]=True
    real_entra_issuer_verified:Literal[False]=False
    real_gateway_invoked:Literal[False]=False
    actual_unauthorized_user_blocked:Literal[False]=False
    mcp_dispatched:Literal[False]=False
    github_issue_created:Literal[False]=False
    execution_permitted:Literal[False]=False
    production_certified:Literal[False]=False

class GatewaySource(Protocol):
    def current_inventory(self,operation_ref:str)->GatewayInventory: ...
    def current_auth(self,operation_ref:str)->ProtectedAuth: ...

def checked(obj,cls):
    """Check nested objects before Pydantic can discard model_copy extras."""
    try:
        if type(obj) is not cls or obj.__pydantic_extra__ or set(vars(obj))!=set(cls.model_fields):raise GatewayDenied('Gateway denied')
        for value in vars(obj).values():
            if isinstance(value,BaseModel):checked(value,type(value))
        return cls.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:raise GatewayDenied('Gateway denied') from exc

def _digest(obj):return hashlib.sha256(json.dumps(obj.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest()

def review_gateway(request:GatewayRequest, token:str, source:GatewaySource, keys:KeySource, *,now_epoch:int)->GatewayReceipt:
    """Offline cryptographic checks; return receipt, NEVER an execution grant."""
    try:
        req=checked(request,GatewayRequest)
        if type(now_epoch) is not int or now_epoch<1:raise GatewayDenied('Gateway denied')
        def snapshot():
            inv=checked(source.current_inventory(req.operation_ref),GatewayInventory)
            auth=checked(source.current_auth(req.operation_ref),ProtectedAuth)
            return inv,auth
        a,aa=snapshot()
        if req.action not in ('inspect_catalog','repo_metadata_read'):raise GatewayDenied('Gateway denied')
        if (req.operation_ref,req.gateway_ref,req.target_ref)!=(a.operation_ref,a.gateway_ref,a.target_ref):raise GatewayDenied('Gateway denied')
        if not all((a.registered,a.direct_gateway_bypass_blocked,a.no_direct_mcp_bypass,a.target_readonly,a.source_current,a.original_employee_active)):
            raise GatewayDenied('Gateway denied')
        if now_epoch<a.observed_epoch or now_epoch-a.observed_epoch>5 or now_epoch>=a.expires_epoch:raise GatewayDenied('Gateway denied')
        if (aa.stage!='GATEWAY' or aa.operation_ref!=req.operation_ref or aa.issuer!=a.issuer or aa.audience!=a.allowed_audience or
            aa.tenant_id!=a.tenant_ref or aa.subject_oid!=a.employee_ref or aa.client_id!=a.client_ref or
            aa.required_scope!=a.allowed_scope or aa.policy_revision!=a.policy_revision):raise GatewayDenied('Gateway denied')
        jwt_receipt=verify_stage(token,aa,keys,now_epoch=now_epoch)
        b,bb=snapshot()
        if a!=b or aa!=bb:raise GatewayDenied('Gateway denied')
        # Signature verification is local; this receipt must not authorize Gateway or MCP invocation.
        return GatewayReceipt(operation_ref=req.operation_ref,gateway_ref=req.gateway_ref,target_ref=req.target_ref,
            trace_sha256=req.trace_sha256,policy_revision=a.policy_revision,token_sha256=jwt_receipt.token_sha256,
            inventory_sha256=_digest(a))
    except Exception as exc:raise GatewayDenied('Gateway denied') from exc

def gateway_config_preview(source:GatewaySource,operation_ref:str)->dict:
    """Review-only AWS API config shape. No deployable command or secrets."""
    a=checked(source.current_inventory(operation_ref),GatewayInventory)
    return {'authorizerType':'CUSTOM_JWT','protocolType':'MCP','authorizerConfiguration':{
        'customJWTAuthorizer':{'discoveryUrl':a.discovery_url,'allowedAudience':[a.allowed_audience],
                               'allowedClients':[a.client_ref],'allowedScopes':[a.allowed_scope]}},
        'mode':'REVIEW_ONLY_NOT_DEPLOYED'}

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP100_LOCAL_GATEWAY_REVIEW_ONLY'}
