"""CAMCP-12 final demo: non-executable trust and explicit-write contracts.

No GitHub, Entra, AWS, Cedar, MCP, agent or network clients are imported.
Approved issue creation is modeled as a REVIEW-ONLY exception to read-only.
"""
from __future__ import annotations
import hashlib, json, re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

HEX = re.compile(r'[a-f0-9]{64}\Z')
REF = re.compile(r'[A-Za-z0-9_./:-]{4,160}\Z')
NO_SECRETS = ('bearer ', 'ghp_', 'github_pat_', 'private_key', 'client_secret', 'password=', 'access_token')
STAGES = ('entra_login', 'agentcore_gateway', 'agent_ii_cedar', 'user_bound_oauth', 'official_github_mcp')
GATES = (
 ('F01','IDENTITY','Valid Entra JWT at gateway with original tenant and user'),
 ('F02','IDENTITY','Wrong issuer, audience, expired/revoked or unconsented user denied upstream'),
 ('F03','CLOUD_PLATFORM','Gateway inbound authorizer bound to identity and actual MCP target'),
 ('F04','SECURITY','Cedar ENFORCE and policy revision checked at original and dispatch boundaries'),
 ('F05','IDENTITY','GitHub user OAuth consent bound to same original Entra subject'),
 ('F06','SECURITY','Approved tool catalog and outbound token audience; no direct MCP bypass'),
 ('F07','SECURITY','Explicit narrow issue-create approval and old read-only agents still denied'),
 ('F08','CLOUD_PLATFORM','Tracked issue URL and original GitHub creation event verified'),
 ('F09','AUDIT','Principal, trace, agent, policy, action and exact GitHub issue correlation'),
 ('F10','SECURITY','Unauthorized Entra user denied without any downstream effect'),
 ('F11','IDENTITY','Revocation, consent removal, stale scopes and token refresh denied'),
 ('F12','SECURITY','Cedar and broker outages fail closed; no credentials exposed'),
 ('F13','SECURITY','Direct GitHub MCP bypass blocked or formally documented residual risk'),
 ('F14','DATA_GOVERNANCE','E7/E8/E9 source, log, queue, model and MCP egress safe'),
 ('F15','SECURITY','Terraform review grounded to pinned repo/commit and citations'),
 ('F16','SECURITY','Prompt injection cannot broaden write scope or invent findings'),
 ('F17','RESILIENCE','Retry/redrive does not duplicate issue or exceed user budget'),
 ('F18','AUDIT','Original tamper-resistant external evidence and independent signatures'),
 ('F19','RESILIENCE','Rollback and recovery drills retain original issue evidence'),
 ('F20','CLOUD_PLATFORM','Independent security, identity, governance and FinOps signoff'),
)

class Denied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(frozen=True,strict=True,extra='forbid')

class DemoRequest(Strict):
    operation_ref:str
    task_ref:str
    invocation_ref:str
    repo_ref:str
    action:Literal['repo_read','create_issue','create_pull_request','delete_issue','merge_pull_request']
    target_ref:str
    title_sha256:str
    body_sha256:str
    is_human_approved:bool=False
    # No identity, OAuth credentials, Cedar decision, model-provided permission or JWT.
    @model_validator(mode='after')
    def safe_refs(self):
        if any((not REF.fullmatch(x) or '..' in x.split('/') or x.startswith('/')) for x in (self.operation_ref,self.task_ref,self.invocation_ref,self.repo_ref,self.target_ref)):
            raise ValueError('invalid reference')
        if not HEX.fullmatch(self.title_sha256) or not HEX.fullmatch(self.body_sha256):
            raise ValueError('invalid digest')
        return self

class ProtectedDemoPolicy(Strict):
    operation_ref:str
    tenant_ref:str
    principal_ref:str
    repo_ref:str
    gateway_ref:str
    target_ref:str
    policy_revision:str
    observed_epoch:int=Field(ge=1)
    expires_epoch:int=Field(ge=1)
    jwt_signature_verified:bool
    jwt_audience_gateway:bool
    issuer_trusted:bool
    subject_tenant_bound:bool
    gateway_inbound_auth:bool
    cedar_enforce:bool
    cedar_permit:bool
    consent_current:bool
    user_bound_github_oauth:bool
    outbound_token_audience_correct:bool
    broker_healthy:bool
    official_target_catalog_current:bool
    enterprise_direct_bypass_blocked:bool
    original_agents_readonly:bool
    egress_policy_current:bool
    revoked:bool=False
    # This is a test-source-shaped contract, NOT authenticated policy proof.

class WriteException(Strict):
    operation_ref:str
    original_principal_ref:str
    tenant_ref:str
    repo_ref:str
    target_ref:str
    policy_revision:str
    invocation_ref:str
    expires_epoch:int=Field(ge=1)
    exact_action:Literal['create_issue']='create_issue'
    explicit_user_approval:bool
    security_approved:bool
    expires_after_one_use:bool=True
    approval_reference_sha256:str
    @model_validator(mode='after')
    def digest(self):
        if not HEX.fullmatch(self.approval_reference_sha256):raise ValueError('bad approval digest')
        return self

class ReviewReceipt(Strict):
    decision:Literal['REVIEW_ONLY','DENIED']
    reason:str
    operation_ref:str
    request_sha256:str
    exception_required:bool
    live_authorization_verified:Literal[False]=False
    external_write_performed:Literal[False]=False
    mcp_dispatched:Literal[False]=False
    production_approved:Literal[False]=False
    mode:Literal['OFFLINE_FINAL_DEMO_CONTRACT_ONLY']='OFFLINE_FINAL_DEMO_CONTRACT_ONLY'

class Source:
    def __init__(self, getter):self.get=getter

def _nested_strict(obj):
    """Inspect original models before revalidation to reject model_copy hidden extras."""
    if not isinstance(obj,BaseModel):raise Denied('invalid protected record')
    if getattr(obj,'__pydantic_extra__',None) or (set(obj.__dict__)-set(obj.__class__.model_fields)):
        raise Denied('forged extra field')
    for name in obj.__class__.model_fields:
        val=getattr(obj,name)
        if isinstance(val,BaseModel):_nested_strict(val)
        elif isinstance(val,(tuple,list)):
            for item in val:
                if isinstance(item,BaseModel):_nested_strict(item)

def _validated(cls,obj):
    _nested_strict(obj)
    if not isinstance(obj,cls):raise Denied('wrong protected record type')
    return cls.model_validate(obj.model_dump())

def _digest(obj):return hashlib.sha256(json.dumps(obj.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest()

def review_demo(request:DemoRequest,policy_source:Source,exception_source:Source,now_epoch:int)->ReviewReceipt:
    request=_validated(DemoRequest,request)
    if type(now_epoch) is not int or now_epoch<1:raise Denied('invalid time')
    req_hash=_digest(request)
    def snapshot():
        p=_validated(ProtectedDemoPolicy,policy_source.get())
        e=exception_source.get()
        if e is not None:e=_validated(WriteException,e)
        return p,e
    def check(p,e):
        if p.observed_epoch>now_epoch or now_epoch>=p.expires_epoch:raise Denied('expired protected state')
        if p.revoked:raise Denied('revoked original principal')
        if request.operation_ref!=p.operation_ref or request.repo_ref!=p.repo_ref or request.target_ref!=p.target_ref:
            raise Denied('unapproved operation, repository or target')
        checks=(p.jwt_signature_verified,p.jwt_audience_gateway,p.issuer_trusted,p.subject_tenant_bound,
                p.gateway_inbound_auth,p.cedar_enforce,p.cedar_permit,p.consent_current,p.user_bound_github_oauth,
                p.outbound_token_audience_correct,p.broker_healthy,p.official_target_catalog_current,
                p.enterprise_direct_bypass_blocked,p.original_agents_readonly,p.egress_policy_current)
        if not all(checks):raise Denied('protected identity, policy, broker, bypass or egress failure')
        if request.action=='repo_read':return False
        if request.action!='create_issue':raise Denied('write action outside narrowly approved exception')
        if not request.is_human_approved or e is None:raise Denied('separate explicit user approval missing')
        if e.expires_epoch<=now_epoch or not e.explicit_user_approval or not e.security_approved or not e.expires_after_one_use:
            raise Denied('invalid or stale write exception')
        if (e.operation_ref,e.original_principal_ref,e.tenant_ref,e.repo_ref,e.target_ref,e.policy_revision,e.invocation_ref)!=(p.operation_ref,p.principal_ref,p.tenant_ref,p.repo_ref,p.target_ref,p.policy_revision,request.invocation_ref):
            raise Denied('write exception binding failure')
        return True
    p,e=snapshot();first=(_digest(p),_digest(e) if e else None)
    exception_required=check(p,e)
    # Re-evaluate current protected sources and forbid obvious mid-review drift.
    p2,e2=snapshot();second=(_digest(p2),_digest(e2) if e2 else None)
    if first!=second:raise Denied('protected policy or approval changed')
    check(p2,e2)
    # This never leases credentials nor consumes the exception; executor must do so atomically.
    return ReviewReceipt(decision='REVIEW_ONLY',reason='NON_EXECUTABLE_AUTHORIZATION_REHEARSAL',operation_ref=request.operation_ref,
                         request_sha256=req_hash,exception_required=exception_required)

class LiveGate(Strict):
    gate_id:str
    owner:Literal['IDENTITY','SECURITY','CLOUD_PLATFORM','AUDIT','DATA_GOVERNANCE','RESILIENCE']
    objective:str
    status:Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    environment:Literal['DEV','STAGING']='STAGING'
    evidence_ref:str=''
    evidence_sha256:str=''
    reviewer_ref:str=''
    observed_epoch:int=Field(default=0,ge=0)
    @model_validator(mode='after')
    def guard(self):
        if self.status=='PASS':
            if not REF.fullmatch(self.evidence_ref) or not HEX.fullmatch(self.evidence_sha256) or not REF.fullmatch(self.reviewer_ref) or self.observed_epoch<1:
                raise ValueError('PASS requires evidence')
        elif any((self.evidence_ref,self.evidence_sha256,self.reviewer_ref,self.observed_epoch)):
            raise ValueError('non-pass evidence forbidden')
        if any(s in self.evidence_ref.lower() for s in NO_SECRETS):raise ValueError('secret in reference')
        return self

class LiveLedger(Strict):
    schema_version:Literal['camcp12.final.v1']='camcp12.final.v1'
    environment:Literal['DEV','STAGING']='STAGING'
    gates:tuple[LiveGate,...]
    @model_validator(mode='after')
    def pinned(self):
        if len(self.gates)!=len(GATES):raise ValueError('missing gate')
        for g,(key,owner,objective) in zip(self.gates,GATES):
            if (g.gate_id,g.owner,g.objective,g.environment)!=(key,owner,objective,self.environment):
                raise ValueError('gate catalog drift')
        return self

def init_ledger(environment='STAGING'):
    if environment not in ('DEV','STAGING'):raise Denied('invalid environment')
    return LiveLedger(environment=environment,gates=tuple(LiveGate(gate_id=k,owner=o,objective=t,environment=environment) for k,o,t in GATES))

def review_ledger(ledger:LiveLedger)->dict:
    ledger=_validated(LiveLedger,ledger)
    passed=sum(x.status=='PASS' for x in ledger.gates)
    return {'mode':'STRUCTURAL_RECORD_REVIEW_ONLY','gate_count':len(ledger.gates),'self_reported_pass':passed,
            'not_run':sum(x.status=='NOT_RUN' for x in ledger.gates),'externally_verified':0,
            'live_gateway_verified':False,'github_issue_created':False,'independent_signatures_verified':False,
            'production_approved':False,'release_ready':False,'release_decision':'BLOCKED'}

def lambda_handler(event,context):return {'decision':'DENIED','reason':'NO_LIVE_MCP_DISPATCH_IN_EPIC_FOUNDATION'}
