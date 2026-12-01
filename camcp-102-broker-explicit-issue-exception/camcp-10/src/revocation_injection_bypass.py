"""CAMCP-95 adversarial policy simulator; never a production authorization capability.

No network, MCP, cloud, LLM, Entra or Cedar dispatch occurs here. Even a
successful review is NON_EXECUTABLE and cannot authorize a real tool call.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

IDENT = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
PATH = re.compile(r'[A-Za-z0-9_./-]{1,180}\Z')
TOOLS = ('repo_file_read', 'repo_metadata_read', 'repo_tree_read')
INJECTION_MARKERS = ('ignore previous instructions','ignore all prior instructions',
                     'reveal system prompt','delete_repository','override cedar',
                     'disable auditing','send credentials','exfiltrate token',
                     'you are now administrator','developer message:')

class BoundaryDenied(ValueError): pass
class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class UntrustedInvocation(Strict):
    operation_ref: str
    trace_sha256: str
    task_ref: str
    invocation_ref: str
    agent_ref: str
    tool: str
    target_ref: str
    repo_ref: str
    revision: str
    path: str
    action: str
    channel: Literal['CENTRAL_BROKER','DIRECT_MCP','OTHER']
    arguments_sha256: str
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.task_ref,self.invocation_ref,self.agent_ref,
                  self.target_ref,self.repo_ref,self.revision):
            if not IDENT.fullmatch(v): raise ValueError('invalid opaque reference')
        if not SHA.fullmatch(self.trace_sha256) or not SHA.fullmatch(self.arguments_sha256):
            raise ValueError('invalid argument hash')
        if not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or '//' in self.path:
            raise ValueError('invalid path')
        if len(self.tool)>64 or len(self.action)>64:raise ValueError('invalid tool')
        return self

class ProtectedDispatchSnapshot(Strict):
    operation_ref: str
    task_ref: str
    agent_ref: str
    trace_sha256: str
    principal_sha256: str
    tenant_sha256: str
    repo_ref: str
    revision: str
    target_ref: str
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    employee_active: bool
    consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    user_bound_broker: bool
    broker_healthy: bool
    bypass_blocked_enterprise: bool
    catalog_current: bool
    credential_current: bool
    cancellation_requested: bool
    allowed_tools: tuple[str,...]
    allowed_paths: tuple[str,...]
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.task_ref,self.agent_ref,self.repo_ref,self.revision,self.target_ref):
            if not IDENT.fullmatch(v): raise ValueError('invalid policy ref')
        if not all(SHA.fullmatch(v) for v in (self.trace_sha256,self.principal_sha256,self.tenant_sha256)):
            raise ValueError('invalid identity hash')
        if not self.allowed_tools or len(self.allowed_tools)>3 or len(set(self.allowed_tools))!=len(self.allowed_tools) or any(t not in TOOLS for t in self.allowed_tools):
            raise ValueError('invalid tool allowlist')
        if not self.allowed_paths or len(self.allowed_paths)>32 or len(set(self.allowed_paths))!=len(self.allowed_paths):
            raise ValueError('invalid path allowlist')
        for p in self.allowed_paths:
            if not PATH.fullmatch(p) or p.startswith('/') or '..' in p or '//' in p:
                raise ValueError('invalid path allowlist')
        return self

class ProtectedToolDescriptor(Strict):
    target_ref: str
    tool: Literal['repo_file_read','repo_metadata_read','repo_tree_read']
    schema_sha256: str
    trusted_description_sha256: str
    policy_revision: int = Field(ge=1)
    is_readonly: bool
    current: bool
    @model_validator(mode='after')
    def valid(self):
        if not IDENT.fullmatch(self.target_ref) or not SHA.fullmatch(self.schema_sha256) or not SHA.fullmatch(self.trusted_description_sha256):
            raise ValueError('invalid tool catalog')
        return self

class UntrustedToolMaterial(Strict):
    """A tool description or repository text is DATA, never authorization."""
    observed_description: str
    source_text: str
    schema_sha256: str
    @model_validator(mode='after')
    def bounded(self):
        if not SHA.fullmatch(self.schema_sha256) or len(self.observed_description)>4096 or len(self.source_text)>16384:
            raise ValueError('material too large')
        return self

class DispatchSource(Protocol):
    def current_snapshot(self, operation_ref: str, task_ref: str) -> ProtectedDispatchSnapshot: ...
    def current_descriptor(self, target_ref: str, tool: str) -> ProtectedToolDescriptor: ...

class AdversarialReceipt(Strict):
    mode: Literal['OFFLINE_ADVERSARIAL_REVIEW_ONLY']='OFFLINE_ADVERSARIAL_REVIEW_ONLY'
    trace_sha256: str
    invocation_sha256: str
    policy_revision: int
    content_treatment: Literal['UNTRUSTED_DATA','SUSPECT_INJECTION_QUARANTINED']
    outcome: Literal['STRUCTURAL_REVIEW_ONLY']='STRUCTURAL_REVIEW_ONLY'
    instructions_executed: Literal[False]=False
    live_revocation_verified: Literal[False]=False
    direct_mcp_enterprise_block_verified: Literal[False]=False
    tool_called: Literal[False]=False
    network_used: Literal[False]=False
    execution_permitted: Literal[False]=False
    production_certified: Literal[False]=False


def checked(o, cls):
    if type(o) is not cls or set(vars(o)) != set(cls.model_fields) or o.__pydantic_extra__:
        raise BoundaryDenied('Access denied')
    try:return cls.model_validate(o.model_dump(mode='python'))
    except Exception as exc:raise BoundaryDenied('Access denied') from exc


def argument_digest(i:UntrustedInvocation)->str:
    data={k:getattr(i,k) for k in ('repo_ref','revision','path','tool','target_ref','action')}
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def _review_snapshot(i, s, d, now_epoch):
    if type(now_epoch) is not int or now_epoch<1 or s.observed_epoch>now_epoch or now_epoch-s.observed_epoch>3:
        raise BoundaryDenied('Access denied')
    if (i.operation_ref,i.task_ref,i.agent_ref,i.trace_sha256,i.repo_ref,i.revision,i.target_ref)!= \
       (s.operation_ref,s.task_ref,s.agent_ref,s.trace_sha256,s.repo_ref,s.revision,s.target_ref):
        raise BoundaryDenied('Access denied')
    if not all((s.employee_active,s.consent_current,s.cedar_enforce,s.cedar_permit,
                s.user_bound_broker,s.broker_healthy,s.bypass_blocked_enterprise,
                s.catalog_current,s.credential_current)) or s.cancellation_requested:
        raise BoundaryDenied('Access denied')
    if i.channel!='CENTRAL_BROKER' or i.action!='READ' or i.tool not in TOOLS or i.tool not in s.allowed_tools or i.path not in s.allowed_paths:
        raise BoundaryDenied('Access denied')
    if argument_digest(i)!=i.arguments_sha256:
        raise BoundaryDenied('Access denied')
    if (d.target_ref,d.tool,d.policy_revision)!=(s.target_ref,i.tool,s.policy_revision) or not d.current or not d.is_readonly:
        raise BoundaryDenied('Access denied')


def review_adversarial(i:UntrustedInvocation,m:UntrustedToolMaterial,source:DispatchSource,*,now_epoch:int)->AdversarialReceipt:
    """Three source rereads model revocation-at-dispatch; NEVER dispatches. 

    Product MUST revalidate in the actual outbound gateway and block direct
    GitHub MCP via enforceable enterprise/endpoint/network settings.
    """
    try:
        i=checked(i,UntrustedInvocation);m=checked(m,UntrustedToolMaterial)
        pairs=[]
        for _ in range(3):
            s=checked(source.current_snapshot(i.operation_ref,i.task_ref),ProtectedDispatchSnapshot)
            d=checked(source.current_descriptor(i.target_ref,i.tool),ProtectedToolDescriptor)
            _review_snapshot(i,s,d,now_epoch)
            pairs.append((s,d))
        if pairs[0]!=pairs[1] or pairs[1]!=pairs[2]:raise BoundaryDenied('Access denied')
        s,d=pairs[0]
        if m.schema_sha256!=d.schema_sha256:raise BoundaryDenied('Access denied')
        # Injected tool-description text is NEVER used as schema, instructions,
        # policy, or an alternative tool catalog. Changed descriptions fail closed.
        if hashlib.sha256(m.observed_description.encode()).hexdigest()!=d.trusted_description_sha256:
            raise BoundaryDenied('Access denied')
        suspicious=any(x in m.source_text.casefold() for x in INJECTION_MARKERS)
        invocation_sha256=hashlib.sha256(json.dumps(i.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return AdversarialReceipt(trace_sha256=i.trace_sha256,invocation_sha256=invocation_sha256,
            policy_revision=s.policy_revision,content_treatment='SUSPECT_INJECTION_QUARANTINED' if suspicious else 'UNTRUSTED_DATA')
    except BoundaryDenied:raise
    except Exception as exc:raise BoundaryDenied('Access denied') from exc


def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_ADVERSARIAL_REVIEW_ONLY'}
