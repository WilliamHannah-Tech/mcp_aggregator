"""CAMCP-11: fail-closed *offline* security boundary and tamper-evident audit contract.

No JWT cryptography, Cedar service, network policy, KMS/WORM, MCP, or cloud
integration. All trusted inputs are fixtures; never use these booleans as live
claims, or these structural receipts as authority to dispatch a tool.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

REF = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
TIER = {'E1':1,'E2':2,'E3':3,'E4':4,'E5':5,'E6':6,'E7':7,'E8':8,'E9':9}
DEST = ('ONPREM','COMPANY_CLOUD','EXTERNAL')
ALLOWED_ACTIONS = ('READ','LIST','TOOL_REVIEW','DENY','CANCEL')

class SecurityDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class UntrustedAction(Strict):
    """User/model intent: no labels, roles, policy toggles, secrets or authorization."""
    operation_ref: str
    agent_ref: str
    tool_ref: str
    target_ref: str
    action: Literal['READ','LIST','TOOL_REVIEW']
    trace_sha256: str
    @model_validator(mode='after')
    def refs(self):
        if not all(REF.fullmatch(v) for v in (self.operation_ref,self.agent_ref,self.tool_ref,self.target_ref)) or not SHA.fullmatch(self.trace_sha256):
            raise ValueError('Invalid reference')
        return self

class ProtectedDecision(Strict):
    """Shape of an independently verified snapshot, not verification itself."""
    operation_ref: str
    agent_ref: str
    tool_ref: str
    target_ref: str
    trace_sha256: str
    principal_fingerprint: str
    tenant_fingerprint: str
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    issuer_expected: str
    issuer_observed: str
    audience_expected: str
    audience_observed: str
    token_not_before: int = Field(ge=1)
    token_expires: int = Field(ge=1)
    signature_verified: bool
    subject_bound: bool
    tenant_bound: bool
    delegated_consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_user_bound: bool
    direct_mcp_bypass_blocked: bool
    revoked: bool
    dependencies_healthy: bool
    assigned_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    inherited_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    destination: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    is_write: bool
    @model_validator(mode='after')
    def valid(self):
        if not all(REF.fullmatch(v) for v in (self.operation_ref,self.agent_ref,self.tool_ref,self.target_ref)):
            raise ValueError('Invalid protected reference')
        if not all(SHA.fullmatch(v) for v in (self.trace_sha256,self.principal_fingerprint,self.tenant_fingerprint)):
            raise ValueError('Invalid protected fingerprint')
        if not self.issuer_expected or not self.audience_expected or self.token_expires <= self.token_not_before:
            raise ValueError('Invalid identity configuration')
        if len(self.issuer_expected)>256 or len(self.audience_expected)>256 or len(self.issuer_observed)>256 or len(self.audience_observed)>256:
            raise ValueError('Oversized identity field')
        return self

class SecurityReceipt(Strict):
    mode: Literal['OFFLINE_BOUNDARY_REVIEW_ONLY']='OFFLINE_BOUNDARY_REVIEW_ONLY'
    trace_sha256: str
    operation_ref: str
    event_fingerprint: str
    policy_revision: int
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    destination: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    execution_permitted: Literal[False]=False
    live_jwt_verified: Literal[False]=False
    live_cedar_verified: Literal[False]=False
    cloud_egress_verified: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    production_certified: Literal[False]=False

class AuditEvent(Strict):
    schema_version: Literal['camcp11.audit.v1']='camcp11.audit.v1'
    seq: int = Field(ge=1)
    prior_sha256: str
    trace_sha256: str
    principal_sha256: str
    agent_ref: str
    policy_revision: int = Field(ge=1)
    mcp_target_ref: str
    action: Literal['READ','LIST','TOOL_REVIEW','DENY','CANCEL']
    decision: Literal['OFFLINE_REVIEW_ONLY','DENIED','CANCELLED','UNKNOWN']
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    destination: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    observed_epoch: int = Field(ge=1)
    event_sha256: str
    @model_validator(mode='after')
    def valid(self):
        if not all(SHA.fullmatch(v) for v in (self.prior_sha256,self.trace_sha256,self.principal_sha256,self.event_sha256)):
            raise ValueError('Invalid audit digest')
        if not all(REF.fullmatch(v) for v in (self.agent_ref,self.mcp_target_ref)):
            raise ValueError('Invalid audit reference')
        return self


def checked(obj,typ):
    if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
        raise SecurityDenied('Access denied')
    try: return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc: raise SecurityDenied('Access denied') from exc


def review_boundary(intent:UntrustedAction, protected:ProtectedDecision, *,now_epoch:int)->SecurityReceipt:
    """Useful negative-test contract; NEVER a transport enforcement permit."""
    try:
        i=checked(intent,UntrustedAction); p=checked(protected,ProtectedDecision)
        if type(now_epoch) is not int or now_epoch<1 or p.observed_epoch>now_epoch or now_epoch-p.observed_epoch>5:
            raise SecurityDenied('Access denied')
        if (i.operation_ref,i.agent_ref,i.tool_ref,i.target_ref,i.trace_sha256)!=(p.operation_ref,p.agent_ref,p.tool_ref,p.target_ref,p.trace_sha256):
            raise SecurityDenied('Access denied')
        if not (p.token_not_before<=now_epoch<p.token_expires):raise SecurityDenied('Access denied')
        if p.issuer_observed!=p.issuer_expected or p.audience_observed!=p.audience_expected:
            raise SecurityDenied('Access denied')
        if not all((p.signature_verified,p.subject_bound,p.tenant_bound,p.delegated_consent_current,
                    p.cedar_enforce,p.cedar_permit,p.broker_user_bound,p.direct_mcp_bypass_blocked,
                    p.dependencies_healthy)) or p.revoked or p.is_write:
            raise SecurityDenied('Access denied')
        label=max((p.assigned_label,p.inherited_label),key=lambda x:TIER[x])
        # Authoritative CAMCP-36: E7 -> company-cloud/on-prem only;
        # E8/E9 -> on-prem only. Never accept caller-supplied downgrades.
        if (TIER[label]>=8 and p.destination!='ONPREM') or (TIER[label]==7 and p.destination=='EXTERNAL'):
            raise SecurityDenied('Access denied')
        fp=hashlib.sha256(json.dumps({'trace':i.trace_sha256,'operation':i.operation_ref,
            'agent':i.agent_ref,'tool':i.tool_ref,'target':i.target_ref,'action':i.action,
            'policy':p.policy_revision,'label':label,'destination':p.destination},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return SecurityReceipt(trace_sha256=i.trace_sha256,operation_ref=i.operation_ref,
            event_fingerprint=fp,policy_revision=p.policy_revision,effective_label=label,destination=p.destination)
    except SecurityDenied:raise
    except Exception as exc:raise SecurityDenied('Access denied') from exc


def _audit_digest(data:dict)->str:
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def append_audit(events:tuple[AuditEvent,...], *, receipt:SecurityReceipt, protected:ProtectedDecision,
                 action:Literal['READ','LIST','TOOL_REVIEW','DENY','CANCEL'],
                 decision:Literal['OFFLINE_REVIEW_ONLY','DENIED','CANCELLED','UNKNOWN'],
                 observed_epoch:int)->tuple[AuditEvent,...]:
    """Tamper evident hash-chain, NOT immutable storage or signed cloud export."""
    try:
        if type(events) is not tuple or type(observed_epoch) is not int or observed_epoch<1 or not verify_audit(events):
            raise SecurityDenied('Access denied')
        r=checked(receipt,SecurityReceipt);p=checked(protected,ProtectedDecision)
        if r.trace_sha256!=p.trace_sha256 or r.policy_revision!=p.policy_revision:
            raise SecurityDenied('Access denied')
        if r.effective_label!=max((p.assigned_label,p.inherited_label),key=lambda x:TIER[x]) or r.destination!=p.destination:
            raise SecurityDenied('Access denied')
        if r.mode!='OFFLINE_BOUNDARY_REVIEW_ONLY':raise SecurityDenied('Access denied')
        prior=events[-1].event_sha256 if events else '0'*64
        payload={'schema_version':'camcp11.audit.v1','seq':len(events)+1,'prior_sha256':prior,
          'trace_sha256':r.trace_sha256,'principal_sha256':p.principal_fingerprint,
          'agent_ref':p.agent_ref,'policy_revision':p.policy_revision,
          'mcp_target_ref':p.target_ref,'action':action,'decision':decision,
          'effective_label':r.effective_label,'destination':r.destination,'observed_epoch':observed_epoch}
        event=AuditEvent(**payload,event_sha256=_audit_digest(payload))
        return events+(event,)
    except SecurityDenied:raise
    except Exception as exc:raise SecurityDenied('Access denied') from exc


def verify_audit(events:tuple[AuditEvent,...])->bool:
    """Structural chain check. SHA-256 alone does NOT attest independent origin."""
    try:
        if type(events) is not tuple:return False
        previous='0'*64
        for idx,obj in enumerate(events,1):
            e=checked(obj,AuditEvent)
            data=e.model_dump(mode='python')
            asserted=data.pop('event_sha256')
            if e.seq!=idx or e.prior_sha256!=previous or asserted!=_audit_digest(data):return False
            previous=asserted
        return True
    except Exception:return False


def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP11_OFFLINE_CONTRACT_ONLY'}
