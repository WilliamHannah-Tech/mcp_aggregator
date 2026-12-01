"""CAMCP-94 privacy-safe, correlated offline audit and signed export contracts.

An Ed25519 signature validates *bytes against a chosen public key*. It does NOT
attest collector integrity, audit completeness, immutable cloud retention, KMS,
CloudTrail or an independent security review. This module never dispatches tools.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
ZERO='0'*64
MAX_EVENTS=128

class AuditDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True,frozen=True)

class ProtectedAuditContext(Strict):
    """Protected-origin *shape*, not an authenticated identity assertion."""
    trace_sha256: str
    run_ref: str
    operation_ref: str
    agent_ref: str
    principal_sha256: str
    tenant_sha256: str
    policy_revision: int=Field(ge=1)
    target_ref: str
    observed_epoch: int=Field(ge=1)
    identity_bound: bool
    cedar_enforce: bool
    collector_healthy: bool
    consent_current: bool
    egress_allowed: bool
    log_destination: Literal['ONPREM','COMPANY_CLOUD']
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    classification_provenance_sha256: str

    @model_validator(mode='after')
    def check(self):
        if not all(SHA.fullmatch(v) for v in (self.trace_sha256,self.principal_sha256,self.tenant_sha256,self.classification_provenance_sha256)):
            raise ValueError('Invalid digest')
        if not all(REF.fullmatch(v) for v in (self.run_ref,self.operation_ref,self.agent_ref,self.target_ref)):
            raise ValueError('Invalid reference')
        return self

class UntrustedAuditIntent(Strict):
    """Caller can request an event action only; no policy/context/identity fields."""
    action: Literal['READ','LIST','TOOL_REVIEW','DENY','CANCEL']
    task_ref: str
    invocation_ref: str
    @model_validator(mode='after')
    def refs(self):
        if not REF.fullmatch(self.task_ref) or not REF.fullmatch(self.invocation_ref):
            raise ValueError('Invalid reference')
        return self

class CorrelatedAuditRecord(Strict):
    schema_version: Literal['camcp94.audit.v1']='camcp94.audit.v1'
    sequence: int=Field(ge=1)
    previous_sha256: str
    trace_sha256: str
    run_ref: str
    operation_ref: str
    agent_ref: str
    task_ref: str
    invocation_ref: str
    principal_sha256: str
    tenant_sha256: str
    policy_revision: int=Field(ge=1)
    mcp_target_ref: str
    action: Literal['READ','LIST','TOOL_REVIEW','DENY','CANCEL']
    decision: Literal['OFFLINE_REVIEW_ONLY','DENIED','CANCELLED','UNKNOWN']
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    log_destination: Literal['ONPREM','COMPANY_CLOUD']
    classification_provenance_sha256: str
    observed_epoch: int=Field(ge=1)
    record_sha256: str
    @model_validator(mode='after')
    def refs(self):
        if not all(SHA.fullmatch(v) for v in (self.previous_sha256,self.trace_sha256,self.principal_sha256,self.tenant_sha256,self.classification_provenance_sha256,self.record_sha256)):
            raise ValueError('Invalid digest')
        if not all(REF.fullmatch(v) for v in (self.run_ref,self.operation_ref,self.agent_ref,self.task_ref,self.invocation_ref,self.mcp_target_ref)):
            raise ValueError('Invalid reference')
        return self

class ExportPolicy(Strict):
    export_ref: str
    sink_ref: str
    environment: Literal['LOCAL','DEV','STAGING']
    retention_days: int=Field(ge=1,le=3650)
    expected_kms_key_sha256: str
    expected_cloudtrail_config_sha256: str
    expected_worm_policy_sha256: str
    protected_policy_revision: int=Field(ge=1)
    current: bool
    require_independent_signer: bool
    @model_validator(mode='after')
    def valid(self):
        if not REF.fullmatch(self.export_ref) or not REF.fullmatch(self.sink_ref) or not all(SHA.fullmatch(x) for x in (self.expected_kms_key_sha256,self.expected_cloudtrail_config_sha256,self.expected_worm_policy_sha256)):
            raise ValueError('Invalid policy ref')
        return self

class SignedAuditExport(Strict):
    schema_version: Literal['camcp94.export.v1']='camcp94.export.v1'
    export_ref: str
    environment: Literal['LOCAL','DEV','STAGING']
    sink_ref: str
    retention_days: int=Field(ge=1,le=3650)
    kms_key_sha256: str
    cloudtrail_config_sha256: str
    worm_policy_sha256: str
    policy_revision: int=Field(ge=1)
    record_count: int=Field(ge=1,le=MAX_EVENTS)
    first_seq: Literal[1]=1
    final_head_sha256: str
    records_sha256: str
    observed_epoch: int=Field(ge=1)
    expires_epoch: int=Field(ge=1)
    signer_ref: str
    manifest_sha256: str
    detached_signature_hex: str
    @model_validator(mode='after')
    def validate_refs(self):
        if not REF.fullmatch(self.export_ref) or not REF.fullmatch(self.sink_ref) or not REF.fullmatch(self.signer_ref):
            raise ValueError('Invalid references')
        if not all(SHA.fullmatch(v) for v in (self.kms_key_sha256,self.cloudtrail_config_sha256,self.worm_policy_sha256,self.final_head_sha256,self.records_sha256,self.manifest_sha256)):
            raise ValueError('Invalid digest')
        if not re.fullmatch('[0-9a-f]{128}',self.detached_signature_hex) or self.expires_epoch<=self.observed_epoch:
            raise ValueError('Invalid signed manifest')
        return self

class ExportReview(Strict):
    mode: Literal['OFFLINE_SIGNED_EXPORT_BYTES_ONLY']='OFFLINE_SIGNED_EXPORT_BYTES_ONLY'
    export_ref: str
    records_checked: int
    head_sha256: str
    bytes_signature_verified: Literal[True]=True
    original_source_authenticated: Literal[False]=False
    kms_encryption_verified: Literal[False]=False
    cloudtrail_delivery_verified: Literal[False]=False
    worm_immutability_verified: Literal[False]=False
    retention_enforced_live: Literal[False]=False
    independent_signer_verified_live: Literal[False]=False
    production_certified: Literal[False]=False


def _canonical(data)->bytes:
    return json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')

def _digest(data)->str:
    return hashlib.sha256(_canonical(data)).hexdigest()

def _checked(obj,kind):
    if type(obj) is not kind or set(vars(obj))!=set(kind.model_fields) or obj.__pydantic_extra__:
        raise AuditDenied('Audit denied')
    try:
        return kind.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:
        raise AuditDenied('Audit denied') from exc

def check_chain(records:tuple[CorrelatedAuditRecord,...])->bool:
    try:
        if type(records) is not tuple or len(records)>MAX_EVENTS:return False
        previous=ZERO
        invocations=set()
        stream=None
        epoch=0
        for seq,obj in enumerate(records,1):
            r=_checked(obj,CorrelatedAuditRecord)
            d=r.model_dump(mode='python')
            h=d.pop('record_sha256')
            if r.sequence!=seq or r.previous_sha256!=previous or h!=_digest(d) or r.observed_epoch<epoch:return False
            if r.invocation_ref in invocations:return False
            invocations.add(r.invocation_ref)
            binding=(r.trace_sha256,r.run_ref,r.operation_ref,r.principal_sha256,r.tenant_sha256,r.policy_revision)
            if stream is not None and binding!=stream:return False
            stream=binding
            if (r.effective_label in ('E8','E9') and r.log_destination!='ONPREM'):return False
            previous=h
            epoch=r.observed_epoch
        return True
    except Exception:return False

def append_record(records:tuple[CorrelatedAuditRecord,...], intent:UntrustedAuditIntent, context:ProtectedAuditContext,
                  *,decision:Literal['OFFLINE_REVIEW_ONLY','DENIED','CANCELLED','UNKNOWN'],now_epoch:int)->tuple[CorrelatedAuditRecord,...]:
    try:
        i=_checked(intent,UntrustedAuditIntent);c=_checked(context,ProtectedAuditContext)
        if not check_chain(records) or len(records)>=MAX_EVENTS or type(now_epoch) is not int or now_epoch<c.observed_epoch or now_epoch-c.observed_epoch>5:
            raise AuditDenied('Audit denied')
        if not all((c.identity_bound,c.cedar_enforce,c.collector_healthy,c.consent_current,c.egress_allowed)):
            raise AuditDenied('Audit denied')
        if c.effective_label in ('E8','E9') and c.log_destination!='ONPREM':raise AuditDenied('Audit denied')
        if any(r.invocation_ref==i.invocation_ref for r in records):
            raise AuditDenied('Audit denied')
        if records:
            previous=records[-1]
            if (previous.trace_sha256,previous.run_ref,previous.operation_ref,previous.principal_sha256,previous.tenant_sha256,previous.policy_revision)!=(c.trace_sha256,c.run_ref,c.operation_ref,c.principal_sha256,c.tenant_sha256,c.policy_revision):
                raise AuditDenied('Audit denied')
            if now_epoch<previous.observed_epoch:raise AuditDenied('Audit denied')
        payload=dict(schema_version='camcp94.audit.v1',sequence=len(records)+1,
            previous_sha256=records[-1].record_sha256 if records else ZERO,
            trace_sha256=c.trace_sha256,run_ref=c.run_ref,operation_ref=c.operation_ref,agent_ref=c.agent_ref,
            task_ref=i.task_ref,invocation_ref=i.invocation_ref,principal_sha256=c.principal_sha256,
            tenant_sha256=c.tenant_sha256,policy_revision=c.policy_revision,mcp_target_ref=c.target_ref,
            action=i.action,decision=decision,effective_label=c.effective_label,
            log_destination=c.log_destination,classification_provenance_sha256=c.classification_provenance_sha256,
            observed_epoch=now_epoch)
        return records+(CorrelatedAuditRecord(**payload,record_sha256=_digest(payload)),)
    except AuditDenied:raise
    except Exception as exc:raise AuditDenied('Audit denied') from exc

def _manifest_payload(export:SignedAuditExport)->dict:
    p=_checked(export,SignedAuditExport).model_dump(mode='python')
    p.pop('manifest_sha256');p.pop('detached_signature_hex')
    return p

def sign_offline_export(records:tuple[CorrelatedAuditRecord,...],policy:ExportPolicy,*,private_key:Ed25519PrivateKey,
                        signer_ref:str,now_epoch:int,ttl_seconds:int=300)->SignedAuditExport:
    """Local synthetic fixture signer only. Private key must never be included in artifacts."""
    try:
        p=_checked(policy,ExportPolicy)
        if not isinstance(private_key,Ed25519PrivateKey) or not p.current or type(now_epoch) is not int or now_epoch<1 or type(ttl_seconds) is not int or not (1<=ttl_seconds<=3600) or not REF.fullmatch(signer_ref):
            raise AuditDenied('Audit denied')
        if not records or not check_chain(records) or records[-1].policy_revision!=p.protected_policy_revision or records[-1].observed_epoch>now_epoch:
            raise AuditDenied('Audit denied')
        if any(r.effective_label in ('E8','E9') for r in records) and p.environment!='LOCAL':
            raise AuditDenied('Audit denied')
        payload=dict(schema_version='camcp94.export.v1',export_ref=p.export_ref,environment=p.environment,
            sink_ref=p.sink_ref,retention_days=p.retention_days,kms_key_sha256=p.expected_kms_key_sha256,
            cloudtrail_config_sha256=p.expected_cloudtrail_config_sha256,worm_policy_sha256=p.expected_worm_policy_sha256,
            policy_revision=p.protected_policy_revision,record_count=len(records),first_seq=1,
            final_head_sha256=records[-1].record_sha256,records_sha256=_digest([r.model_dump(mode='python') for r in records]),
            observed_epoch=now_epoch,expires_epoch=now_epoch+ttl_seconds,signer_ref=signer_ref)
        h=_digest(payload)
        sig=private_key.sign(_canonical(payload)).hex()
        return SignedAuditExport(**payload,manifest_sha256=h,detached_signature_hex=sig)
    except AuditDenied:raise
    except Exception as exc:raise AuditDenied('Audit denied') from exc

def verify_offline_export(records:tuple[CorrelatedAuditRecord,...],export:SignedAuditExport,
                          policy:ExportPolicy,*,trusted_public_key:Ed25519PublicKey,expected_signer_ref:str,
                          now_epoch:int)->ExportReview:
    try:
        p=_checked(policy,ExportPolicy);e=_checked(export,SignedAuditExport)
        if type(now_epoch) is not int or not isinstance(trusted_public_key,Ed25519PublicKey) or not p.current or not p.require_independent_signer:
            raise AuditDenied('Audit denied')
        if not records or not check_chain(records) or not (e.observed_epoch<=now_epoch<e.expires_epoch) or not REF.fullmatch(expected_signer_ref):
            raise AuditDenied('Audit denied')
        if (e.export_ref,e.sink_ref,e.environment,e.retention_days,e.kms_key_sha256,e.cloudtrail_config_sha256,e.worm_policy_sha256,e.policy_revision,e.signer_ref)!=(p.export_ref,p.sink_ref,p.environment,p.retention_days,p.expected_kms_key_sha256,p.expected_cloudtrail_config_sha256,p.expected_worm_policy_sha256,p.protected_policy_revision,expected_signer_ref):
            raise AuditDenied('Audit denied')
        if e.record_count!=len(records) or e.final_head_sha256!=records[-1].record_sha256 or e.records_sha256!=_digest([r.model_dump(mode='python') for r in records]):
            raise AuditDenied('Audit denied')
        payload=_manifest_payload(e)
        if _digest(payload)!=e.manifest_sha256:raise AuditDenied('Audit denied')
        trusted_public_key.verify(bytes.fromhex(e.detached_signature_hex),_canonical(payload))
        return ExportReview(export_ref=e.export_ref,records_checked=len(records),head_sha256=e.final_head_sha256)
    except AuditDenied:raise
    except Exception as exc:raise AuditDenied('Audit denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP94_OFFLINE_AUDIT_ONLY'}
