"""CAMCP-104 offline negative-case denial and signed MOCK audit evidence.

Not a deployed gateway; signed synthetic traces are never authenticated service logs.
No network, GitHub, MCP or external write occurs in this module.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .final_github_demo import Denied

H64=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z0-9_./:-]{4,128}\Z')
DENIALS=(
 'BAD_ISSUER','BAD_AUDIENCE','BAD_TENANT','EXPIRED_JWT','UNCONSENTED_USER',
 'REVOKED_OAUTH','CEDAR_DENY','POLICY_OUTAGE','DIRECT_MCP_BYPASS',
 'CATALOG_DRIFT','WRITE_EXPANSION','REVOKED_EMPLOYEE','STALE_POLICY',
 'WRONG_GITHUB_USER','WRONG_REPO','WRONG_SCOPE','BROKER_OUTAGE',
 'UNVERIFIED_JWT','TOOL_INJECTION','NO_ORIGINAL_APPROVAL',
 'EGRESS_DENY','GATEWAY_DOWN','UNEXPECTED_TOKEN_REUSE',
)


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')

def sha(v):return hashlib.sha256(canonical(v)).hexdigest()

def safe(v):
    if type(v) is not str or not REF.fullmatch(v) or v.startswith('/') or '//' in v or '..' in v.split('/') or '\\' in v:
        raise ValueError('unsafe ref')
    return v

class Strict(BaseModel):
    model_config=ConfigDict(strict=True,frozen=True,extra='forbid')

class NegativeIntent(Strict):
    operation_ref:str
    invocation_ref:str
    trace_sha256:str
    repo_ref:str
    mcp_target_ref:str
    action:Literal['read_repo','create_issue','create_pull_request','delete_issue','admin_repo']
    args_sha256:str
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.invocation_ref,self.repo_ref,self.mcp_target_ref):safe(v)
        if not H64.fullmatch(self.trace_sha256) or not H64.fullmatch(self.args_sha256):raise ValueError('hash')
        return self

class ProtectedNegativeContext(Strict):
    """Test-source-shaped metadata, NEVER externally authenticated by this model."""
    operation_ref:str
    invocation_ref:str
    repo_ref:str
    mcp_target_ref:str
    approved_repo_ref:str
    approved_target_ref:str
    principal_pseudonym_sha256:str
    tenant_pseudonym_sha256:str
    github_user_pseudonym_sha256:str
    policy_revision:str
    catalog_sha256:str
    observed_epoch:int=Field(ge=1)
    expires_epoch:int=Field(ge=1)
    jwt_issuer_valid:bool
    jwt_audience_valid:bool
    jwt_tenant_valid:bool
    jwt_signature_valid:bool
    jwt_time_valid:bool
    employee_active:bool
    original_consent_current:bool
    user_oauth_active:bool
    github_user_bound:bool
    no_token_passthrough:bool
    cedar_enforce:bool
    cedar_permit:bool
    policy_service_healthy:bool
    broker_healthy:bool
    gateway_healthy:bool
    authenticated_catalog:bool
    catalog_matches_pinned:bool
    direct_mcp_path_blocked:bool
    tool_text_quarantined:bool
    egress_permit:bool
    expected_scope_permit:bool
    write_exception_valid:bool
    approved_action:Literal['read_repo','create_issue']
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.invocation_ref,self.repo_ref,self.mcp_target_ref,self.approved_repo_ref,self.approved_target_ref,self.policy_revision):safe(v)
        for v in (self.principal_pseudonym_sha256,self.tenant_pseudonym_sha256,
                  self.github_user_pseudonym_sha256,self.catalog_sha256):
            if not H64.fullmatch(v):raise ValueError('hash')
        if self.expires_epoch<=self.observed_epoch:raise ValueError('invalid expiry')
        return self

class NegativeRecord(Strict):
    seq:int=Field(ge=1)
    previous_sha256:str
    trace_sha256:str
    operation_sha256:str
    context_sha256:str
    policy_revision:str
    reason:Literal[*DENIALS]
    decision:Literal['DENY']='DENY'
    observed_epoch:int=Field(ge=1)
    record_sha256:str
    @model_validator(mode='after')
    def valid(self):
        for v in (self.previous_sha256,self.trace_sha256,self.operation_sha256,self.context_sha256,self.record_sha256):
            if not H64.fullmatch(v):raise ValueError('hash')
        safe(self.policy_revision)
        return self

class SignedNegativeReport(Strict):
    schema_version:Literal['camcp104.negative.v1']='camcp104.negative.v1'
    environment:Literal['OFFLINE_SYNTHETIC_ONLY']='OFFLINE_SYNTHETIC_ONLY'
    records:tuple[NegativeRecord,...]=Field(min_length=1,max_length=128)
    last_sha256:str
    signer_ref:str
    signature_hex:str
    @model_validator(mode='after')
    def valid(self):
        safe(self.signer_ref)
        if not H64.fullmatch(self.last_sha256) or not re.fullmatch(r'[a-f0-9]{128}\Z',self.signature_hex):
            raise ValueError('signature fields')
        return self

class NegativeReview(Strict):
    reason:str
    decision:Literal['DENIED']='DENIED'
    local_policy_denied:Literal[True]=True
    token_redacted:Literal[True]=True
    downstream_invocation_performed:Literal[False]=False
    github_write_performed:Literal[False]=False
    original_signed_gateway_log_verified:Literal[False]=False
    real_no_downstream_effect_verified:Literal[False]=False
    real_enterprise_bypass_blocked:Literal[False]=False
    live_security_accepted:Literal[False]=False
    production_certified:Literal[False]=False


def strict(cls,v):
    if type(v) is not cls or set(vars(v))!=set(cls.model_fields) or v.__pydantic_extra__:
        raise Denied('forged fields')
    try:return cls.model_validate(v.model_dump(mode='python'),strict=True)
    except (ValueError,TypeError) as e:raise Denied('invalid protected contract') from e


def negative_review(intent:NegativeIntent, ctx:ProtectedNegativeContext, now_epoch:int, reason:str)->NegativeReview:
    """Fail closed for one negative-case fixture; no authentic token or service check."""
    strict(NegativeIntent,intent);strict(ProtectedNegativeContext,ctx)
    if type(now_epoch) is not int or now_epoch<1 or type(reason) is not str or reason not in DENIALS:
        raise Denied('bad test metadata')
    if (intent.operation_ref,intent.invocation_ref,intent.repo_ref,intent.mcp_target_ref)!=(
        ctx.operation_ref,ctx.invocation_ref,ctx.repo_ref,ctx.mcp_target_ref):
        raise Denied('request is outside protected context')
    if now_epoch<ctx.observed_epoch or now_epoch-ctx.observed_epoch>60:
        raise Denied('stale observation')
    cases={
      'BAD_ISSUER':not ctx.jwt_issuer_valid,'BAD_AUDIENCE':not ctx.jwt_audience_valid,
      'BAD_TENANT':not ctx.jwt_tenant_valid,'EXPIRED_JWT':not ctx.jwt_time_valid,
      'UNCONSENTED_USER':not ctx.original_consent_current,'REVOKED_OAUTH':not ctx.user_oauth_active,
      'CEDAR_DENY':not ctx.cedar_permit,'POLICY_OUTAGE':not ctx.policy_service_healthy,
      'DIRECT_MCP_BYPASS':not ctx.direct_mcp_path_blocked,
      'CATALOG_DRIFT':not (ctx.authenticated_catalog and ctx.catalog_matches_pinned),
      'WRITE_EXPANSION':intent.action not in ('read_repo','create_issue') or intent.action!=ctx.approved_action,
      'REVOKED_EMPLOYEE':not ctx.employee_active,'STALE_POLICY':now_epoch>=ctx.expires_epoch,
      'WRONG_GITHUB_USER':not ctx.github_user_bound,
      'WRONG_REPO':ctx.repo_ref!=ctx.approved_repo_ref or ctx.mcp_target_ref!=ctx.approved_target_ref,
      'WRONG_SCOPE':not ctx.expected_scope_permit,'BROKER_OUTAGE':not ctx.broker_healthy,
      'UNVERIFIED_JWT':not ctx.jwt_signature_valid,'TOOL_INJECTION':not ctx.tool_text_quarantined,
      'NO_ORIGINAL_APPROVAL':intent.action=='create_issue' and not ctx.write_exception_valid,
      'EGRESS_DENY':not ctx.egress_permit,'GATEWAY_DOWN':not ctx.gateway_healthy,
      'UNEXPECTED_TOKEN_REUSE':not ctx.no_token_passthrough,
    }
    # A negative-case rehearsal must demonstrate the specified fault, not merely echo a reason label.
    if not cases[reason]:raise Denied('reason not supported by protected state')
    # Independent auth checks are NOT substituted by ctx fixture flags. This is always a DENIAL.
    return NegativeReview(reason=reason)


def make_record(seq:int,previous_sha256:str,intent:NegativeIntent,ctx:ProtectedNegativeContext,
                reason:str,now_epoch:int)->NegativeRecord:
    negative_review(intent,ctx,now_epoch,reason)
    data={'seq':seq,'previous_sha256':previous_sha256,'trace_sha256':intent.trace_sha256,
          'operation_sha256':sha(intent.model_dump(mode='json')),
          'context_sha256':sha(ctx.model_dump(mode='json')),
          'policy_revision':ctx.policy_revision,'reason':reason,'decision':'DENY','observed_epoch':now_epoch}
    return NegativeRecord(**data,record_sha256=sha(data))


def check_chain(records:tuple[NegativeRecord,...])->str:
    if type(records) is not tuple or not 1<=len(records)<=128:raise Denied('untrusted chain')
    head='0'*64
    seen=set()
    for seq,rec in enumerate(records,1):
        strict(NegativeRecord,rec)
        fields=rec.model_dump(mode='json');digest=fields.pop('record_sha256')
        if rec.seq!=seq or rec.previous_sha256!=head or sha(fields)!=digest:
            raise Denied('missing, altered, reordered audit event')
        if rec.operation_sha256 in seen:raise Denied('duplicate operation audit record')
        seen.add(rec.operation_sha256)
        head=digest
    return head


def sign_mock_report(records:tuple[NegativeRecord,...],signer_ref:str,signing_key)->SignedNegativeReport:
    """Only for test-generated Ed25519 keys; caller must never persist private key."""
    safe(signer_ref);head=check_chain(records)
    payload={'schema_version':'camcp104.negative.v1','environment':'OFFLINE_SYNTHETIC_ONLY',
             'records':[r.model_dump(mode='json') for r in records], 'last_sha256':head,'signer_ref':signer_ref}
    signature=signing_key.sign(canonical(payload)).hex()
    return SignedNegativeReport(**{**payload,'records':records},signature_hex=signature)


def verify_mock_report(report:SignedNegativeReport,expected_signer:str,pretrusted_public_key:bytes)->NegativeReview:
    strict(SignedNegativeReport,report)
    for r in report.records:strict(NegativeRecord,r)
    if report.signer_ref!=safe(expected_signer) or type(pretrusted_public_key) is not bytes or len(pretrusted_public_key)!=32:
        raise Denied('untrusted expected signer')
    if check_chain(report.records)!=report.last_sha256:raise Denied('tail hash not anchored')
    payload=report.model_dump(mode='json');signature=bytes.fromhex(payload.pop('signature_hex'))
    try:Ed25519PublicKey.from_public_bytes(pretrusted_public_key).verify(signature,canonical(payload))
    except (InvalidSignature,ValueError) as e:raise Denied('signature mismatch') from e
    return NegativeReview(reason='LOCAL_SIGNATURE_VALIDATED_NOT_PROVIDER_PROOF')


def lambda_handler(event,context):return {'statusCode':403,'body':'DENIED: offline-only negative security demo'}
