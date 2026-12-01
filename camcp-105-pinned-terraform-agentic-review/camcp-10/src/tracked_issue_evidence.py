"""CAMCP-103: offline, independently anchored GitHub-issue evidence contracts.

A valid signed MOCK receipt is NOT a real GitHub issue. Never dispatches a write.
Cryptographic signatures verify bytes against the separately pinned public key,
not whether a remote provider produced those bytes. Real service evidence requires
trusted provider/API verification, independently authenticated audit and approval.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, model_validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .final_github_demo import Denied, _validated
from .issue_policy_broker import ClaimReceipt, BrokerRequest, BrokerBoundary

HEXDIGEST=re.compile(r'[a-f0-9]{64}\Z')
REF=re.compile(r'[a-zA-Z0-9_./:-]{4,128}\Z')
OWNER=re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z')
REPO=re.compile(r'[A-Za-z0-9_.-]{1,100}\Z')

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def safe_ref(v):
    if type(v) is not str or not REF.fullmatch(v) or v.startswith('/') or '..' in v.split('/') or '//' in v:
        raise ValueError('unsafe reference')
    return v

class Strict(BaseModel):
    model_config=ConfigDict(strict=True, extra='forbid', frozen=True)

class ProviderIssueReceipt(Strict):
    """Externally entered metadata; NOT authenticated until provider is checked."""
    provider:Literal['GITHUB']='GITHUB'
    issue_node_ref:str
    repository:str
    issue_number:int=Field(ge=1,le=999999999)
    issue_url:str
    action:Literal['create_issue']='create_issue'
    arguments_sha256:str
    provider_request_ref:str
    provider_observed_epoch:int=Field(ge=1)
    title_sha256:str
    body_sha256:str
    @model_validator(mode='after')
    def valid(self):
        for v in (self.issue_node_ref,self.provider_request_ref):safe_ref(v)
        for v in (self.arguments_sha256,self.title_sha256,self.body_sha256):
            if not HEXDIGEST.fullmatch(v):raise ValueError('invalid content digest')
        p=self.repository.split('/')
        if len(p)!=2 or not OWNER.fullmatch(p[0]) or not REPO.fullmatch(p[1]) or p[1] in ('.','..'):
            raise ValueError('invalid repository')
        # Only the canonical public github.com issue URL, with no query/userinfo/fragment/port.
        u=urlsplit(self.issue_url)
        if (u.scheme,u.netloc,u.path,u.query,u.fragment)!=('https','github.com',
                f'/{self.repository}/issues/{self.issue_number}','',''):
            raise ValueError('issue URL not exact canonical GitHub issue')
        return self

class OriginalAuditBinding(Strict):
    """Allowlisted correlation metadata; no tokens, prompts, raw subject or PII."""
    trace_sha256:str
    principal_pseudonym_sha256:str
    tenant_pseudonym_sha256:str
    operation_ref:str
    invocation_ref:str
    policy_revision:str
    gateway_ref:str
    agent_ref:str
    mcp_target_ref:str
    action:Literal['create_issue']='create_issue'
    decision:Literal['PERMIT_AT_DISPATCH']='PERMIT_AT_DISPATCH'
    broker_claim_sha256:str
    approval_sha256:str
    provider_receipt_sha256:str
    audit_chain_head_sha256:str
    original_source_evidence_sha256:str
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.invocation_ref,self.policy_revision,self.gateway_ref,
                  self.agent_ref,self.mcp_target_ref):safe_ref(v)
        for v in (self.trace_sha256,self.principal_pseudonym_sha256,self.tenant_pseudonym_sha256,
                  self.broker_claim_sha256,self.approval_sha256,self.provider_receipt_sha256,
                  self.audit_chain_head_sha256,self.original_source_evidence_sha256):
            if not HEXDIGEST.fullmatch(v):raise ValueError('bad audit digest')
        return self

class DetachedEvidenceSignature(Strict):
    evidence_sha256:str
    signer_ref:str
    signature_hex:str
    observed_epoch:int=Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        safe_ref(self.signer_ref)
        if not HEXDIGEST.fullmatch(self.evidence_sha256) or not re.fullmatch(r'[a-f0-9]{128}\Z',self.signature_hex):
            raise ValueError('invalid signature format')
        return self

class TrackedIssueEvidence(Strict):
    schema_version:Literal['camcp103.tracked.issue.v1']='camcp103.tracked.issue.v1'
    environment:Literal['DEV','STAGING']
    source_revision_sha256:str
    provider_receipt:ProviderIssueReceipt
    audit:OriginalAuditBinding
    signature:DetachedEvidenceSignature
    independent_reviewer_ref:str
    original_provider_evidence_ref:str
    original_gateway_evidence_ref:str
    original_broker_evidence_ref:str
    @model_validator(mode='after')
    def valid(self):
        if not HEXDIGEST.fullmatch(self.source_revision_sha256):raise ValueError('invalid source revision')
        for v in (self.independent_reviewer_ref,self.original_provider_evidence_ref,
                  self.original_gateway_evidence_ref,self.original_broker_evidence_ref):safe_ref(v)
        if self.independent_reviewer_ref==self.signature.signer_ref:raise ValueError('no independent reviewer')
        return self

class EvidenceReview(Strict):
    status:Literal['OFFLINE_STRUCTURAL_MATCH','DENIED']
    provider_receipt_sha256:str|None
    correlation_sha256:str|None
    local_signature_matched:bool
    source_revision_matched:bool
    original_github_event_verified:Literal[False]=False
    live_gateway_verified:Literal[False]=False
    live_cedar_verified:Literal[False]=False
    independent_reviewer_authenticated:Literal[False]=False
    github_issue_created_by_this_code:Literal[False]=False
    real_provider_receipt_authenticated:Literal[False]=False
    original_audit_authenticated:Literal[False]=False
    production_certified:Literal[False]=False


def strict(cls,obj):
    if type(obj) is not cls or set(vars(obj)) != set(cls.model_fields) or obj.__pydantic_extra__:
        raise Denied('unexpected or forged model fields')
    try:
        return cls.model_validate(obj.model_dump(mode='python'), strict=True)
    except (ValueError,TypeError) as e:
        raise Denied('invalid contract') from e


def review_evidence(bundle:TrackedIssueEvidence,request:BrokerRequest,boundary:BrokerBoundary,
                    reservation:ClaimReceipt, trusted_signer_ref:str,trusted_public_key:bytes,
                    expected_source_revision_sha256:str, now_epoch:int)->EvidenceReview:
    """Review purely local data. A trusted public key alone is NOT provider provenance."""
    for cls,obj in ((TrackedIssueEvidence,bundle),(ProviderIssueReceipt,bundle.provider_receipt),
                    (OriginalAuditBinding,bundle.audit),(DetachedEvidenceSignature,bundle.signature),
                    (BrokerRequest,request),(BrokerBoundary,boundary),(ClaimReceipt,reservation)):
        strict(cls,obj)
    if type(now_epoch) is not int or now_epoch<1:raise Denied('invalid clock')
    if type(trusted_public_key) is not bytes or len(trusted_public_key)!=32 or not safe_ref(trusted_signer_ref):
        raise Denied('untrusted signer configuration')
    if type(expected_source_revision_sha256) is not str or not HEXDIGEST.fullmatch(expected_source_revision_sha256):
        raise Denied('untrusted revision')
    if bundle.source_revision_sha256!=expected_source_revision_sha256:raise Denied('source revision changed')
    if bundle.signature.signer_ref!=trusted_signer_ref:raise Denied('unexpected signer')
    if bundle.signature.observed_epoch>now_epoch or now_epoch-bundle.signature.observed_epoch>120:
        raise Denied('stale or future evidence')
    if bundle.provider_receipt.provider_observed_epoch>now_epoch or now_epoch-bundle.provider_receipt.provider_observed_epoch>120:
        raise Denied('stale or future provider observation')
    if request.action!='create_issue' or reservation.status!='LOCAL_RESERVED_NO_DISPATCH':
        raise Denied('no eligible source claim')
    if reservation.claim_sha256 is None or reservation.approval_sha256 is None:
        raise Denied('missing claim/approval')
    if reservation.operation_sha256!=digest(request.model_dump(mode='json')):
        raise Denied('claim does not bind request bytes')
    if reservation.policy_sha256!=digest(boundary.model_dump(mode='json')):
        raise Denied('claim does not bind protected policy bytes')
    if bundle.provider_receipt.repository!=request.repo_ref or bundle.provider_receipt.arguments_sha256!=request.arguments_sha256:
        raise Denied('provider repository or arguments drift')
    a=bundle.audit
    if (a.operation_ref,a.invocation_ref,a.policy_revision,a.mcp_target_ref,
        a.broker_claim_sha256,a.approval_sha256,a.provider_receipt_sha256)!=(
        request.operation_ref,request.invocation_ref,boundary.policy_revision,request.target_ref,
        reservation.claim_sha256,reservation.approval_sha256,
        digest(bundle.provider_receipt.model_dump(mode='json'))):
        raise Denied('audit correlation mismatch')
    if (boundary.operation_ref,boundary.invocation_ref,boundary.repo_ref,boundary.target_ref)!= (
        request.operation_ref,request.invocation_ref,request.repo_ref,request.target_ref):
        raise Denied('boundary changed')
    if bundle.provider_receipt.provider_request_ref!=request.invocation_ref:
        raise Denied('provider request must bind original invocation')
    signing_data={'schema_version':bundle.schema_version,'environment':bundle.environment,
                  'source_revision_sha256':bundle.source_revision_sha256,
                  'provider_receipt':bundle.provider_receipt.model_dump(mode='json'),
                  'audit':bundle.audit.model_dump(mode='json'),
                  'independent_reviewer_ref':bundle.independent_reviewer_ref,
                  'original_provider_evidence_ref':bundle.original_provider_evidence_ref,
                  'original_gateway_evidence_ref':bundle.original_gateway_evidence_ref,
                  'original_broker_evidence_ref':bundle.original_broker_evidence_ref}
    payload=canonical(signing_data)
    if hashlib.sha256(payload).hexdigest()!=bundle.signature.evidence_sha256:
        raise Denied('signed evidence bytes changed')
    try:Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(bytes.fromhex(bundle.signature.signature_hex),payload)
    except (InvalidSignature,ValueError) as e:raise Denied('local signature failed') from e
    return EvidenceReview(status='OFFLINE_STRUCTURAL_MATCH',
        provider_receipt_sha256=digest(bundle.provider_receipt.model_dump(mode='json')),
        correlation_sha256=digest(bundle.audit.model_dump(mode='json')),
        local_signature_matched=True,source_revision_matched=True)

def lambda_handler(event, context):
    raise Denied('CAMCP-103 has no live write adapter and never creates GitHub issues')
