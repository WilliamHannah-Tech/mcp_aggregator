"""CAMCP-102: non-executing, fail-closed final-demo issue-create policy broker.

Nothing here issues GitHub credentials, dispatches an MCP request, or proves a live
Cedar/Entra decision. A thread lock demonstrates local contention only: a
production broker MUST use an atomic durable shared conditional claim and bind
that claim to an authenticated target-side idempotent operation or reconciliation.
"""
from __future__ import annotations

import hashlib
import json
import threading
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .final_github_demo import Denied, Source, _validated
from .github_oauth_target import (OutboundIntent, OAuthProvider, ToolCatalog,
                                  CentralGuard, WriteApproval, review_oauth)

H64 = __import__('re').compile(r'[a-f0-9]{64}\Z')
REF = __import__('re').compile(r'[A-Za-z0-9_./:-]{4,128}\Z')

class Strict(BaseModel):
    model_config=ConfigDict(strict=True, extra='forbid', frozen=True)

def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',',':')).encode()).hexdigest()

def _safe(value: str) -> str:
    if not REF.fullmatch(value) or value.startswith('/') or '//' in value or '..' in value.split('/'):
        raise ValueError('unsafe identifier')
    return value

class BrokerRequest(Strict):
    operation_ref: str
    invocation_ref: str
    message_ref: str
    idempotency_ref: str
    repo_ref: str
    target_ref: str
    action: Literal['repo_metadata_read','repo_file_read','repo_tree_read','create_issue',
                    'create_pull_request','delete_issue','merge_pull_request','admin_repo']
    arguments_sha256: str
    # External input carries no principal/role, credentials, approvals or policy bits.
    @model_validator(mode='after')
    def clean(self):
        for x in (self.operation_ref,self.invocation_ref,self.message_ref,self.idempotency_ref,self.repo_ref,self.target_ref): _safe(x)
        if not H64.fullmatch(self.arguments_sha256): raise ValueError('bad arguments digest')
        return self

class BrokerBoundary(Strict):
    operation_ref: str
    invocation_ref: str
    repo_ref: str
    target_ref: str
    tenant_ref: str
    subject_ref: str
    github_user_ref: str
    outbound_audience_ref: str
    effective_scope_ref: str
    expected_approval_sha256: str
    policy_revision: str
    catalog_revision: str
    catalog_sha256: str
    exact_create_issue_provider_tool_ref: str
    current_original_consent: bool
    user_approval_signature_verified: bool
    security_approval_signature_verified: bool
    employee_active: bool
    revoked: bool
    cedar_enforce: bool
    cedar_permit: bool
    original_specialists_readonly: bool
    direct_mcp_bypass_blocked: bool
    current_egress_permit: bool
    broker_healthy: bool
    authenticated_provider_catalog: bool
    real_dispatch_adapter_installed: Literal[False]=False
    observed_epoch: int=Field(ge=1)
    expires_epoch: int=Field(ge=1)
    @model_validator(mode='after')
    def clean(self):
        for x in (self.operation_ref,self.invocation_ref,self.repo_ref,self.target_ref,self.tenant_ref,
                  self.subject_ref,self.github_user_ref,self.outbound_audience_ref,self.effective_scope_ref,
                  self.policy_revision,self.catalog_revision,self.exact_create_issue_provider_tool_ref): _safe(x)
        if not H64.fullmatch(self.catalog_sha256) or not H64.fullmatch(self.expected_approval_sha256):
            raise ValueError('bad protected digest')
        return self

class ClaimReceipt(Strict):
    status: Literal['READ_REVIEW_ONLY','LOCAL_RESERVED_NO_DISPATCH','DUPLICATE_NO_DISPATCH','UNKNOWN_QUARANTINED']
    operation_sha256: str
    policy_sha256: str
    approval_sha256: str | None
    claim_sha256: str | None
    original_scope: Literal['READ_ONLY','SEPARATELY_APPROVED_CREATE_ISSUE']
    effect_attempted: Literal[False]=False
    approval_consumed_at_provider: Literal[False]=False
    credential_leased: Literal[False]=False
    tool_dispatched: Literal[False]=False
    issue_created: Literal[False]=False
    durable_claim_verified: Literal[False]=False
    cross_worker_exclusion_verified: Literal[False]=False
    genuine_signatures_verified: Literal[False]=False
    live_cedar_verified: Literal[False]=False
    production_certified: Literal[False]=False

class _Claim:
    __slots__=('fingerprint','approval_digest','state','receipt')
    def __init__(self, fingerprint,approval_digest,receipt):
        self.fingerprint=fingerprint
        self.approval_digest=approval_digest
        self.state='RESERVED'
        self.receipt=receipt

class LocalBrokerLedger:
    """Single-process educational reservation; NOT a distributed transaction."""
    def __init__(self, max_claims:int=2):
        if type(max_claims) is not int or not 1<=max_claims<=1000:raise ValueError('invalid bound')
        self._lock=threading.RLock()
        self._claims={}
        self._approvals={}
        self._messages={}
        self._max=max_claims

    def counts(self):
        with self._lock:return {'claims':len(self._claims),'approvals':len(self._approvals),'messages':len(self._messages)}

    def quarantine(self, idempotency_ref:str):
        _safe(idempotency_ref)
        with self._lock:
            c=self._claims.get(idempotency_ref)
            if c is None:raise Denied('unknown effect; cannot manufacture reservation')
            c.state='UNKNOWN'

    def review(self, request:BrokerRequest, provider_source:Source, catalog_source:Source,
               guard_source:Source, approval_source:Source, boundary_source:Source,
               now_epoch:int)->ClaimReceipt:
        request=_validated(BrokerRequest,request)
        if type(now_epoch) is not int or now_epoch<1:raise Denied('untrusted clock')

        def snapshot():
            p=_validated(OAuthProvider,provider_source.get())
            c=_validated(ToolCatalog,catalog_source.get())
            g=_validated(CentralGuard,guard_source.get())
            a_raw=approval_source.get()
            a=_validated(WriteApproval,a_raw) if a_raw is not None else None
            b=_validated(BrokerBoundary,boundary_source.get())
            return p,c,g,a,b

        def authorize(items):
            p,c,g,a,b=items
            for ts in (p.observed_epoch,c.observed_epoch,g.observed_epoch,b.observed_epoch):
                if ts>now_epoch or now_epoch-ts>60:raise Denied('stale protected evidence')
            if now_epoch>=b.expires_epoch:raise Denied('broker policy expired')
            if b.revoked or not all((b.current_original_consent,b.employee_active,b.cedar_enforce,
                b.cedar_permit,b.original_specialists_readonly,b.direct_mcp_bypass_blocked,
                b.current_egress_permit,b.broker_healthy,b.authenticated_provider_catalog)):
                raise Denied('current policy, user or broker unavailable')
            if (request.operation_ref,request.invocation_ref,request.repo_ref,request.target_ref)!=(
                b.operation_ref,b.invocation_ref,b.repo_ref,b.target_ref):
                raise Denied('request outside protected scope')
            if (b.operation_ref,b.repo_ref,b.target_ref,b.tenant_ref,b.subject_ref,b.policy_revision,
                b.catalog_revision,b.catalog_sha256)!=(g.operation_ref,g.repo_ref,g.target_ref,
                g.tenant_ref,g.subject_ref,g.policy_revision,g.catalog_revision,g.catalog_sha256):
                raise Denied('protected policy mismatched')
            if (p.tenant_ref,p.subject_ref,p.expected_github_user_ref,p.outbound_audience_ref)!=(
                b.tenant_ref,b.subject_ref,b.github_user_ref,b.outbound_audience_ref):
                raise Denied('not original employee delegated GitHub identity')
            tool=next(x for x in c.available_tools if x.logical_name=='create_issue')
            if tool.provider_tool_name!=b.exact_create_issue_provider_tool_ref:
                raise Denied('write tool name or schema not approved')
            intent=OutboundIntent(operation_ref=request.operation_ref,invocation_ref=request.invocation_ref,
                repo_ref=request.repo_ref,target_ref=request.target_ref,logical_tool=request.action
                if request.action!='admin_repo' else 'merge_pull_request',arguments_sha256=request.arguments_sha256)
            checked=review_oauth(intent,Source(lambda:p),Source(lambda:c),Source(lambda:g),Source(lambda:a),now_epoch)
            if request.action in ('create_pull_request','delete_issue','merge_pull_request','admin_repo'):
                raise Denied('only create_issue is exceptional; no PR/merge/delete/admin')
            if request.action!='create_issue':
                if checked.proposed_kind!='READ':raise Denied('unexpected read decision')
                return False, None
            if a is None or checked.proposed_kind!='SEPARATE_APPROVED_CREATE_ISSUE':
                raise Denied('explicit protected user plus security approval absent')
            if not (b.user_approval_signature_verified and b.security_approval_signature_verified):
                raise Denied('separate approval signatures absent')
            if a.approval_sha256!=b.expected_approval_sha256:
                raise Denied('approval hash not bound by protected broker')
            if b.effective_scope_ref!='issues:write':
                raise Denied('no approved issue write scope')
            if now_epoch>=min(a.expires_epoch,b.expires_epoch):
                raise Denied('approval expired at dispatch review')
            return True, a.approval_sha256

        # Perform claim transaction inside a local lock. Real workers require a
        # shared conditional transaction plus a downstream idempotent provider.
        with self._lock:
            first=snapshot();write,approval_digest=authorize(first)
            second=snapshot()
            if first!=second:raise Denied('protected state drift before claim')
            authorize(second)
            request_digest=_hash(request.model_dump(mode='json'))
            policy_digest=_hash(second[4].model_dump(mode='json'))
            fingerprint=_hash({'request':request.model_dump(mode='json'),
                'policy':second[4].model_dump(mode='json'),
                'provider':second[0].model_dump(mode='json'),
                'catalog':second[1].model_dump(mode='json'),
                'guard':second[2].model_dump(mode='json'),
                'approval':second[3].model_dump(mode='json') if second[3] else None})
            if not write:
                return ClaimReceipt(status='READ_REVIEW_ONLY',operation_sha256=request_digest,
                    policy_sha256=policy_digest,approval_sha256=None,claim_sha256=None,
                    original_scope='READ_ONLY')
            prior_message=self._messages.get(request.message_ref)
            if prior_message is not None and prior_message!=request.idempotency_ref:
                raise Denied('message identifier rebound to different claim')
            prior=self._claims.get(request.idempotency_ref)
            if prior is not None:
                if prior.fingerprint!=fingerprint or prior.approval_digest!=approval_digest:
                    raise Denied('idempotency key rebound or protected state changed')
                return prior.receipt.model_copy(update={'status':'UNKNOWN_QUARANTINED' if prior.state=='UNKNOWN' else 'DUPLICATE_NO_DISPATCH'})
            if approval_digest in self._approvals:
                raise Denied('one-use approval already reserved for another claim')
            if len(self._claims)>=self._max:raise Denied('bounded local claim budget exhausted')
            claim_digest=_hash({'approval':approval_digest,'fingerprint':fingerprint,
                                'idempotency':request.idempotency_ref})
            receipt=ClaimReceipt(status='LOCAL_RESERVED_NO_DISPATCH',operation_sha256=request_digest,
                policy_sha256=policy_digest,approval_sha256=approval_digest,claim_sha256=claim_digest,
                original_scope='SEPARATELY_APPROVED_CREATE_ISSUE')
            self._claims[request.idempotency_ref]=_Claim(fingerprint,approval_digest,receipt)
            self._approvals[approval_digest]=request.idempotency_ref
            self._messages[request.message_ref]=request.idempotency_ref
            return receipt


def lambda_handler(event,context):
    raise Denied('CAMCP-102 is an offline contract; no executable GitHub broker adapter installed')
