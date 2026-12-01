"""CAMCP-101: NON-EXECUTABLE user-bound GitHub OAuth and MCP catalog contracts.

Synthetic protected sources are not credentials or provider attestations. No HTTP,
OAuth exchange, MCP call, GitHub mutation, token logging or dispatch is performed.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .final_github_demo import Denied, Source, _validated

H64 = re.compile(r"[0-9a-f]{64}\Z")
REF = re.compile(r"[A-Za-z0-9_.:/-]{4,140}\Z")
READ = ('repo_metadata_read', 'repo_file_read', 'repo_tree_read')
ALL = READ + ('create_issue',)

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)

def _hash(obj: BaseModel) -> str:
    return hashlib.sha256(json.dumps(obj.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest()

def _ref(s: str):
    if not REF.fullmatch(s) or '..' in s.split('/') or s.startswith('/') or '//' in s or '\\' in s:
        raise ValueError('unsafe reference')
    return s

class OutboundIntent(Strict):
    operation_ref: str
    invocation_ref: str
    repo_ref: str
    target_ref: str
    logical_tool: Literal['repo_metadata_read','repo_file_read','repo_tree_read','create_issue',
                          'create_pull_request','delete_issue','merge_pull_request']
    arguments_sha256: str
    # Deliberately no token, principal, approval, authority or provider scope fields.
    @model_validator(mode='after')
    def valid(self):
        for v in (self.operation_ref,self.invocation_ref,self.repo_ref,self.target_ref): _ref(v)
        if not H64.fullmatch(self.arguments_sha256): raise ValueError('bad arguments digest')
        return self

class OAuthProvider(Strict):
    operation_ref: str
    target_ref: str
    provider_ref: str
    gateway_ref: str
    aws_account_ref: str
    region_ref: str
    expected_github_user_ref: str
    tenant_ref: str
    subject_ref: str
    client_ref: str
    outbound_audience_ref: str
    inbound_audience_ref: str
    grant_type: Literal['authorization_code','token_exchange','client_credentials','token_passthrough']
    user_delegated: bool
    inbound_signature_verified: bool
    github_oauth_consent_current: bool
    broker_binds_original_employee: bool
    outbound_resource_audience_verified: bool
    token_revoked: bool
    token_fresh: bool
    token_sha256: str
    inbound_token_sha256: str
    scopes: tuple[str,...]
    provider_registered: bool
    provider_healthy: bool
    outbound_mcp_target_registered: bool
    no_client_secret_logging: bool
    observed_epoch: int = Field(ge=1)
    expires_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def bounded(self):
        for v in (self.operation_ref,self.target_ref,self.provider_ref,self.gateway_ref,self.aws_account_ref,
                  self.region_ref,self.expected_github_user_ref,self.tenant_ref,self.subject_ref,self.client_ref,
                  self.outbound_audience_ref,self.inbound_audience_ref): _ref(v)
        if not H64.fullmatch(self.token_sha256) or not H64.fullmatch(self.inbound_token_sha256):
            raise ValueError('invalid token fingerprint')
        if not 1<=len(self.scopes)<=8 or len(set(self.scopes))!=len(self.scopes) or any(not REF.fullmatch(s) for s in self.scopes):
            raise ValueError('invalid scopes')
        return self

class ToolEntry(Strict):
    logical_name: Literal['repo_metadata_read','repo_file_read','repo_tree_read','create_issue']
    provider_tool_name: str
    schema_sha256: str
    description_sha256: str
    read_only: bool
    @model_validator(mode='after')
    def bounded(self):
        _ref(self.provider_tool_name)
        if not H64.fullmatch(self.schema_sha256) or not H64.fullmatch(self.description_sha256):
            raise ValueError('invalid tool hashes')
        if self.logical_name!='create_issue' and not self.read_only:
            raise ValueError('read tool must be read-only')
        if self.logical_name=='create_issue' and self.read_only:
            raise ValueError('create_issue is a write')
        return self

def tools_sha256(items: tuple[ToolEntry,...]) -> str:
    return hashlib.sha256(json.dumps([i.model_dump(mode='json') for i in items],sort_keys=True,separators=(',',':')).encode()).hexdigest()

class ToolCatalog(Strict):
    target_ref: str
    repo_ref: str
    official_github_mcp: bool
    authenticated_remote_sync: bool
    catalog_revision: str
    pinned_catalog_sha256: str
    target_endpoint_sha256: str
    endpoint_allowlisted: bool
    redirects_forbidden: bool
    enterprise_direct_bypass_blocked: bool
    available_tools: tuple[ToolEntry,...]
    observed_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def bounded(self):
        for v in (self.target_ref,self.repo_ref,self.catalog_revision): _ref(v)
        if not H64.fullmatch(self.pinned_catalog_sha256) or not H64.fullmatch(self.target_endpoint_sha256):
            raise ValueError('catalog hash invalid')
        if tuple(t.logical_name for t in self.available_tools)!=ALL:
            raise ValueError('unexpected/missing catalog tools')
        if len(set(t.provider_tool_name for t in self.available_tools))!=len(ALL):
            raise ValueError('duplicate provider tool names')
        if self.pinned_catalog_sha256!=tools_sha256(self.available_tools):
            raise ValueError('catalog digest does not match synchronized tool bytes')
        return self

class CentralGuard(Strict):
    operation_ref: str
    repo_ref: str
    target_ref: str
    tenant_ref: str
    subject_ref: str
    gateway_ref: str
    policy_revision: str
    catalog_revision: str
    catalog_sha256: str
    consent_current: bool
    employee_active: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_bound_to_user: bool
    egress_policy_current: bool
    direct_bypass_blocked: bool
    older_specialists_readonly: bool
    revoked: bool
    observed_epoch: int = Field(ge=1)

class WriteApproval(Strict):
    operation_ref: str
    invocation_ref: str
    repo_ref: str
    target_ref: str
    subject_ref: str
    tenant_ref: str
    logical_tool: Literal['create_issue']='create_issue'
    arguments_sha256: str
    policy_revision: str
    explicitly_approved_by_user: bool
    independently_approved_by_security: bool
    one_use_only: bool
    durable_atomic_claim_required: bool
    approval_sha256: str
    expires_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def hashes(self):
        if not all(H64.fullmatch(v) for v in (self.arguments_sha256,self.approval_sha256)):
            raise ValueError('bad approval hash')
        return self

class OAuthReview(Strict):
    status: Literal['OFFLINE_OAUTH_TARGET_REVIEW_ONLY']='OFFLINE_OAUTH_TARGET_REVIEW_ONLY'
    proposed_kind: Literal['READ','SEPARATE_APPROVED_CREATE_ISSUE']
    operation_sha256: str
    catalog_sha256: str
    provider_sha256: str
    user_approval_required: bool
    live_github_oauth_verified: Literal[False]=False
    real_github_identity_verified: Literal[False]=False
    authenticated_catalog_sync_verified: Literal[False]=False
    live_cedar_verified: Literal[False]=False
    credential_leased: Literal[False]=False
    tool_dispatched: Literal[False]=False
    issue_created: Literal[False]=False
    execution_permitted: Literal[False]=False
    production_certified: Literal[False]=False


def review_oauth(intent:OutboundIntent, provider_source:Source, catalog_source:Source,
                 guard_source:Source, approval_source:Source, now_epoch:int)->OAuthReview:
    intent=_validated(OutboundIntent,intent)
    if type(now_epoch) is not int or now_epoch<1: raise Denied('invalid clock')
    def snapshot():
        p=_validated(OAuthProvider,provider_source.get())
        c=_validated(ToolCatalog,catalog_source.get())
        g=_validated(CentralGuard,guard_source.get())
        raw=approval_source.get()
        a=_validated(WriteApproval,raw) if raw is not None else None
        return p,c,g,a
    def evaluate(p,c,g,a):
        for ts in (p.observed_epoch,c.observed_epoch,g.observed_epoch):
            if ts>now_epoch or now_epoch-ts>120: raise Denied('stale protected source')
        if now_epoch>=p.expires_epoch: raise Denied('expired outbound token')
        if p.grant_type not in ('authorization_code','token_exchange') or not p.user_delegated:
            raise Denied('no app-only or passthrough GitHub grants')
        if p.inbound_audience_ref==p.outbound_audience_ref or p.token_sha256==p.inbound_token_sha256:
            raise Denied('no inbound token passthrough')
        if p.token_revoked or g.revoked or not all((p.inbound_signature_verified,p.github_oauth_consent_current,
                p.broker_binds_original_employee,p.outbound_resource_audience_verified,p.token_fresh,
                p.provider_registered,p.provider_healthy,p.outbound_mcp_target_registered,
                p.no_client_secret_logging,c.official_github_mcp,c.authenticated_remote_sync,
                c.endpoint_allowlisted,c.redirects_forbidden,c.enterprise_direct_bypass_blocked,
                g.consent_current,g.employee_active,g.cedar_enforce,g.cedar_permit,g.broker_bound_to_user,
                g.egress_policy_current,g.direct_bypass_blocked,g.older_specialists_readonly)):
            raise Denied('revoked/unverified broker, target, policy, or user')
        if (intent.operation_ref,intent.repo_ref,intent.target_ref)!=(p.operation_ref,g.repo_ref,p.target_ref):
            raise Denied('wrong operation or repository')
        if (p.operation_ref,p.target_ref)!=(g.operation_ref,g.target_ref) or (c.target_ref,c.repo_ref)!=(g.target_ref,g.repo_ref):
            raise Denied('catalog or broker scope mismatch')
        if (c.catalog_revision,c.pinned_catalog_sha256)!=(g.catalog_revision,g.catalog_sha256):
            raise Denied('untrusted catalog revision or tools')
        if (p.tenant_ref,p.subject_ref,p.gateway_ref)!=(g.tenant_ref,g.subject_ref,g.gateway_ref):
            raise Denied('wrong original employee binding')
        if p.expected_github_user_ref==g.subject_ref:
            raise Denied('identity aliases must remain distinct')
        if 'repo:read' not in p.scopes:raise Denied('missing narrowly approved read scope fixture')
        if intent.logical_tool not in ALL:raise Denied('unsupported tool')
        entry=next(x for x in c.available_tools if x.logical_name==intent.logical_tool)
        if intent.logical_tool!='create_issue':
            if not entry.read_only:raise Denied('read tool changed to write')
            return 'READ'
        if 'issues:write' not in p.scopes:raise Denied('missing issue-write provider grant')
        if a is None or not all((a.explicitly_approved_by_user,a.independently_approved_by_security,
                                   a.one_use_only,a.durable_atomic_claim_required)):
            raise Denied('missing human one-use approval')
        if now_epoch>=a.expires_epoch:raise Denied('expired approval')
        if (a.operation_ref,a.invocation_ref,a.repo_ref,a.target_ref,a.tenant_ref,a.subject_ref,a.policy_revision,
            a.arguments_sha256)!=(intent.operation_ref,intent.invocation_ref,intent.repo_ref,intent.target_ref,
                g.tenant_ref,g.subject_ref,g.policy_revision,intent.arguments_sha256):
            raise Denied('issue write approval scope mismatch')
        return 'SEPARATE_APPROVED_CREATE_ISSUE'
    first=snapshot();kind=evaluate(*first)
    second=snapshot()
    if first!=second:raise Denied('protected source drift')
    evaluate(*second)
    return OAuthReview(proposed_kind=kind,operation_sha256=_hash(intent),catalog_sha256=_hash(first[1]),
                       provider_sha256=_hash(first[0]),user_approval_required=kind!='READ')


def lambda_handler(event,context):
    raise Denied('No executable outbound OAuth/MCP adapter is installed')
