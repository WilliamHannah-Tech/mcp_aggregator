"""CAMCP-99 exact identity/gateway/Cedar/OAuth/MCP boundary contracts.

NON-EXECUTABLE policy rehearsal. Sources are trusted *shapes*, not proof of Entra,
Cedar, GitHub OAuth or AgentCore identity. No network or credential clients.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .final_github_demo import Denied, Source, _validated, _digest

REF = re.compile(r'[A-Za-z0-9_.:/-]{4,160}\Z')
HEX = re.compile(r'[a-f0-9]{64}\Z')
READ_TOOLS = ('repo_metadata_read','repo_file_read','repo_tree_read')

class Strict(BaseModel):
    model_config = ConfigDict(frozen=True,strict=True,extra='forbid')

class ProposedCall(Strict):
    operation_ref: str
    task_ref: str
    invocation_ref: str
    repo_ref: str
    target_ref: str
    tool_name: Literal['repo_metadata_read','repo_file_read','repo_tree_read','create_issue','create_pull_request','delete_issue','merge_pull_request']
    arguments_sha256: str
    path_ref: str = 'repo/root'
    # Deliberately no auth, principal, consent, privilege or approval fields.
    @model_validator(mode='after')
    def bounded(self):
        for x in (self.operation_ref,self.task_ref,self.invocation_ref,self.repo_ref,self.target_ref,self.path_ref):
            if not REF.fullmatch(x) or x.startswith('/') or '..' in x.split('/') or '\\' in x or '//' in x:
                raise ValueError('invalid opaque reference')
        if not HEX.fullmatch(self.arguments_sha256):
            raise ValueError('invalid argument digest')
        return self

class PrincipalTrust(Strict):
    tenant_ref: str
    subject_ref: str
    client_ref: str
    gateway_audience_ref: str
    issuer_ref: str
    token_id_sha256: str
    signature_verified: bool
    issuer_verified: bool
    audience_verified: bool
    token_fresh: bool
    tenant_subject_bound: bool
    employee_active: bool
    observed_epoch: int = Field(ge=1)
    expires_epoch: int = Field(ge=1)

class GatewayTrust(Strict):
    gateway_ref: str
    inbound_audience_ref: str
    target_ref: str
    inbound_auth_enforced: bool
    route_registered: bool
    direct_gateway_bypass_blocked: bool
    observed_epoch: int = Field(ge=1)

class PolicyTrust(Strict):
    operation_ref: str
    tenant_ref: str
    subject_ref: str
    policy_revision: str
    consent_ref: str
    consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_bound_to_user: bool
    original_specialists_readonly: bool
    egress_policy_current: bool
    revoked: bool
    observed_epoch: int = Field(ge=1)

class GitHubOAuthTrust(Strict):
    tenant_ref: str
    subject_ref: str
    github_user_ref: str
    client_ref: str
    target_ref: str
    outbound_audience_ref: str
    user_consent_current: bool
    delegated_user_token: bool
    broker_exchanged_for_target: bool
    token_audience_verified: bool
    token_fresh: bool
    token_revoked: bool
    token_id_sha256: str
    observed_epoch: int = Field(ge=1)

class MCPTrust(Strict):
    target_ref: str
    catalog_revision: str
    repo_ref: str
    readonly_endpoint: bool
    official_github_mcp: bool
    catalog_authenticated: bool
    enterprise_direct_bypass_blocked: bool
    approved_read_tools: tuple[str,...] = READ_TOOLS
    write_tool_name: Literal['create_issue'] = 'create_issue'
    observed_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def catalog(self):
        if self.approved_read_tools!=READ_TOOLS:
            raise ValueError('read tool catalog drift')
        return self

class TrustEnvelope(Strict):
    principal: PrincipalTrust
    gateway: GatewayTrust
    policy: PolicyTrust
    oauth: GitHubOAuthTrust
    target: MCPTrust
    @model_validator(mode='after')
    def structural(self):
        p,g,z,o,t=self.principal,self.gateway,self.policy,self.oauth,self.target
        if p.gateway_audience_ref!=g.inbound_audience_ref or p.issuer_ref==o.outbound_audience_ref:
            raise ValueError('wrong auth resource binding')
        if len({g.target_ref,o.target_ref,t.target_ref})!=1:
            raise ValueError('target mismatch')
        if (p.tenant_ref,p.subject_ref)!=(z.tenant_ref,z.subject_ref) or (p.tenant_ref,p.subject_ref)!=(o.tenant_ref,o.subject_ref):
            raise ValueError('principal mismatch')
        if o.client_ref!=p.client_ref:
            raise ValueError('OAuth client mismatch')
        if p.gateway_audience_ref==o.outbound_audience_ref:
            raise ValueError('forbidden access token passthrough')
        if p.token_id_sha256==o.token_id_sha256:
            raise ValueError('same JWT at separate resource audiences')
        return self

class IssueCreationApproval(Strict):
    tenant_ref: str
    subject_ref: str
    operation_ref: str
    invocation_ref: str
    repo_ref: str
    target_ref: str
    policy_revision: str
    tool_name: Literal['create_issue']='create_issue'
    arguments_sha256: str
    approval_digest: str
    consent_evidence_sha256: str
    explicitly_approved_by_original_user: bool
    independently_approved_by_security: bool
    one_use_only: bool
    observed_epoch: int=Field(ge=1)
    expires_epoch: int=Field(ge=1)
    @model_validator(mode='after')
    def digest(self):
        if not all(HEX.fullmatch(x) for x in (self.arguments_sha256,self.approval_digest,self.consent_evidence_sha256)):
            raise ValueError('invalid approval hash')
        return self

class TrustReceipt(Strict):
    status: Literal['OFFLINE_REVIEW_ONLY']='OFFLINE_REVIEW_ONLY'
    request_sha256: str
    protected_snapshot_sha256: str
    approval_required: bool
    preview_action: Literal['READ_ONLY','NARROW_ISSUE_CREATE']='READ_ONLY'
    reason: Literal['NON_EXECUTABLE_SECURITY_CONTRACT']='NON_EXECUTABLE_SECURITY_CONTRACT'
    live_entra_verified: Literal[False]=False
    live_cedar_verified: Literal[False]=False
    live_oauth_exchanged: Literal[False]=False
    live_gateway_invoked: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    github_issue_created: Literal[False]=False
    approval_consumed: Literal[False]=False
    execution_permitted: Literal[False]=False
    production_certified: Literal[False]=False


def review_trust(call: ProposedCall, protected_source: Source, approval_source: Source, now_epoch: int) -> TrustReceipt:
    """Recheck fixture snapshots; NEVER authorize an actual MCP action."""
    call=_validated(ProposedCall,call)
    if type(now_epoch) is not int or now_epoch < 1:
        raise Denied('invalid clock')
    def snapshot():
        envelope=_validated(TrustEnvelope,protected_source.get())
        raw=approval_source.get()
        approval=_validated(IssueCreationApproval,raw) if raw is not None else None
        return envelope,approval
    def check(env,approval):
        p,g,z,o,t=env.principal,env.gateway,env.policy,env.oauth,env.target
        for ts in (p.observed_epoch,g.observed_epoch,z.observed_epoch,o.observed_epoch,t.observed_epoch):
            if ts>now_epoch or now_epoch-ts>120:raise Denied('stale protected snapshot')
        if now_epoch >= p.expires_epoch or z.revoked or o.token_revoked:
            raise Denied('expired or revoked identity')
        if not all((p.signature_verified,p.issuer_verified,p.audience_verified,p.token_fresh,
                    p.tenant_subject_bound,p.employee_active,g.inbound_auth_enforced,g.route_registered,
                    g.direct_gateway_bypass_blocked,z.consent_current,z.cedar_enforce,z.cedar_permit,
                    z.broker_bound_to_user,z.original_specialists_readonly,z.egress_policy_current,
                    o.user_consent_current,o.delegated_user_token,o.broker_exchanged_for_target,
                    o.token_audience_verified,o.token_fresh,t.readonly_endpoint,t.official_github_mcp,
                    t.catalog_authenticated,t.enterprise_direct_bypass_blocked)):
            raise Denied('unverified protected identity or policy fixture')
        if call.operation_ref!=z.operation_ref or call.repo_ref!=t.repo_ref or call.target_ref!=t.target_ref:
            raise Denied('operation, repo or target mismatch')
        if call.tool_name in READ_TOOLS:
            if call.tool_name not in t.approved_read_tools:raise Denied('unauthorized read tool')
            return False
        if call.tool_name!='create_issue':
            raise Denied('all other writes denied')
        if approval is None:raise Denied('missing write approval')
        if approval.observed_epoch>now_epoch or now_epoch>=approval.expires_epoch:
            raise Denied('stale write approval')
        if not all((approval.explicitly_approved_by_original_user,approval.independently_approved_by_security,approval.one_use_only)):
            raise Denied('not independently approved')
        if (approval.tenant_ref,approval.subject_ref,approval.operation_ref,approval.invocation_ref,
            approval.repo_ref,approval.target_ref,approval.policy_revision,approval.arguments_sha256)!=(
            p.tenant_ref,p.subject_ref,z.operation_ref,call.invocation_ref,t.repo_ref,t.target_ref,
            z.policy_revision,call.arguments_sha256):
            raise Denied('write approval scope mismatch')
        # Approval does not consume itself; broker must atomically enforce one use at live dispatch.
        return True
    first,first_ap=snapshot()
    write=check(first,first_ap)
    fingerprint=hashlib.sha256(json.dumps({'envelope':_digest(first),'approval':_digest(first_ap) if first_ap else None},sort_keys=True).encode()).hexdigest()
    second,second_ap=snapshot()
    if _digest(first)!=_digest(second) or (None if first_ap is None else _digest(first_ap))!=(None if second_ap is None else _digest(second_ap)):
        raise Denied('protected state changed before dispatch rehearsal')
    check(second,second_ap)
    return TrustReceipt(request_sha256=_digest(call),protected_snapshot_sha256=fingerprint,approval_required=write,
                        preview_action='NARROW_ISSUE_CREATE' if write else 'READ_ONLY')


def lambda_handler(event, context):
    return {'decision':'DENIED','reason':'CAMCP99_HAS_NO_LIVE_DISPATCH'}
