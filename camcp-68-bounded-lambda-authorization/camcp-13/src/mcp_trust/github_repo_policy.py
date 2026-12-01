"""CAMCP-56: repository- and argument-bound, metadata-only GitHub MCP read gate.

NO live GitHub authorization, agent credential exchange or MCP invocation occurs.
ProtectedRepoSource must be implemented with independently trusted, IAM-scoped
runtime adapters. Pydantic models are NOT signed proof of identity or approval.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import TrustDenied
from .github_user_consent import (UserReadIntent, ProtectedConsentSource,
                                  VerifiedEntraUser, GitHubConsentAssociation, CurrentGitHubTarget,
                                  plan_user_consent)

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_REPO_PART = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')
_REF = re.compile(r'^refs/(heads|tags)/[A-Za-z0-9][A-Za-z0-9_.\-/]{0,127}$')
_OP = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$')
_SEGMENT = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$')

def safe_repo_part(v: str) -> bool:
    return (isinstance(v,str) and bool(_REPO_PART.fullmatch(v)) and
            v not in ('.','..') and not v.startswith('.') and not v.endswith('.') and '..' not in v)

def safe_path(p: str) -> bool:
    return (isinstance(p,str) and len(p)<=512 and
            (p=='' or (not p.startswith('/') and not p.endswith('/') and
             all(bool(_SEGMENT.fullmatch(s)) and s not in ('.','..') and not s.startswith('.') and '..' not in s
                 for s in p.split('/')))))

def safe_ref(ref: str) -> bool:
    return (isinstance(ref,str) and bool(_REF.fullmatch(ref)) and
            '..' not in ref and not ref.endswith('/') and not ref.endswith('.') and
            all(not part.startswith('.') for part in ref.split('/')[2:]))

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class RepoReadIntent(Strict):
    """Only caller-controlled operation fields; identity/authorization are absent."""
    target_id: str
    operation_ref: str
    tool: str
    owner: str
    repo: str
    path: str
    ref: str
    requested_scopes: tuple[str,...]

    @model_validator(mode='after')
    def valid(self):
        if (not _ID.fullmatch(self.target_id) or not _OP.fullmatch(self.operation_ref) or
            self.tool!='get_file_contents' or not safe_repo_part(self.owner) or
            not safe_repo_part(self.repo) or not safe_path(self.path) or not safe_ref(self.ref) or
            not self.requested_scopes or len(self.requested_scopes)!=len(set(self.requested_scopes)) or
            not all(re.fullmatch(r'[A-Za-z0-9:_./-]{1,96}',s) for s in self.requested_scopes)):
            raise ValueError('invalid GitHub read intent')
        return self

class RepositoryGrant(Strict):
    """Protected operator-approved record; contains NO OAuth tokens or secrets."""
    tenant_id: str
    subject_id: str
    target_id: str
    owner: str
    repo: str
    approved_paths: tuple[str,...]
    approved_refs: tuple[str,...]
    permitted_tools: tuple[str,...]
    approved_scopes: tuple[str,...]
    registry_revision: int = Field(ge=1)
    catalog_version: str
    policy_revision: int = Field(ge=1)
    observed_at_epoch: int = Field(ge=1)
    expires_at_epoch: int = Field(ge=1)
    enabled: bool

    @model_validator(mode='after')
    def valid(self):
        if (not all(_ID.fullmatch(v) for v in (self.tenant_id,self.subject_id,self.target_id)) or
            not safe_repo_part(self.owner) or not safe_repo_part(self.repo) or
            not self.approved_paths or len(set(self.approved_paths))!=len(self.approved_paths) or
            not all(safe_path(p) for p in self.approved_paths) or
            not self.approved_refs or len(set(self.approved_refs))!=len(self.approved_refs) or
            not all(safe_ref(r) for r in self.approved_refs) or
            self.permitted_tools!=('get_file_contents',) or
            not self.approved_scopes or len(set(self.approved_scopes))!=len(self.approved_scopes) or
            not _OP.fullmatch(self.catalog_version)):
            raise ValueError('invalid protected repository grant')
        return self

class RepoPreflight(Strict):
    target_id: str
    tool: str
    registry_revision: int
    policy_revision: int
    operation_sha256: str
    mode: str = 'REVIEW_ONLY'
    actual_github_permission_verified: bool = False
    outbound_credential_retrieved: bool = False
    execution_permitted_by_this_plan: bool = False
    github_request_performed: bool = False

class ProtectedRepoSource(ProtectedConsentSource, Protocol):
    def current_catalog_version(self, *, tenant_id: str, target_id: str) -> str: ...
    def current_repo_policy(self, *, tenant_id: str, subject_id: str,
                            target_id: str, owner: str, repo: str) -> RepositoryGrant: ...

def prepare_repo_read(*, execution_ref: str, intent: RepoReadIntent,
                      source: ProtectedRepoSource, now_epoch: int,
                      freshness_seconds: int=30) -> RepoPreflight:
    """Recheck identity/consent and exact enterprise repo authorization per retry.

    Search tools are disallowed because globally scoped search can leak results
    outside an approved repository. Runtime must also verify real GitHub repo
    permission and enforce exact args before sending a credential-bound request.
    """
    try:
        if (not isinstance(intent,RepoReadIntent) or
            set(intent.__dict__) != set(RepoReadIntent.model_fields) or
            intent.__pydantic_extra__ or type(now_epoch) is not int or now_epoch<1 or
            type(freshness_seconds) is not int or not 1<=freshness_seconds<=30):
            raise ValueError('invalid inputs')
        intent=RepoReadIntent.model_validate(intent.model_dump())
        first=source.verified_user(execution_ref=execution_ref)
        if not isinstance(first, VerifiedEntraUser): raise ValueError('untrusted actor')
        first=VerifiedEntraUser.model_validate(first.model_dump())
        # Existing CAMCP-55 gate independently checks current entitlement, consent,
        # tenant, workload, issuer/sub, provider, registry, and granted scopes.
        consent=plan_user_consent(
            execution_ref=execution_ref,
            intent=UserReadIntent(target_id=intent.target_id,operation_ref=intent.operation_ref,
                                  requested_scopes=intent.requested_scopes),
            source=source,now_epoch=now_epoch,freshness_seconds=freshness_seconds)
        grant=source.current_repo_policy(tenant_id=first.tenant_id,subject_id=first.subject_id,
                                         target_id=intent.target_id,owner=intent.owner,repo=intent.repo)
        if not isinstance(grant,RepositoryGrant):raise ValueError('untrusted grant')
        grant=RepositoryGrant.model_validate(grant.model_dump())
        catalog_version=source.current_catalog_version(tenant_id=first.tenant_id,target_id=intent.target_id)
        if not isinstance(catalog_version,str) or grant.catalog_version!=catalog_version:
            raise ValueError('catalog mismatch')
        if (not grant.enabled or grant.tenant_id!=first.tenant_id or
            grant.subject_id!=first.subject_id or grant.target_id!=intent.target_id or
            grant.owner!=intent.owner or grant.repo!=intent.repo or
            grant.registry_revision!=consent.registry_revision or
            intent.tool not in grant.permitted_tools or
            intent.path not in grant.approved_paths or intent.ref not in grant.approved_refs or
            not set(intent.requested_scopes).issubset(grant.approved_scopes) or
            grant.observed_at_epoch>now_epoch or now_epoch-grant.observed_at_epoch>freshness_seconds or
            now_epoch>=grant.expires_at_epoch):
            raise ValueError('repo access denied')
        # Two-phase identity and association check catches mid-plan user/grant swaps.
        second=source.verified_user(execution_ref=execution_ref)
        if not isinstance(second,VerifiedEntraUser):raise ValueError('untrusted actor')
        second=VerifiedEntraUser.model_validate(second.model_dump())
        if (second != first or not second.actor_current or second.emergency_revoked or
            second.verified_at_epoch>now_epoch or now_epoch-second.verified_at_epoch>freshness_seconds):
            raise ValueError('identity changed')
        t=source.approved_target(tenant_id=first.tenant_id,target_id=intent.target_id)
        a=source.current_user_association(tenant_id=first.tenant_id,
            subject_id=first.subject_id,target_id=intent.target_id,workload_id=t.workload_id)
        if not isinstance(t,CurrentGitHubTarget) or not isinstance(a,GitHubConsentAssociation):
            raise ValueError('untrusted final source')
        t=CurrentGitHubTarget.model_validate(t.model_dump())
        a=GitHubConsentAssociation.model_validate(a.model_dump())
        if (not t.target_ready or not t.catalog_current or t.registry_revision!=grant.registry_revision or
            t.tenant_id!=first.tenant_id or t.target_id!=intent.target_id or
            t.approval_expires_epoch<=now_epoch or
            a.association_revision!=consent.consent_revision or
            a.tenant_id!=first.tenant_id or a.subject_id!=first.subject_id or
            a.provider_arn!=t.provider_arn or a.registry_revision!=grant.registry_revision or
            a.consent_state!='GRANTED' or a.expires_at_epoch<=now_epoch or
            a.consent_checked_at_epoch>now_epoch or now_epoch-a.consent_checked_at_epoch>freshness_seconds):
            raise ValueError('consent changed')
        digest=hashlib.sha256(json.dumps({
            'execution':execution_ref,'operation':intent.operation_ref,
            'tenant':first.tenant_id,'subject':first.subject_id,
            'target':intent.target_id,'repo':[intent.owner,intent.repo],
            'path':intent.path,'ref':intent.ref,'tool':intent.tool,
            'grant_revision':grant.policy_revision,'registry_revision':grant.registry_revision,
            'consent_revision':consent.consent_revision,'scopes':sorted(intent.requested_scopes)
        },sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return RepoPreflight(target_id=intent.target_id,tool=intent.tool,
            registry_revision=grant.registry_revision,policy_revision=grant.policy_revision,
            operation_sha256=digest)
    except Exception:
        raise TrustDenied() from None
