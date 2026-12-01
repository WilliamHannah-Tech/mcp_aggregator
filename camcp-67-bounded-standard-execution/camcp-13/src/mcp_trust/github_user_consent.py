"""CAMCP-55: fail-closed, OFFLINE user-bound GitHub OAuth consent checks.

The protected source interface MUST be implemented by IAM-isolated runtime and
AgentCore Identity. Python models/receipts do not attest to AWS or user identity.
This module never processes or retrieves tokens, URLs, cookies or secrets.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import TrustDenied
from .github_remote import GITHUB_REMOTE_READONLY

_ID = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_-]{2,63}$')
_REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$')
_ISS = 'https://login.microsoftonline.com/'

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class UserReadIntent(Strict):
    """Only caller-controlled fields; no provider, user, tenant or consent claims."""
    target_id: str
    operation_ref: str
    requested_scopes: tuple[str,...]
    @model_validator(mode='after')
    def valid(self):
        if (not _ID.fullmatch(self.target_id) or not _REF.fullmatch(self.operation_ref)
            or not self.requested_scopes or len(set(self.requested_scopes))!=len(self.requested_scopes)
            or not all(re.fullmatch(r'[a-zA-Z0-9:_./-]{1,96}',s) for s in self.requested_scopes)):
            raise ValueError('invalid read intent')
        return self

class VerifiedEntraUser(Strict):
    """Only a protected JWT-verifying adapter may construct trustworthy evidence."""
    tenant_id: str
    subject_id: str
    jwt_issuer: str
    jwt_subject: str
    authentication_method: str
    actor_current: bool
    emergency_revoked: bool
    entitlement_revision: int = Field(ge=1)
    verified_at_epoch: int = Field(ge=1)
    permitted_targets: tuple[str,...]
    @model_validator(mode='after')
    def valid(self):
        if not all(_ID.fullmatch(v) for v in (self.tenant_id,self.subject_id,self.jwt_subject)):
            raise ValueError('invalid user')
        if (not self.jwt_issuer.startswith(_ISS) or not self.jwt_issuer.endswith('/v2.0')
            or self.jwt_issuer != f'{_ISS}{self.tenant_id}/v2.0'
            or self.jwt_subject != self.subject_id
            or self.authentication_method != 'VERIFIED_JWT'
            or len(set(self.permitted_targets))!=len(self.permitted_targets)):
            raise ValueError('identity not bound to Entra JWT')
        return self

class GitHubConsentAssociation(Strict):
    """Sanitized broker metadata; NO OAuth access/refresh token or session URI."""
    tenant_id: str
    subject_id: str
    workload_id: str
    jwt_issuer: str
    jwt_subject: str
    provider_arn: str
    target_id: str
    audience: str
    registry_revision: int = Field(ge=1)
    approved_scopes: tuple[str,...]
    granted_scopes: tuple[str,...]
    consent_state: str
    consent_grant_type: str
    association_revision: int = Field(ge=1)
    consent_checked_at_epoch: int = Field(ge=1)
    expires_at_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        if (not all(_ID.fullmatch(v) for v in (self.tenant_id,self.subject_id,self.jwt_subject,self.workload_id,self.target_id))
            or self.jwt_issuer != f'{_ISS}{self.tenant_id}/v2.0'
            or self.jwt_subject != self.subject_id
            or self.audience != GITHUB_REMOTE_READONLY
            or ':token-vault/' not in self.provider_arn or '/oauth2credentialprovider/' not in self.provider_arn
            or self.consent_state not in ('GRANTED','PENDING','EXPIRED','REVOKED','UNKNOWN')
            or self.consent_grant_type != 'AUTHORIZATION_CODE'
            or not self.approved_scopes or len(self.approved_scopes)!=len(set(self.approved_scopes))
            or not set(self.granted_scopes).issubset(self.approved_scopes)
            or len(self.granted_scopes)!=len(set(self.granted_scopes))):
            raise ValueError('invalid broker association')
        return self

class CurrentGitHubTarget(Strict):
    tenant_id: str
    target_id: str
    registry_revision: int = Field(ge=1)
    endpoint: str
    provider_arn: str
    workload_id: str
    approved_scopes: tuple[str,...]
    target_ready: bool
    catalog_current: bool
    approval_expires_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        if (not _ID.fullmatch(self.tenant_id) or not _ID.fullmatch(self.target_id) or
            not _ID.fullmatch(self.workload_id) or self.endpoint != GITHUB_REMOTE_READONLY or
            ':token-vault/' not in self.provider_arn or
            '/oauth2credentialprovider/' not in self.provider_arn or
            not self.approved_scopes or len(set(self.approved_scopes))!=len(self.approved_scopes)):
            raise ValueError('invalid approved target')
        return self

class ConsentPreflight(Strict):
    target_id: str
    registry_revision: int
    consent_revision: int
    operation_sha256: str
    decision: str = 'REVIEW_ONLY'
    broker_token_retrieved: bool = False
    user_oauth_consent_verified_live: bool = False
    actual_github_permission_verified: bool = False
    permitted_to_execute: bool = False

class ProtectedConsentSource(Protocol):
    """Source methods must independently fetch trusted state EVERY call/retry."""
    def verified_user(self, *, execution_ref: str) -> VerifiedEntraUser: ...
    def approved_target(self, *, tenant_id: str,target_id: str) -> CurrentGitHubTarget: ...
    def current_user_association(self, *, tenant_id: str,subject_id: str,
                                 target_id: str,workload_id: str) -> GitHubConsentAssociation: ...

def plan_user_consent(*, execution_ref: str,intent: UserReadIntent,
                      source: ProtectedConsentSource,now_epoch: int,
                      freshness_seconds: int=30) -> ConsentPreflight:
    """Never returns user identity or credentials; every invocation rechecks sources.

    This is NOT a credential broker call nor evidence of independent consent.
    """
    try:
        if (not isinstance(execution_ref,str) or not _REF.fullmatch(execution_ref)
            or not isinstance(intent,UserReadIntent) or type(now_epoch) is not int
            or now_epoch < 1 or type(freshness_seconds) is not int or not 1<=freshness_seconds<=30):
            raise ValueError('invalid call')
        # Revalidate because Pydantic model_copy(update=...) bypasses validators.
        if set(intent.__dict__) != set(UserReadIntent.model_fields) or intent.__pydantic_extra__:
            raise ValueError('forged intent fields')
        intent=UserReadIntent.model_validate(intent.model_dump())
        p=source.verified_user(execution_ref=execution_ref)
        if not isinstance(p,VerifiedEntraUser):raise ValueError('untrusted principal')
        p=VerifiedEntraUser.model_validate(p.model_dump())
        if (not p.actor_current or p.emergency_revoked or intent.target_id not in p.permitted_targets or
            p.verified_at_epoch>now_epoch or now_epoch-p.verified_at_epoch>freshness_seconds):
            raise ValueError('expired principal')
        t=source.approved_target(tenant_id=p.tenant_id,target_id=intent.target_id)
        if not isinstance(t,CurrentGitHubTarget):raise ValueError('untrusted target')
        t=CurrentGitHubTarget.model_validate(t.model_dump())
        if (t.tenant_id!=p.tenant_id or t.target_id!=intent.target_id or
            not t.target_ready or not t.catalog_current or now_epoch>=t.approval_expires_epoch):
            raise ValueError('unapproved target')
        a=source.current_user_association(tenant_id=p.tenant_id,subject_id=p.subject_id,
                                          target_id=intent.target_id,workload_id=t.workload_id)
        if not isinstance(a,GitHubConsentAssociation):raise ValueError('untrusted association')
        a=GitHubConsentAssociation.model_validate(a.model_dump())
        if (a.tenant_id!=p.tenant_id or a.subject_id!=p.subject_id or
            a.jwt_issuer!=p.jwt_issuer or a.jwt_subject!=p.jwt_subject or
            a.workload_id!=t.workload_id or a.target_id!=intent.target_id or
            a.registry_revision!=t.registry_revision or a.provider_arn!=t.provider_arn or
            a.consent_state!='GRANTED' or a.consent_checked_at_epoch>now_epoch or
            now_epoch-a.consent_checked_at_epoch>freshness_seconds or now_epoch>=a.expires_at_epoch or
            not set(intent.requested_scopes).issubset(set(t.approved_scopes).intersection(a.approved_scopes).intersection(a.granted_scopes))):
            raise ValueError('association mismatch or no current consent')
        payload={'execution':execution_ref,'operation':intent.operation_ref,'tenant':p.tenant_id,
                 'subject':p.subject_id,'target':t.target_id,'revision':t.registry_revision,
                 'association_revision':a.association_revision,'requested_scopes':sorted(intent.requested_scopes)}
        sha=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return ConsentPreflight(target_id=t.target_id,registry_revision=t.registry_revision,
                                consent_revision=a.association_revision,operation_sha256=sha)
    except Exception:
        raise TrustDenied() from None
