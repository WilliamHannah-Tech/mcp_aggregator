"""CAMCP-72: fail-closed, review-only contracts for GitHub external-effect idempotency.

No GitHub API, AWS call, actual commit, cloud token, approval or dispatch here.
A ledger lease or matching blob digest alone cannot prove a GitHub commit's identity.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any, Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

OPAQUE = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,63}$')
SHA256 = re.compile(r'^[a-f0-9]{64}$')
SHA1 = re.compile(r'^[a-f0-9]{40}$')
PART = re.compile(r'^[A-Za-z0-9_.-]{1,100}$')
PATH = re.compile(r'^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$')
REF = re.compile(r'^refs/heads/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$')

class WriteDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class WriteIntent(Strict):
    """Only acceptable client/workflow fields; no user roles or approvals."""
    operation_ref: str
    args_sha256: str
    expected_ledger_version: int = Field(ge=0, le=1_000_000)

    @model_validator(mode='after')
    def validate_fields(self):
        if not OPAQUE.fullmatch(self.operation_ref) or not SHA256.fullmatch(self.args_sha256):
            raise ValueError('Invalid operation')
        return self

class TrustedWrite(Strict):
    """Typed PROTECTED adapter data; these booleans are NOT live attestations."""
    operation_ref: str
    args_sha256: str
    tenant_id: str
    subject_id: str
    target_name: str
    owner: str
    repo: str
    path: str
    ref: str
    tool: Literal['create_or_update_file']
    expected_blob_sha: str | None
    expected_branch_sha: str
    intended_content_sha256: str
    unique_operation_marker: str
    ledger_version: int = Field(ge=0)
    policy_revision: int = Field(ge=1)
    approval_revision: int = Field(ge=1)
    observed_epoch: int = Field(gt=0)
    expires_epoch: int = Field(gt=0)
    status: Literal['NEW','RESERVED','IN_FLIGHT','UNKNOWN_OUTCOME','CONFIRMED','CANCELLED']
    actor_current: bool
    cedar_enforce: bool
    cedar_permit_current: bool
    repo_grant_current: bool
    human_approval_current: bool
    approval_claimed_once: bool
    github_user_consent_current: bool
    user_bound_credential_available: bool
    registry_current: bool
    emergency_revoked: bool
    readonly_target: bool
    verified_write_target: bool

    @model_validator(mode='after')
    def fields_valid(self):
        if not all(OPAQUE.fullmatch(v) for v in (self.operation_ref,self.tenant_id,self.subject_id,self.target_name)):
            raise ValueError('Bad identity binding')
        if not PART.fullmatch(self.owner) or not PART.fullmatch(self.repo) or self.owner in ('.','..') or self.repo in ('.','..'):
            raise ValueError('Bad repository')
        if not PATH.fullmatch(self.path) or any(x in ('.','..') for x in self.path.split('/')):
            raise ValueError('Bad file path')
        if not REF.fullmatch(self.ref) or any(x in ('.','..') for x in self.ref.split('/')):
            raise ValueError('Bad branch')
        if self.expected_blob_sha is not None and not SHA1.fullmatch(self.expected_blob_sha):
            raise ValueError('Bad blob sha')
        if not SHA1.fullmatch(self.expected_branch_sha):
            raise ValueError('Bad branch sha')
        if not all(SHA256.fullmatch(v) for v in (self.args_sha256,self.intended_content_sha256)):
            raise ValueError('Bad argument digest')
        if not OPAQUE.fullmatch(self.unique_operation_marker):
            raise ValueError('Bad unique marker')
        return self

class RemoteObservation(Strict):
    """Must be fetched with verified user authorization from the exact repository and branch.

    A match on content SHA alone is NEVER sufficient to confirm an effect.
    """
    operation_ref: str
    owner: str
    repo: str
    path: str
    ref: str
    observed_commit_sha: str | None
    observed_content_sha256: str | None
    verified_commit_marker: str | None
    permission_verified: bool
    branch_lineage_verified: bool
    commit_provenance_verified: bool
    observed_epoch: int = Field(gt=0)

class Review(Strict):
    mode: Literal['OFFLINE_IDEMPOTENCY_REVIEW_ONLY'] = 'OFFLINE_IDEMPOTENCY_REVIEW_ONLY'
    disposition: Literal['FIRST_ATTEMPT_REVIEW','HOLD_UNKNOWN','ALREADY_CONFIRMED','MANUAL_REVIEW']
    fingerprint: str
    github_write_permitted: bool = False
    github_write_called: bool = False
    ledger_changed_live: bool = False
    github_effect_verified_live: bool = False
    production_ready: bool = False

class ProtectedSource(Protocol):
    def current(self, operation_ref: str) -> TrustedWrite: ...
    def reread(self, operation_ref: str) -> TrustedWrite: ...

def checked(value:Any, typ:type):
    if type(value) is not typ or set(vars(value))!=set(typ.model_fields) or getattr(value,'__pydantic_extra__',None):
        raise WriteDenied('Access denied')
    try:
        return typ.model_validate(vars(value))
    except Exception as exc:
        raise WriteDenied('Access denied') from exc

def _validate(s:TrustedWrite,i:WriteIntent,now:int)->TrustedWrite:
    s=checked(s,TrustedWrite)
    if (s.operation_ref!=i.operation_ref or s.args_sha256!=i.args_sha256 or s.ledger_version!=i.expected_ledger_version
        or s.status in ('CANCELLED',) or now>=s.expires_epoch or s.observed_epoch>now or now-s.observed_epoch>5
        or not all((s.actor_current,s.cedar_enforce,s.cedar_permit_current,s.repo_grant_current,s.human_approval_current,
                    s.approval_claimed_once,s.github_user_consent_current,s.user_bound_credential_available,s.registry_current,
                    s.verified_write_target))
        or s.emergency_revoked or s.readonly_target):
        raise WriteDenied('Access denied')
    return s

def review_write(intent:WriteIntent,source:ProtectedSource,*,now_epoch:int)->Review:
    """Never authorizes an external write. Unknown status is NEVER retried."""
    try:
        i=checked(intent,WriteIntent)
        if type(now_epoch) is not int or now_epoch<=0: raise WriteDenied('Access denied')
        first=_validate(source.current(i.operation_ref),i,now_epoch)
        second=_validate(source.reread(i.operation_ref),i,now_epoch)
        if first.model_dump(exclude={'observed_epoch'})!=second.model_dump(exclude={'observed_epoch'}):
            raise WriteDenied('Access denied')
        disposition={'NEW':'FIRST_ATTEMPT_REVIEW','RESERVED':'HOLD_UNKNOWN','IN_FLIGHT':'HOLD_UNKNOWN',
                     'UNKNOWN_OUTCOME':'HOLD_UNKNOWN','CONFIRMED':'ALREADY_CONFIRMED'}[first.status]
        fingerprint=hashlib.sha256(json.dumps({'operation':i.operation_ref,'args':i.args_sha256,
            'version':i.expected_ledger_version,'policy':first.policy_revision,'approval':first.approval_revision,
            'marker':first.unique_operation_marker},sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return Review(disposition=disposition,fingerprint=fingerprint)
    except WriteDenied: raise
    except Exception as exc: raise WriteDenied('Access denied') from exc

def reconcile_unknown(write:TrustedWrite,obs:RemoteObservation,*,now_epoch:int)->Review:
    """Review-only: requires unique commit marker + verified commit provenance/branch lineage.

    Neither same file content nor updated HEAD alone proves the exact write occurred.
    """
    try:
        w=checked(write,TrustedWrite)
        o=checked(obs,RemoteObservation)
        if (type(now_epoch) is not int or w.status!='UNKNOWN_OUTCOME' or now_epoch>=w.expires_epoch
            or o.observed_epoch>now_epoch or now_epoch-o.observed_epoch>5
            or not all((w.actor_current,w.cedar_enforce,w.cedar_permit_current,w.repo_grant_current,
                        w.github_user_consent_current,w.registry_current,w.user_bound_credential_available))
            or w.emergency_revoked or w.readonly_target or not w.verified_write_target):
            raise WriteDenied('Access denied')
        if (o.operation_ref!=w.operation_ref or (o.owner,o.repo,o.path,o.ref)!=(w.owner,w.repo,w.path,w.ref)):
            raise WriteDenied('Access denied')
        proven=(o.permission_verified and o.branch_lineage_verified and o.commit_provenance_verified
                and o.observed_commit_sha is not None and SHA1.fullmatch(o.observed_commit_sha) is not None
                and o.observed_content_sha256==w.intended_content_sha256
                and o.verified_commit_marker==w.unique_operation_marker)
        fp=hashlib.sha256(f'{w.operation_ref}:{w.args_sha256}:{w.ledger_version}:reconcile'.encode()).hexdigest()
        return Review(disposition='ALREADY_CONFIRMED' if proven else 'MANUAL_REVIEW',fingerprint=fp)
    except WriteDenied: raise
    except Exception as exc: raise WriteDenied('Access denied') from exc

class InjectedLedger:
    """Mock-only conditional DynamoDB claim; no external GitHub write or SDK client creation."""
    def __init__(self,table):
        self.table=table

    def claim_new(self,w:TrustedWrite,*,now_epoch:int)->dict:
        w=checked(w,TrustedWrite)
        if w.status!='NEW': raise WriteDenied('Access denied')
        _validate(w,WriteIntent(operation_ref=w.operation_ref,args_sha256=w.args_sha256,expected_ledger_version=w.ledger_version),now_epoch)
        try:
            self.table.update_item(
                Key={'operation_ref':w.operation_ref},
                UpdateExpression='SET #s = :reserved, #v = :next',
                ConditionExpression='#s = :new AND #v = :expected AND args_sha256 = :digest AND tenant_id = :tenant AND subject_id = :subject AND expires_epoch > :now AND attribute_not_exists(claimed_epoch)',
                ExpressionAttributeNames={'#s':'status','#v':'ledger_version'},
                ExpressionAttributeValues={':reserved':'RESERVED',':new':'NEW',':next':w.ledger_version+1,':expected':w.ledger_version,
                    ':digest':w.args_sha256,':tenant':w.tenant_id,':subject':w.subject_id,':now':now_epoch}
            )
            return {'claimed_in_injected_table':True,'github_write_called':False,'execution_permitted':False}
        except Exception as exc:
            raise WriteDenied('Access denied') from exc

def lambda_handler(event,context):
    """Fail-closed: no protected runtime/actual GitHub writer is present."""
    return {'decision':'DENIED','mode':'OFFLINE_IDEMPOTENCY_REVIEW_ONLY'}
