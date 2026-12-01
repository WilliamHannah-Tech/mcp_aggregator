"""CAMCP-64 offline fail-closed dispatch preflight. NOT a live AWS authorizer.

The injected GuardSource MUST be an IAM-isolated runtime adapter, never one built
from caller/SQS claims. Every attempt must obtain independent fresh snapshots.
No dispatch, token acquisition, or claim side effect is performed by this module.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Protocol, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{2,95}$')
_SHA = re.compile(r'^[0-9a-f]{64}$')

class GuardDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class DispatchIntent(Strict):
    """The only externally selectable fields. Never accept roles or verdicts."""
    operation_ref: str
    tool_args_sha256: str
    @model_validator(mode='after')
    def safe(self):
        if not _ID.fullmatch(self.operation_ref) or not _SHA.fullmatch(self.tool_args_sha256):
            raise ValueError('invalid dispatch intent')
        return self

class QueueIntent(Strict):
    """SQS may only carry opaque job reference, never an ALLOW or credentials."""
    job_id: str
    @model_validator(mode='after')
    def safe(self):
        if not _ID.fullmatch(self.job_id):raise ValueError('invalid job reference')
        return self

class CurrentAuthorization(Strict):
    """Snapshot MUST originate from trusted independently verifying adapters."""
    operation_ref: str
    tenant_id: str
    principal_id: str
    target_id: str
    gateway_arn: str
    policy_engine_arn: str
    tool_name: str
    tool_args_sha256: str
    role_revision: int = Field(ge=1)
    registry_revision: int = Field(ge=1)
    catalog_revision: int = Field(ge=1)
    approval_revision: int = Field(ge=0)
    observed_epoch: int = Field(ge=1)
    token_verified: bool
    role_current: bool
    emergency_revoked: bool
    policy_mode: Literal['ENFORCE','LOG_ONLY','MISSING']
    policy_permit: bool
    registry_active: bool
    resource_permit: bool
    credential_available: bool
    approval_required: bool
    approval_claimed_for_operation: bool
    # No raw tokens, principal claims, approvals or tool input body in outputs.
    @model_validator(mode='after')
    def safe(self):
        if not all(_ID.fullmatch(x) for x in (self.operation_ref,self.tenant_id,self.principal_id,self.target_id,self.tool_name)):
            raise ValueError('invalid bound identifiers')
        if not _SHA.fullmatch(self.tool_args_sha256):raise ValueError('invalid argument digest')
        if (not self.gateway_arn.startswith('arn:aws:bedrock-agentcore:') or
            ':gateway/' not in self.gateway_arn or
            not self.policy_engine_arn.startswith('arn:aws:bedrock-agentcore:') or
            ':policy-engine/' not in self.policy_engine_arn):
            raise ValueError('unapproved resource reference')
        return self

class StoredQueueOperation(Strict):
    job_id: str
    operation_ref: str
    tenant_id: str
    principal_id: str
    tool_args_sha256: str
    @model_validator(mode='after')
    def safe(self):
        if not all(_ID.fullmatch(x) for x in (self.job_id,self.operation_ref,self.tenant_id,self.principal_id)) or not _SHA.fullmatch(self.tool_args_sha256):
            raise ValueError('bad job binding')
        return self

class GuardReview(Strict):
    mode: Literal['OFFLINE_REVIEW_ONLY'] = 'OFFLINE_REVIEW_ONLY'
    operation_fingerprint: str
    refreshed_twice: bool = True
    actual_policy_executed: bool = False
    actual_gateway_invoked: bool = False
    execution_permitted_by_this_review: bool = False
    live_cloud_verified: bool = False

class GuardSource(Protocol):
    def health(self, component: str) -> bool: ...
    def current_authorization(self, operation_ref: str) -> CurrentAuthorization: ...
    def read_job(self, job_id: str) -> StoredQueueOperation: ...
    def claim_job_once(self, job_id: str) -> bool: ...

_COMPONENTS = ('cedar','graph','registry','approval','credential_broker')

def _trusted(value: Any, cls: type[Strict]):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields):raise GuardDenied('Access denied')
    return cls.model_validate(vars(value))

def _check(snapshot: CurrentAuthorization, intent: DispatchIntent, now_epoch: int) -> None:
    if snapshot.operation_ref!=intent.operation_ref or snapshot.tool_args_sha256!=intent.tool_args_sha256:
        raise GuardDenied('Access denied')
    if (snapshot.observed_epoch>now_epoch or now_epoch-snapshot.observed_epoch>5 or
        not snapshot.token_verified or not snapshot.role_current or snapshot.emergency_revoked or
        snapshot.policy_mode!='ENFORCE' or not snapshot.policy_permit or not snapshot.registry_active or
        not snapshot.resource_permit or not snapshot.credential_available or
        (snapshot.approval_required and not snapshot.approval_claimed_for_operation)):
        raise GuardDenied('Access denied')

def _review(intent: DispatchIntent, source: GuardSource, now_epoch: int, *, job: StoredQueueOperation|None):
    """Re-read before and after evaluating dependencies; never export a permit.

    The real dispatcher must independently verify AGAIN at protected execution and
    must bind the actual outgoing bytes to the canonical tool-argument digest.
    """
    if type(now_epoch) is not int or now_epoch<1:raise GuardDenied('Access denied')
    for component in _COMPONENTS:
        if source.health(component) is not True:raise GuardDenied('Access denied')
    first=_trusted(source.current_authorization(intent.operation_ref),CurrentAuthorization)
    _check(first,intent,now_epoch)
    if job is not None and (first.tenant_id!=job.tenant_id or first.principal_id!=job.principal_id):
        raise GuardDenied('Access denied')
    for component in _COMPONENTS:
        if source.health(component) is not True:raise GuardDenied('Access denied')
    second=_trusted(source.current_authorization(intent.operation_ref),CurrentAuthorization)
    _check(second,intent,now_epoch)
    # An altered decision between reads is NOT acceptable, even if both permitted.
    if first != second:raise GuardDenied('Access denied')
    digest=hashlib.sha256(json.dumps({'operation_ref':intent.operation_ref,'arguments':intent.tool_args_sha256,'policy_engine':second.policy_engine_arn,'role_revision':second.role_revision,'registry_revision':second.registry_revision,'catalog_revision':second.catalog_revision,'approval_revision':second.approval_revision},sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return GuardReview(operation_fingerprint=digest)

def review_sync(intent: DispatchIntent, source: GuardSource, *, now_epoch: int) -> GuardReview:
    try:
        return _review(_trusted(intent,DispatchIntent),source,now_epoch,job=None)
    except Exception:
        raise GuardDenied('Access denied') from None

def review_queue(message: QueueIntent, source: GuardSource, *, now_epoch: int) -> GuardReview:
    """A durable atomic job claim occurs first. Failure deliberately burns attempt.

    This is a source-interface simulation of one-time claim, not an actual Dynamo
    CAS or guarantee of exactly-once downstream effects.
    """
    try:
        message=_trusted(message,QueueIntent)
        job=_trusted(source.read_job(message.job_id),StoredQueueOperation)
        if job.job_id!=message.job_id:raise GuardDenied('Access denied')
        if source.claim_job_once(message.job_id) is not True:raise GuardDenied('Access denied')
        intent=DispatchIntent(operation_ref=job.operation_ref,tool_args_sha256=job.tool_args_sha256)
        return _review(intent,source,now_epoch,job=job)
    except Exception:
        raise GuardDenied('Access denied') from None
