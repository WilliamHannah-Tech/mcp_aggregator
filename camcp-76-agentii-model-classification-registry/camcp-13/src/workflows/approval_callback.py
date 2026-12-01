"""CAMCP-69: fail-closed Step Functions human callback *contract* (OFFLINE ONLY).

The callback token never enters a client request, response or report. This module
cannot call SendTaskSuccess/Failure. A production vault/dispatcher must resolve
and use the encrypted token only inside a restricted same-account process.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

OPAQUE = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,63}$')
HASH = re.compile(r'^[0-9a-f]{64}$')
ACCT = re.compile(r'^\d{12}$')
EXECUTION = re.compile(r'^arn:aws:states:([a-z0-9-]+):(\d{12}):execution:[A-Za-z0-9_-]{1,80}:[A-Za-z0-9_-]{1,80}$')

class CallbackDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class DecisionIntent(Strict):
    """Only user input: opaque approval ref and decision. No tokens or roles."""
    approval_ref: str
    decision: Literal['APPROVE', 'REJECT']
    @model_validator(mode='after')
    def valid(self):
        if not OPAQUE.fullmatch(self.approval_ref): raise ValueError('bad reference')
        return self

class ProtectedApproval(Strict):
    """Protected current source contract, not proof of real JWT/MFA/vault state."""
    approval_ref: str
    operation_ref: str
    operation_args_sha256: str
    tenant_id: str
    requester_subject: str
    reviewer_subject: str
    reviewer_tenant_id: str
    aws_account_id: str
    execution_arn: str
    task_generation: int = Field(ge=1)
    vault_secret_ref: str
    status: Literal['PENDING', 'CLAIMED', 'REVOKED', 'EXPIRED', 'COMPLETED']
    policy_revision: int = Field(ge=1)
    consent_revision: int = Field(ge=1)
    created_epoch: int = Field(ge=1)
    expires_epoch: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    reviewer_authenticated: bool
    reviewer_current_role: bool
    reviewer_mfa_verified: bool
    independent_reviewer: bool
    requester_current: bool
    cedar_enforce: bool
    resource_grant_current: bool
    consent_current: bool
    emergency_revoked: bool
    services_healthy: bool
    @model_validator(mode='after')
    def valid(self):
        for value in (self.approval_ref,self.operation_ref,self.tenant_id,self.requester_subject,
                      self.reviewer_subject,self.reviewer_tenant_id,self.vault_secret_ref):
            if not OPAQUE.fullmatch(value):raise ValueError('invalid protected id')
        if not HASH.fullmatch(self.operation_args_sha256) or not ACCT.fullmatch(self.aws_account_id):
            raise ValueError('invalid digest or account')
        m=EXECUTION.fullmatch(self.execution_arn)
        if not m or m.group(2)!=self.aws_account_id: raise ValueError('wrong execution account')
        if not self.created_epoch < self.expires_epoch: raise ValueError('wrong expiry')
        return self

class CallbackReview(Strict):
    mode: Literal['OFFLINE_CALLBACK_REVIEW_ONLY']='OFFLINE_CALLBACK_REVIEW_ONLY'
    decision: Literal['REVIEW_ONLY']='REVIEW_ONLY'
    review_digest: str
    operation_bound: bool = True
    one_time_claim_observed: bool = True
    token_retrieved: bool = False
    send_task_success_called: bool = False
    send_task_failure_called: bool = False
    callback_authorized_to_execute: bool = False
    live_reviewer_identity_verified: bool = False
    live_cloud_verified: bool = False
    production_ready: bool = False

class CallbackSource(Protocol):
    def current(self, approval_ref: str) -> ProtectedApproval: ...
    def claim_once(self, approval_ref: str, generation: int, expected_status: str, now_epoch: int) -> bool: ...
    def after_claim(self, approval_ref: str) -> ProtectedApproval: ...


def checked(value, cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value,'__pydantic_extra__',None):
        raise CallbackDenied('Access denied')
    try:
        return cls.model_validate(vars(value))
    except Exception as exc:
        raise CallbackDenied('Access denied') from exc


def _require(snapshot: ProtectedApproval, intent: DecisionIntent, now: int, *, expected_status: str):
    s = checked(snapshot, ProtectedApproval)
    if (s.approval_ref != intent.approval_ref or s.status != expected_status
        or s.reviewer_tenant_id != s.tenant_id or s.reviewer_subject == s.requester_subject
        or not s.independent_reviewer or not s.reviewer_authenticated
        or not s.reviewer_current_role or not s.reviewer_mfa_verified or not s.requester_current
        or not s.cedar_enforce or not s.resource_grant_current or not s.consent_current
        or s.emergency_revoked or not s.services_healthy
        or s.created_epoch > now or now >= s.expires_epoch
        or s.observed_epoch > now or now - s.observed_epoch > 5):
        raise CallbackDenied('Access denied')
    return s


def review_human_callback(intent: DecisionIntent, source: CallbackSource, *, now_epoch: int) -> CallbackReview:
    """Consumes a synthetic conditional claim but returns NO callback permit.

    The production dispatcher must atomically claim the token generation, verify
    independently again, and safely perform at-most-once callback+reconcile.
    """
    try:
        i=checked(intent,DecisionIntent)
        if type(now_epoch) is not int or now_epoch <= 0: raise CallbackDenied('Access denied')
        before=_require(source.current(i.approval_ref),i,now_epoch,expected_status='PENDING')
        if source.claim_once(i.approval_ref,before.task_generation,'PENDING',now_epoch) is not True:
            raise CallbackDenied('Access denied')
        after=_require(source.after_claim(i.approval_ref),i,now_epoch,expected_status='CLAIMED')
        if (before.model_dump(exclude={'status','observed_epoch'}) !=
            after.model_dump(exclude={'status','observed_epoch'})):
            raise CallbackDenied('Access denied')
        digest=hashlib.sha256(json.dumps({
            'approval_ref':i.approval_ref,'decision':i.decision,
            'operation_ref':before.operation_ref,'generation':before.task_generation,
            'operation_args_sha256':before.operation_args_sha256,
            'policy_revision':before.policy_revision,
            'consent_revision':before.consent_revision},sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return CallbackReview(review_digest=digest)
    except CallbackDenied: raise
    except Exception as exc: raise CallbackDenied('Access denied') from exc


class DynamoCallbackClaims:
    """Optional offline-contract DynamoDB adapter; caller supplies an IAM-scoped table.

    No boto3 client is constructed, no token is read, and the item is constrained
    to a status/generation claim. Deployment must provision strong store IAM.
    """
    def __init__(self, table):self.table=table
    def claim_once(self, approval_ref: str, generation: int, expected_status: str, now_epoch: int) -> bool:
        if (not isinstance(approval_ref,str) or not OPAQUE.fullmatch(approval_ref)
            or type(generation) is not int or generation < 1
            or expected_status != 'PENDING' or type(now_epoch) is not int or now_epoch < 1):
            raise CallbackDenied('Access denied')
        try:
            self.table.update_item(
                Key={'approval_ref':approval_ref},
                UpdateExpression='SET #status = :claimed, claimed_epoch = :now',
                ConditionExpression='#status = :pending AND task_generation = :generation AND expires_epoch > :now AND attribute_not_exists(claimed_epoch)',
                ExpressionAttributeNames={'#status':'status'},
                ExpressionAttributeValues={':pending':'PENDING',':claimed':'CLAIMED',':generation':generation,':now':now_epoch},
            )
            return True
        except Exception as exc:
            raise CallbackDenied('Access denied') from exc


def callback_initializer_handler(_event, _context=None):
    """No raw task-token logging/persistence: real vault implementation required."""
    return {'decision':'DENIED','mode':'OFFLINE_CALLBACK_REVIEW_ONLY'}


def reviewer_decision_handler(_event, _context=None):
    """No caller-provided reviewer, JWT, or callback token is trusted."""
    return {'decision':'DENIED','mode':'OFFLINE_CALLBACK_REVIEW_ONLY'}
