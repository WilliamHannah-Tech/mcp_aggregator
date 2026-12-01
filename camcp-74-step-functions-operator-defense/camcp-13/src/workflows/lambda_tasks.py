"""CAMCP-68 bounded Lambda task contracts (OFFLINE ONLY).

No real policy evaluation, JWT verification, approval claim, dispatch, storage,
callback-token exposure, or cloud API calls. Caller values NEVER prove identity.
The actual Step Functions success decisions are intentionally not emitted.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

OPAQUE = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,63}$')
DIGEST = re.compile(r'^[0-9a-f]{64}$')
ACCOUNT = re.compile(r'^\d{12}$')
ARN = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):(\d{12}):gateway/[A-Za-z0-9_-]+$')
TOOL = re.compile(r'^GitHubRemote___get_file_contents$')
REPOSITORY = re.compile(r'^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$')

class ContractDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra='forbid', strict=True)

class TaskEvent(Strict):
    """Only keys emitted by CAMCP-67 ASL tasks; nothing security-bearing."""
    OperationRef: str
    ToolArgsSha256: str
    CheckpointRef: str
    PolicyRevision: int = Field(ge=1)
    CatalogSha256: str
    WorkflowRevision: int = Field(ge=1)

    @model_validator(mode='after')
    def valid(self):
        if not (OPAQUE.fullmatch(self.OperationRef) and OPAQUE.fullmatch(self.CheckpointRef)
                and DIGEST.fullmatch(self.ToolArgsSha256) and DIGEST.fullmatch(self.CatalogSha256)):
            raise ValueError('invalid reference-only event')
        return self

class TrustedAuthorization(Strict):
    """Typed *interface* for a protected adapter; not proof of authentication."""
    operation_ref: str
    checkpoint_ref: str
    tool_args_sha256: str
    tenant_id: str
    subject_id: str
    aws_account_id: str
    gateway_arn: str
    target_tool: str
    repository: str
    git_ref: str
    path: str
    policy_revision: int = Field(ge=1)
    catalog_sha256: str
    workflow_revision: int = Field(ge=1)
    observed_at_epoch: int = Field(ge=1)
    expires_at_epoch: int = Field(ge=1)
    identity_verified: bool
    current_role_permitted: bool
    cedar_enforce: bool
    cedar_current_permit: bool
    repository_grant_active: bool
    github_consent_current: bool
    broker_user_bound: bool
    independent_approval_current: bool
    approval_required: bool
    write_tool: bool
    emergency_revoked: bool
    authorization_services_healthy: bool
    external_write_capable: bool

    @model_validator(mode='after')
    def valid(self):
        if not (OPAQUE.fullmatch(self.operation_ref) and OPAQUE.fullmatch(self.checkpoint_ref)
                and DIGEST.fullmatch(self.tool_args_sha256) and DIGEST.fullmatch(self.catalog_sha256)
                and OPAQUE.fullmatch(self.tenant_id) and OPAQUE.fullmatch(self.subject_id)
                and ACCOUNT.fullmatch(self.aws_account_id)):
            raise ValueError('invalid trusted metadata')
        arn = ARN.fullmatch(self.gateway_arn)
        if not arn or arn.group(2) != self.aws_account_id:
            raise ValueError('wrong Gateway account')
        if not TOOL.fullmatch(self.target_tool) or not REPOSITORY.fullmatch(self.repository):
            raise ValueError('unreviewed tool or repository')
        if (not self.path or len(self.path) > 512 or self.path.startswith('/')
                or '\\' in self.path or '%' in self.path or '?' in self.path or '#' in self.path
                or any(s in ('', '.', '..') for s in self.path.split('/'))):
            raise ValueError('unreviewed file path')
        if not re.fullmatch(r'refs/heads/[A-Za-z0-9_.-]{1,100}', self.git_ref):
            raise ValueError('unreviewed Git ref')
        if self.expires_at_epoch <= self.observed_at_epoch:
            raise ValueError('invalid authorization lifespan')
        return self

class TaskAssessment(Strict):
    mode: Literal['OFFLINE_CONTRACT_REVIEW_ONLY'] = 'OFFLINE_CONTRACT_REVIEW_ONLY'
    requested_stage: Literal['validate', 'reauthorize', 'reserve', 'checkpoint']
    contract_matched: bool
    required_live_security_checks: tuple[str, ...]
    decision: Literal['DENIED'] = 'DENIED'
    invocation_permitted: bool = False
    github_dispatched: bool = False
    approval_consumed: bool = False
    checkpoint_written: bool = False
    cloud_evidence_verified: bool = False
    input_fingerprint: str

class ProtectedTaskSource(Protocol):
    """Runtime adapter contract: IAM-isolated, no caller-supplied auth snapshot."""
    def current(self, operation_ref: str) -> TrustedAuthorization: ...


def _check(value: object, cls: type[Strict]):
    """Reject forged model_copy extras and unvalidated changes, fail closed."""
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value, '__pydantic_extra__', None):
        raise ContractDenied('Access denied')
    try:
        return cls.model_validate(vars(value))
    except Exception as exc:
        raise ContractDenied('Access denied') from exc


def assess_task(event: TaskEvent, source: ProtectedTaskSource, *, stage: str, now_epoch: int) -> TaskAssessment:
    """Contract-only review; NEVER emits Step Functions affirmative status.

    A production adapter MUST validate JWT/Graph and Cedar at invocation time,
    resolve exact outgoing tool bytes and delegated credential, enforce idempotent
    storage, and return actual outcomes only after authenticated live evaluation.
    """
    if stage not in ('validate', 'reauthorize', 'reserve', 'checkpoint') or type(now_epoch) is not int or now_epoch < 1:
        raise ContractDenied('Access denied')
    e = _check(event, TaskEvent)
    try:
        s = _check(source.current(e.OperationRef), TrustedAuthorization)
        if (s.operation_ref != e.OperationRef or s.checkpoint_ref != e.CheckpointRef
                or s.tool_args_sha256 != e.ToolArgsSha256
                or s.catalog_sha256 != e.CatalogSha256
                or s.policy_revision != e.PolicyRevision or s.workflow_revision != e.WorkflowRevision):
            raise ContractDenied('Access denied')
        if not (s.observed_at_epoch <= now_epoch <= s.expires_at_epoch
                and now_epoch-s.observed_at_epoch <= 5):
            raise ContractDenied('Access denied')
        if not all((s.identity_verified, s.current_role_permitted, s.cedar_enforce,
                    s.cedar_current_permit, s.repository_grant_active,
                    s.github_consent_current, s.broker_user_bound,
                    s.authorization_services_healthy, not s.emergency_revoked)):
            raise ContractDenied('Access denied')
        if s.write_tool or s.external_write_capable:
            raise ContractDenied('Access denied')
        if s.approval_required and not s.independent_approval_current:
            raise ContractDenied('Access denied')
    except Exception as exc:
        raise ContractDenied('Access denied') from exc
    digest = hashlib.sha256(json.dumps({
        'operation': e.OperationRef, 'args': e.ToolArgsSha256,
        'catalog': e.CatalogSha256, 'revision': e.WorkflowRevision,
        'stage': stage}, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return TaskAssessment(
        requested_stage=stage, contract_matched=True,
        required_live_security_checks=(
            'signed_jwt_and_fresh_entra_graph', 'live_cedar_enforce',
            'gateway_iam_and_real_tool_catalog', 'exact_outgoing_payload',
            'user_bound_github_oauth', 'durable_reservation_and_checkpoint',
            'per_attempt_pre_dispatch_reauthorization',
        ), input_fingerprint=digest)


def lambda_handler(event: object, context: object = None) -> dict:
    """Safe placeholder for Lambda smoke tests; cannot claim task success.

    Does not parse, echo, log, or persist potentially secret event contents.
    """
    return {'decision': 'DENIED', 'mode': 'OFFLINE_CONTRACT_REVIEW_ONLY'}
