"""CAMCP-67 protected, review-only Standard ASL workflow blueprint.

This is NOT a deployed workflow, not a trusted Lambda executor, and not a
GitHub write implementation. Model objects and hashes are not authorization.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .standard_execution import WorkflowConfig, WorkflowIntent, WorkflowDenied, _checked, ARN

SHA = re.compile(r"^[0-9a-f]{64}$")
REF = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,63}$")

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class BoundedConfig(Strict):
    """Trusted deployment configuration; NEVER derived from caller arguments."""
    base: WorkflowConfig
    reserve_lambda_arn: str
    max_workflow_seconds: int = Field(default=172800, ge=3600, le=604800)
    heartbeat_seconds: int = Field(default=300, ge=30, le=3600)
    max_read_retries: int = Field(default=2, ge=0, le=3)
    revision: int = Field(default=1, ge=1)
    @model_validator(mode='after')
    def valid(self):
        a = ARN.fullmatch(self.reserve_lambda_arn)
        if not a or a.group(1) != self.base.region or a.group(2) != self.base.account_id:
            raise ValueError('reservation lambda must be trusted same-account/region')
        other = (self.base.validate_lambda_arn, self.base.approval_lambda_arn,
                 self.base.reauthorize_lambda_arn, self.base.checkpoint_lambda_arn)
        if self.reserve_lambda_arn in other:
            raise ValueError('reservation requires a dedicated execution identity')
        if self.heartbeat_seconds >= self.base.approval_timeout_seconds:
            raise ValueError('heartbeat must be shorter than callback task timeout')
        if self.max_workflow_seconds <= self.base.approval_timeout_seconds + 600:
            raise ValueError('workflow timeout must cover callback and recovery margin')
        return self

class TrustedOperation(Strict):
    """Reference-only payload. Actual current auth must be checked in Lambdas."""
    operation_ref: str
    tool_args_sha256: str
    checkpoint_ref: str
    @model_validator(mode='after')
    def valid(self):
        if not REF.fullmatch(self.operation_ref) or not SHA.fullmatch(self.tool_args_sha256):
            raise ValueError('invalid operation binding')
        if not REF.fullmatch(self.checkpoint_ref):
            raise ValueError('checkpoint must be opaque reference, not payload')
        return self

class LocalWorkflowReview(Strict):
    mode: Literal['LOCAL_STRUCTURAL_REVIEW_ONLY'] = 'LOCAL_STRUCTURAL_REVIEW_ONLY'
    workflow_type: Literal['STANDARD'] = 'STANDARD'
    state_count: int
    definition_sha256: str
    structural_checks_passed: bool
    aws_validate_state_machine_called: bool = False
    github_dispatch_present: bool = False
    real_lambda_integrated: bool = False
    callback_token_issued: bool = False
    checkpoint_written: bool = False
    production_approved: bool = False


def _strict(value, cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value, '__pydantic_extra__', None):
        raise WorkflowDenied('Access denied')
    try:
        return cls.model_validate(vars(value))
    except Exception as exc:
        raise WorkflowDenied('Access denied') from exc


def build_bounded_standard(config: BoundedConfig) -> dict:
    """Construct offline ASL draft; never invokes AWS SDK or real tools."""
    c = _strict(config, BoundedConfig)
    base = _checked(c.base, WorkflowConfig)

    def task(function_arn: str, result_path: str, next_state: str, *, can_retry: bool, include_approval_flag: bool = False):
        v = {
            'Type': 'Task', 'Resource': 'arn:aws:states:::lambda:invoke',
            'Parameters': {'FunctionName': function_arn, 'Payload': {
                'OperationRef.$': '$.operation_ref',
                'ToolArgsSha256.$': '$.tool_args_sha256',
                'CheckpointRef.$': '$.checkpoint_ref',
                'PolicyRevision': base.policy_revision,
                'CatalogSha256': base.catalog_sha256,
                'WorkflowRevision': c.revision,
            }},
            'ResultSelector': {'decision.$': '$.Payload.decision'},
            'ResultPath': result_path,
            'TimeoutSeconds': base.lambda_timeout_seconds,
            'Catch': [{'ErrorEquals': ['States.ALL'], 'ResultPath': None, 'Next': 'Denied'}],
            'Next': next_state,
        }
        if include_approval_flag:
            v['ResultSelector']['approval_required.$'] = '$.Payload.approval_required'
        if can_retry and c.max_read_retries:
            v['Retry'] = [{
                'ErrorEquals': ['Lambda.ServiceException', 'Lambda.AWSLambdaException', 'Lambda.SdkClientException'],
                'IntervalSeconds': 2, 'MaxAttempts': c.max_read_retries, 'BackoffRate': 2.0,
            }]
        return v

    states = {
        'ValidateRequest': task(base.validate_lambda_arn, '$.validation', 'RouteValidation', can_retry=True, include_approval_flag=True),
        'RouteValidation': {
            'Type': 'Choice', 'Choices': [
                {'Variable': '$.validation.decision', 'StringEquals': 'VALID', 'Next': 'NeedsApproval'},
            ], 'Default': 'Denied',
        },
        'NeedsApproval': {
            'Type': 'Choice', 'Choices': [
                {'Variable': '$.validation.approval_required', 'BooleanEquals': True, 'Next': 'WaitForApproval'},
                {'Variable': '$.validation.approval_required', 'BooleanEquals': False, 'Next': 'Reauthorize'},
            ], 'Default': 'Denied',
        },
        'WaitForApproval': {
            'Type': 'Task', 'Resource': 'arn:aws:states:::lambda:invoke.waitForTaskToken',
            'Parameters': {'FunctionName': base.approval_lambda_arn, 'Payload': {
                'TaskToken.$': '$$.Task.Token',
                'OperationRef.$': '$.operation_ref',
                'ToolArgsSha256.$': '$.tool_args_sha256',
                'CheckpointRef.$': '$.checkpoint_ref',
                'WorkflowRevision': c.revision,
            }},
            'TimeoutSeconds': base.approval_timeout_seconds,
            'HeartbeatSeconds': c.heartbeat_seconds,
            'ResultSelector': {'decision.$': '$.decision'},
            'ResultPath': '$.approval',
            'Catch': [{'ErrorEquals': ['States.ALL'], 'ResultPath': None, 'Next': 'Denied'}],
            'Next': 'VerifyApproval',
        },
        'VerifyApproval': {'Type': 'Choice', 'Choices': [
            {'Variable': '$.approval.decision', 'StringEquals': 'APPROVED', 'Next': 'Reauthorize'},
        ], 'Default': 'Denied'},
        'Reauthorize': task(base.reauthorize_lambda_arn, '$.reauth', 'VerifyCurrentPermit', can_retry=True),
        'VerifyCurrentPermit': {'Type': 'Choice', 'Choices': [
            {'Variable': '$.reauth.decision', 'StringEquals': 'CURRENTLY_PERMITTED', 'Next': 'ReserveOperation'},
        ], 'Default': 'Denied'},
        'ReserveOperation': task(c.reserve_lambda_arn, '$.reservation', 'VerifyReservation', can_retry=False),
        'VerifyReservation': {'Type': 'Choice', 'Choices': [
            {'Variable': '$.reservation.decision', 'StringEquals': 'RESERVED_ONCE', 'Next': 'Checkpoint'},
        ], 'Default': 'Denied'},
        'Checkpoint': task(base.checkpoint_lambda_arn, '$.checkpoint', 'VerifyCheckpoint', can_retry=False),
        'VerifyCheckpoint': {'Type': 'Choice', 'Choices': [
            {'Variable': '$.checkpoint.decision', 'StringEquals': 'CHECKPOINT_REFERENCE_STORED', 'Next': 'Succeeded'},
        ], 'Default': 'Denied'},
        'Succeeded': {'Type': 'Succeed'},
        'Denied': {'Type': 'Fail', 'Error': 'OperationDenied', 'Cause': 'Current policy, approval or dependency denied'},
    }
    return {
        'Comment': 'CAMCP-67 offline review-only orchestration: NO GitHub invocation; Lambda adapters are not implemented.',
        'StartAt': 'ValidateRequest', 'TimeoutSeconds': c.max_workflow_seconds,
        'States': states,
    }

EXPECTED_STATES = frozenset({
    'ValidateRequest', 'RouteValidation', 'NeedsApproval', 'WaitForApproval', 'VerifyApproval',
    'Reauthorize', 'VerifyCurrentPermit', 'ReserveOperation', 'VerifyReservation',
    'Checkpoint', 'VerifyCheckpoint', 'Succeeded', 'Denied',
})

def inspect_bounded_standard(definition: dict) -> tuple[str, ...]:
    """Fail-closed local invariant checks; NOT an ASL parser or AWS validation."""
    findings = []
    if not isinstance(definition, dict): return ('not object',)
    if definition.get('StartAt') != 'ValidateRequest': findings.append('bad start')
    if not isinstance(definition.get('TimeoutSeconds'), int) or not (3600 <= definition['TimeoutSeconds'] <= 604800):
        findings.append('bad maximum duration')
    states = definition.get('States')
    if not isinstance(states, dict): return tuple(findings + ['missing states'])
    if set(states) != EXPECTED_STATES: findings.append('unreviewed state inventory')
    if states.get('WaitForApproval', {}).get('Resource') != 'arn:aws:states:::lambda:invoke.waitForTaskToken':
        findings.append('callback missing')
    callback = states.get('WaitForApproval', {})
    if callback.get('Parameters', {}).get('Payload', {}).get('TaskToken.$') != '$$.Task.Token':
        findings.append('callback token binding missing')
    if not (isinstance(callback.get('TimeoutSeconds'), int) and isinstance(callback.get('HeartbeatSeconds'), int) and
            0 < callback['HeartbeatSeconds'] < callback['TimeoutSeconds'] <= 604800):
        findings.append('callback duration unbounded')
    if states.get('ValidateRequest', {}).get('ResultSelector', {}).get('approval_required.$') != '$.Payload.approval_required':
        findings.append('untrusted approval flag origin')
    if any(choice.get('Variable') != '$.validation.approval_required' for choice in states.get('NeedsApproval', {}).get('Choices', [])):
        findings.append('caller-selected approval bypass')
    for name in ('RouteValidation', 'NeedsApproval', 'VerifyApproval', 'VerifyCurrentPermit', 'VerifyReservation', 'VerifyCheckpoint'):
        if states.get(name, {}).get('Default') != 'Denied': findings.append('non-denying branch ' + name)
    for name in ('ValidateRequest', 'Reauthorize', 'ReserveOperation', 'Checkpoint'):
        state = states.get(name, {})
        if state.get('Resource') != 'arn:aws:states:::lambda:invoke': findings.append('unexpected task resource ' + name)
        if state.get('Catch') != [{'ErrorEquals': ['States.ALL'], 'ResultPath': None, 'Next': 'Denied'}]:
            findings.append('non-denying catch ' + name)
        if not isinstance(state.get('TimeoutSeconds'), int) or not (3 <= state['TimeoutSeconds'] <= 300):
            findings.append('unbounded task ' + name)
    for name in ('ReserveOperation', 'Checkpoint'):
        if 'Retry' in states.get(name, {}): findings.append('side effect retried ' + name)
    if states.get('WaitForApproval', {}).get('Next') != 'VerifyApproval': findings.append('callback bypass')
    if states.get('VerifyApproval', {}).get('Choices', [{}])[0].get('Next') != 'Reauthorize':
        findings.append('approval bypasses fresh authorization')
    if states.get('VerifyCurrentPermit', {}).get('Choices', [{}])[0].get('Next') != 'ReserveOperation':
        findings.append('reservation bypasses fresh authorization')
    if states.get('Denied', {}).get('Type') != 'Fail': findings.append('denial not terminal failure')
    if states.get('Succeeded', {}).get('Type') != 'Succeed': findings.append('success not terminal')
    text = json.dumps(definition, sort_keys=True)
    for forbidden in ('access_token', 'refresh_token', 'client_secret', 'github:dispatch', 'github:write', 'AuthorizationHeader'):
        if forbidden in text: findings.append('potential secret or unauthorized dispatch')
    return tuple(findings)


def review_bounded_standard(config: BoundedConfig, operation: TrustedOperation) -> LocalWorkflowReview:
    _strict(operation, TrustedOperation)
    definition = build_bounded_standard(config)
    findings = inspect_bounded_standard(definition)
    if findings: raise WorkflowDenied('Access denied')
    digest = hashlib.sha256(json.dumps(definition, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return LocalWorkflowReview(state_count=len(definition['States']), definition_sha256=digest,
                               structural_checks_passed=True)
