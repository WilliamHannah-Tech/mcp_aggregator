"""CAMCP-63 protected rollout planning. NEVER invokes AWS or permits execution.

Input evidence and gateway snapshots are assumed to originate from protected adapters;
Pydantic validation alone does not authenticate source, reviewer, or signatures.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

_GATEWAY = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):gateway/([A-Za-z0-9_-]+)$')
_ENGINE = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):policy-engine/[A-Za-z][A-Za-z0-9_-]{0,99}-[A-Za-z0-9_]{10}$')
_ROLE = re.compile(r'^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9_+=,.@/-]+$')
_DIGEST = re.compile(r'^[0-9a-f]{64}$')
_REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{5,127}$')

class RolloutDenied(Exception):
    def __init__(self): super().__init__('CEDAR_ROLLOUT_DENIED')

class Strict(BaseModel):
    model_config=ConfigDict(strict=True, frozen=True, extra='forbid')

class GatewaySnapshot(Strict):
    """Sanitized protected GetGateway projection; NOT a caller-supplied request."""
    gateway_arn: str
    gateway_id: str
    name: str
    role_arn: str
    authorizer_type: Literal['CUSTOM_JWT','AWS_IAM']
    protocol_type: Literal['MCP']
    status: Literal['READY']
    policy_engine_arn: str | None
    policy_mode: Literal['LOG_ONLY','ENFORCE'] | None
    snapshot_revision: str
    observed_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        m=_GATEWAY.fullmatch(self.gateway_arn)
        if not m or m.group(3)!=self.gateway_id or not _ROLE.fullmatch(self.role_arn) or m.group(2)!=_ROLE.fullmatch(self.role_arn).group(1): raise ValueError('invalid gateway identity')
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{2,79}',self.name) or not _REF.fullmatch(self.snapshot_revision): raise ValueError('bad gateway metadata')
        if self.policy_engine_arn is None and self.policy_mode is not None: raise ValueError('mode without engine')
        if self.policy_engine_arn and (not _ENGINE.fullmatch(self.policy_engine_arn) or _ENGINE.fullmatch(self.policy_engine_arn).groups()[:2]!=m.groups()[:2] or self.policy_mode is None): raise ValueError('policy engine scope mismatch')
        return self

class RolloutEvidence(Strict):
    """References to evidence only; operator must independently authenticate it."""
    ticket_ref: str
    policy_digest: str
    catalog_digest: str
    schema_validation_ref: str
    semantic_validation_ref: str
    log_only_allow_ref: str
    log_only_deny_ref: str
    reviewer_ref: str
    signature_ref: str
    rollback_ref: str
    direct_bypass_deny_ref: str
    gateway_update_iam_review_ref: str
    execution_role_policy_access_ref: str
    schema_finding_count: int = Field(ge=0)
    semantic_finding_count: int = Field(ge=0)
    canary_allow_cases: int = Field(ge=1)
    canary_deny_cases: int = Field(ge=1)
    engine_policies_active: bool
    rollout_environment: Literal['DEV','STAGING']
    approved_epoch: int=Field(ge=1)
    expires_epoch: int=Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        fields=('ticket_ref','schema_validation_ref','semantic_validation_ref','log_only_allow_ref','log_only_deny_ref','reviewer_ref','signature_ref','rollback_ref','direct_bypass_deny_ref','gateway_update_iam_review_ref','execution_role_policy_access_ref')
        if any(not _REF.fullmatch(getattr(self,k)) for k in fields): raise ValueError('bad evidence reference')
        if not _DIGEST.fullmatch(self.policy_digest) or not _DIGEST.fullmatch(self.catalog_digest): raise ValueError('bad policy/catalog digest')
        if self.approved_epoch>=self.expires_epoch: raise ValueError('approval expired at issue')
        return self

class RolloutIntent(Strict):
    gateway_id: str
    engine_arn: str
    policy_digest: str
    @model_validator(mode='after')
    def valid(self):
        if not re.fullmatch(r'[A-Za-z0-9_-]{3,100}',self.gateway_id) or not _ENGINE.fullmatch(self.engine_arn) or not _DIGEST.fullmatch(self.policy_digest): raise ValueError('bad rollout intent')
        return self

class RolloutPlan(Strict):
    state: Literal['REVIEW_ONLY']='REVIEW_ONLY'
    plan_sha256: str
    aws_update_request: dict
    rollback_request: dict
    original_mode: str
    canary_required: bool=True
    actual_aws_schema_validated: bool=False
    actual_log_only_test_observed: bool=False
    actual_gateway_updated: bool=False
    actual_enforce_verified: bool=False
    execution_permitted: bool=False


def _strict(obj, cls):
    if type(obj) is not cls or set(vars(obj))!=set(cls.model_fields): raise RolloutDenied()
    try: return cls.model_validate(vars(obj))
    except Exception as exc: raise RolloutDenied() from exc


def compile_enforce_plan(intent: RolloutIntent, gateway: GatewaySnapshot, evidence: RolloutEvidence, *, now_epoch: int) -> RolloutPlan:
    """Compile sanitized review-only UpdateGateway requests; no live AWS update."""
    try:
        intent=_strict(intent,RolloutIntent); gateway=_strict(gateway,GatewaySnapshot); evidence=_strict(evidence,RolloutEvidence)
        if type(now_epoch) is not int or now_epoch<1: raise RolloutDenied()
        gm=_GATEWAY.fullmatch(gateway.gateway_arn); em=_ENGINE.fullmatch(intent.engine_arn)
        if not gm or not em or gm.groups()[:2]!=em.groups()[:2]: raise RolloutDenied()
        if intent.gateway_id!=gateway.gateway_id or intent.engine_arn!=gateway.policy_engine_arn or intent.policy_digest!=evidence.policy_digest: raise RolloutDenied()
        if gateway.policy_mode!='LOG_ONLY' or gateway.status!='READY': raise RolloutDenied()
        if now_epoch-gateway.observed_epoch>30 or gateway.observed_epoch>now_epoch+5: raise RolloutDenied()
        if not evidence.approved_epoch<=now_epoch<evidence.expires_epoch: raise RolloutDenied()
        if evidence.schema_finding_count or evidence.semantic_finding_count or not evidence.engine_policies_active: raise RolloutDenied()
        # Keep the request small. Only include fields needed by AWS; do not serialize auth/OAuth info.
        common={'gatewayIdentifier':gateway.gateway_id,'name':gateway.name,'roleArn':gateway.role_arn,'authorizerType':gateway.authorizer_type}
        enforce={**common,'policyEngineConfiguration':{'arn':intent.engine_arn,'mode':'ENFORCE'}}
        rollback={**common,'policyEngineConfiguration':{'arn':intent.engine_arn,'mode':'LOG_ONLY'}}
        # These are not complete settings for gateways with extra configuration: protected
        # admin deploy adapter must preserve/compare the FULL live GetGateway state.
        stable={'gatewayArn':gateway.gateway_arn,'snapshotRevision':gateway.snapshot_revision,'policyDigest':evidence.policy_digest,'catalogDigest':evidence.catalog_digest,'ticket':evidence.ticket_ref,'enforce':enforce}
        digest=hashlib.sha256(json.dumps(stable,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return RolloutPlan(plan_sha256=digest,aws_update_request=enforce,rollback_request=rollback,original_mode=gateway.policy_mode)
    except RolloutDenied: raise
    except Exception as exc: raise RolloutDenied() from exc


def validate_sdk_shape(request: dict) -> bool:
    """SDK shape validation only, NOT AWS Cedar source/schema validation."""
    try:
        import boto3
        from botocore.validate import ParamValidator
        client=boto3.client('bedrock-agentcore-control',region_name='us-east-1',aws_access_key_id='synthetic',aws_secret_access_key='synthetic')
        shape=client.meta.service_model.operation_model('UpdateGateway').input_shape
        return not ParamValidator().validate(request,shape).has_errors()
    except Exception: return False
