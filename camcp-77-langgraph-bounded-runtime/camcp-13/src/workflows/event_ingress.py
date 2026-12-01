"""CAMCP-70: fail-closed SQS/EventBridge admission *contract*, offline only.

A source/event id is untrusted until a protected AWS-side adapter verifies the
queue ARN, event bus/rule ownership, IAM, stored operation and monotonic sequence.
No Step Functions start, SQS ack/delete, AWS API, or durable claim occurs here.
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
QUEUE = re.compile(r'^arn:aws:sqs:([a-z0-9-]+):(\d{12}):([A-Za-z0-9_-]{1,80})$')
BUS = re.compile(r'^arn:aws:events:([a-z0-9-]+):(\d{12}):event-bus/([A-Za-z0-9_.-]{1,80})$')

class IngressDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class EventIntent(Strict):
    """The ONLY acceptable message-body fields; identity never trusted from body."""
    event_id: str
    operation_ref: str
    args_sha256: str
    sequence: int = Field(ge=1)
    version: Literal[1] = 1
    @model_validator(mode='after')
    def valid(self):
        if not OPAQUE.fullmatch(self.event_id) or not OPAQUE.fullmatch(self.operation_ref) or not DIGEST.fullmatch(self.args_sha256):
            raise ValueError('Invalid opaque operation reference')
        return self

class ProtectedEvent(Strict):
    """Source-side assertions requiring real IAM/CloudTrail/registry validation."""
    event_id: str
    operation_ref: str
    args_sha256: str
    sequence: int = Field(ge=1)
    tenant_id: str
    subject_id: str
    account_id: str
    region: str
    queue_arn: str
    bus_arn: str
    event_source: Literal['camcp.workflow']
    detail_type: Literal['CamcpOperationRequested']
    source_authorized: bool
    queue_authorized: bool
    event_rule_authorized: bool
    workflow_revision: int = Field(ge=1)
    policy_revision: int = Field(ge=1)
    catalog_sha256: str
    is_current_sequence: bool
    registry_active: bool
    principal_current: bool
    cedar_enforce: bool
    consent_current: bool
    services_healthy: bool
    emergency_revoked: bool
    observed_epoch: int = Field(ge=1)
    status: Literal['PENDING','CLAIMED','REVOKED','COMPLETED']
    @model_validator(mode='after')
    def valid(self):
        for x in (self.event_id,self.operation_ref,self.tenant_id,self.subject_id):
            if not OPAQUE.fullmatch(x): raise ValueError('bad identifier')
        if not DIGEST.fullmatch(self.args_sha256) or not DIGEST.fullmatch(self.catalog_sha256):
            raise ValueError('bad digest')
        m,n=QUEUE.fullmatch(self.queue_arn),BUS.fullmatch(self.bus_arn)
        if not ACCOUNT.fullmatch(self.account_id) or not m or not n or m.group(1)!=self.region or n.group(1)!=self.region or m.group(2)!=self.account_id or n.group(2)!=self.account_id:
            raise ValueError('source account mismatch')
        return self

class IngressReview(Strict):
    mode: Literal['OFFLINE_INGRESS_REVIEW_ONLY']='OFFLINE_INGRESS_REVIEW_ONLY'
    decision: Literal['REVIEW_ONLY']='REVIEW_ONLY'
    fingerprint: str
    durable_claim_verified_live: bool=False
    event_origin_verified_live: bool=False
    execution_permitted: bool=False
    sqs_message_acknowledged: bool=False
    step_functions_started: bool=False
    live_cloud_verified: bool=False
    production_ready: bool=False

class ProtectedIngressSource(Protocol):
    def current(self, operation_ref: str) -> ProtectedEvent: ...
    def claim_once(self, operation_ref: str, event_id: str, sequence: int, now_epoch: int) -> bool: ...
    def after_claim(self, operation_ref: str) -> ProtectedEvent: ...

def _checked(value, cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value,'__pydantic_extra__',None):
        raise IngressDenied('Access denied')
    try: return cls.model_validate(vars(value))
    except Exception as exc: raise IngressDenied('Access denied') from exc

def _verify(s, i, now_epoch, status):
    s=_checked(s, ProtectedEvent)
    if (s.status!=status or s.event_id!=i.event_id or s.operation_ref!=i.operation_ref
        or s.args_sha256!=i.args_sha256 or s.sequence!=i.sequence
        or not all((s.source_authorized,s.queue_authorized,s.event_rule_authorized,s.is_current_sequence,
                    s.registry_active,s.principal_current,s.cedar_enforce,s.consent_current,s.services_healthy))
        or s.emergency_revoked or s.observed_epoch>now_epoch or now_epoch-s.observed_epoch>5):
        raise IngressDenied('Access denied')
    return s

def review_ingress(intent: EventIntent, source: ProtectedIngressSource, *, now_epoch: int) -> IngressReview:
    """Offline consistency check. A successful review is NOT an SQS ack/start permit."""
    try:
        i=_checked(intent,EventIntent)
        if type(now_epoch) is not int or now_epoch<=0: raise IngressDenied('Access denied')
        before=_verify(source.current(i.operation_ref),i,now_epoch,'PENDING')
        if source.claim_once(i.operation_ref,i.event_id,i.sequence,now_epoch) is not True:
            raise IngressDenied('Access denied')
        after=_verify(source.after_claim(i.operation_ref),i,now_epoch,'CLAIMED')
        if before.model_dump(exclude={'status','observed_epoch'}) != after.model_dump(exclude={'status','observed_epoch'}):
            raise IngressDenied('Access denied')
        fingerprint=hashlib.sha256(json.dumps({'event':i.event_id,'operation':i.operation_ref,
            'sequence':i.sequence,'digest':i.args_sha256,'catalog':before.catalog_sha256,
            'workflow_revision':before.workflow_revision,'policy_revision':before.policy_revision},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return IngressReview(fingerprint=fingerprint)
    except IngressDenied: raise
    except Exception as exc: raise IngressDenied('Access denied') from exc


def sqs_lambda_handler(event, _context=None):
    """SAFE STUB. Return every SQS record as failed; never silently ACK.

    Requires Lambda event mapping FunctionResponseTypes=[ReportBatchItemFailures].
    The AWS deployed adapter must authenticate IAM source and persist an
    idempotent admission before reporting successful records.
    """
    if not isinstance(event,dict) or type(event.get('Records')) is not list:
        raise IngressDenied('Access denied')
    records=event['Records']
    if len(records)>10: raise IngressDenied('Access denied')
    failures=[]
    for record in records:
        if not isinstance(record,dict): raise IngressDenied('Access denied')
        mid=record.get('messageId')
        if type(mid) is not str or not re.fullmatch(r'[0-9a-fA-F-]{36}',mid):
            raise IngressDenied('Access denied')
        failures.append({'itemIdentifier':mid})
    return {'batchItemFailures':failures}


def review_infrastructure(*, queue_arn: str, dlq_arn: str, bus_arn: str,
                          max_receive_count:int=5, visibility_seconds:int=180,
                          lambda_timeout_seconds:int=30, batch_size:int=10) -> dict:
    """Non-deployable infrastructure review configuration, not trusted IAM policy."""
    m,n,b=QUEUE.fullmatch(queue_arn),QUEUE.fullmatch(dlq_arn),BUS.fullmatch(bus_arn)
    if not m or not n or not b or m.group(1,2)!=n.group(1,2) or m.group(1,2)!=b.group(1,2) or queue_arn==dlq_arn:
        raise IngressDenied('Access denied')
    if (type(max_receive_count) is not int or not 2<=max_receive_count<=10
        or type(lambda_timeout_seconds) is not int or not 1<=lambda_timeout_seconds<=60
        or type(visibility_seconds) is not int or visibility_seconds<lambda_timeout_seconds*6 or visibility_seconds>43200
        or type(batch_size) is not int or not 1<=batch_size<=10):
        raise IngressDenied('Access denied')
    return {
        'mode':'INFRASTRUCTURE_REVIEW_ONLY','event_rule':{'source':['camcp.workflow'],'detail-type':['CamcpOperationRequested']},
        'eventbridge_to_sqs':{'queue_arn':queue_arn,'bus_arn':bus_arn,'source_arn_policy_required':True},
        'sqs':{'queue_arn':queue_arn,'dlq_arn':dlq_arn,'max_receive_count':max_receive_count,
               'visibility_timeout_seconds':visibility_seconds},
        'lambda_event_mapping':{'batch_size':batch_size,'function_response_types':['ReportBatchItemFailures'],
                                'lambda_timeout_seconds':lambda_timeout_seconds},
        'iam':{'same_account_source_policy_required':True,'start_execution_restricted':True},
        'deployment_permitted':False,'origin_authenticated':False,'live_verified':False,
    }
