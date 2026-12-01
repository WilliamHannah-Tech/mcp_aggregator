"""CAMCP-96: local, non-executable fault/replay contract simulator.

This module is a test double. An RLock cannot supply distributed SQS exactly-once
semantics; none of these receipts authorizes external actions or spending.
"""
from __future__ import annotations
import hashlib
import json
import re
import threading
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

ID = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
SHA = re.compile(r'[0-9a-f]{64}\Z')
FAULTS = ('NONE','PROVIDER_DOWN','MCP_DOWN','CEDAR_DOWN','BROKER_DOWN','TIMEOUT','NETWORK_PARTITION')

class RecoveryDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(strict=True, frozen=True, extra='forbid')

class RecoveryPolicy(Strict):
    operation_ref: str
    run_ref: str
    principal_sha256: str
    trace_sha256: str
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    deadline_epoch: int = Field(ge=1)
    max_attempts: int = Field(ge=1,le=5)
    max_messages: int = Field(ge=1,le=100)
    max_effects: int = Field(ge=1,le=100)
    timeout_seconds: int = Field(ge=1,le=600)
    target_ref: str
    identity_current: bool
    consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_user_bound: bool
    read_only: bool
    egress_allowed: bool
    audit_healthy: bool
    revoked: bool
    cancelled: bool
    @model_validator(mode='after')
    def invariant(self):
        if not all(ID.fullmatch(v) for v in (self.operation_ref,self.run_ref,self.target_ref)):
            raise ValueError('invalid policy reference')
        if not SHA.fullmatch(self.principal_sha256) or not SHA.fullmatch(self.trace_sha256):
            raise ValueError('invalid fingerprint')
        if self.deadline_epoch<=self.observed_epoch:raise ValueError('deadline before observation')
        return self

class Delivery(Strict):
    """Untrusted transport references; cannot specify authorization or provider credentials."""
    operation_ref: str
    run_ref: str
    trace_sha256: str
    task_ref: str
    effect_ref: str
    message_ref: str
    idempotency_ref: str
    payload_sha256: str
    target_ref: str
    action: Literal['READ','ANALYZE']
    attempt: int = Field(ge=1,le=100)
    @model_validator(mode='after')
    def invariant(self):
        if not all(ID.fullmatch(v) for v in (self.operation_ref,self.run_ref,self.task_ref,self.effect_ref,self.message_ref,self.idempotency_ref,self.target_ref)):
            raise ValueError('invalid delivery reference')
        if not SHA.fullmatch(self.trace_sha256) or not SHA.fullmatch(self.payload_sha256):
            raise ValueError('invalid digest')
        return self

class Health(Strict):
    """Injected test health snapshot; not an authenticated provider status."""
    fault: Literal['NONE','PROVIDER_DOWN','MCP_DOWN','CEDAR_DOWN','BROKER_DOWN','TIMEOUT','NETWORK_PARTITION']
    observed_epoch: int = Field(ge=1)
    policy_revision: int = Field(ge=1)
    principal_current: bool
    consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_healthy: bool
    audit_healthy: bool
    egress_allowed: bool
    cancelled: bool

class RecoveryReceipt(Strict):
    mode: Literal['OFFLINE_IN_PROCESS_RESILIENCE_SIMULATION'] = 'OFFLINE_IN_PROCESS_RESILIENCE_SIMULATION'
    operation_ref: str
    run_ref: str
    task_ref: str
    effect_ref: str
    idempotency_ref: str
    message_ref: str
    trace_sha256: str
    status: Literal['CLAIMED','DUPLICATE','UNKNOWN_QUARANTINED','SETTLED','CANCELLED']
    attempt: int
    ledger_version: int
    receipt_sha256: str
    external_effect_dispatched: Literal[False] = False
    durable_claim_verified: Literal[False] = False
    live_broker_verified: Literal[False] = False
    cross_worker_sqs_verified: Literal[False] = False
    production_certified: Literal[False] = False

class RecoveryAudit(Strict):
    seq: int = Field(ge=1)
    event: Literal['CLAIM','REPLAY','SETTLE','UNKNOWN','CANCEL','DENY']
    effect_sha256: str
    trace_sha256: str
    previous_sha256: str
    record_sha256: str
    mode: Literal['OFFLINE_SIMULATION_ONLY'] = 'OFFLINE_SIMULATION_ONLY'

class InMemoryRecoveryLedger:
    """In-process atomic replay ledger. Never performs an external effect."""
    def __init__(self,policy:RecoveryPolicy,*,now_epoch:int):
        self.policy=self._validated(policy,RecoveryPolicy)
        self._lock=threading.RLock()
        self._records={}
        self._message_ids={}
        self._audit=[]
        self._version=0
        self._cancelled=False
        self._check_policy(now_epoch)

    @staticmethod
    def _validated(value, cls):
        if type(value) is not cls or value.__pydantic_extra__ or set(vars(value))!=set(cls.model_fields):
            raise RecoveryDenied('Access denied')
        try:return cls.model_validate(value.model_dump(mode='python'))
        except Exception as exc:raise RecoveryDenied('Access denied') from exc

    @staticmethod
    def _sha(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()

    def _check_policy(self,now):
        p=self.policy
        if type(now) is not int or not(p.observed_epoch<=now< p.deadline_epoch):raise RecoveryDenied('Access denied')
        if (p.revoked or p.cancelled or self._cancelled or not all((p.identity_current,p.consent_current,p.cedar_enforce,p.cedar_permit,p.broker_user_bound,p.read_only,p.egress_allowed,p.audit_healthy))):
            raise RecoveryDenied('Access denied')

    def _check_health(self,health,now):
        h=self._validated(health,Health)
        if (h.observed_epoch!=now or h.policy_revision!=self.policy.policy_revision or h.fault!='NONE' or h.cancelled or
            not all((h.principal_current,h.consent_current,h.cedar_enforce,h.cedar_permit,h.broker_healthy,h.audit_healthy,h.egress_allowed))):
            raise RecoveryDenied('Access denied')

    def _append(self,event,effect_ref):
        prior=self._audit[-1].record_sha256 if self._audit else '0'*64
        seq=len(self._audit)+1
        d={'seq':seq,'event':event,'effect_sha256':self._sha(effect_ref),'trace_sha256':self.policy.trace_sha256,'previous_sha256':prior}
        self._audit.append(RecoveryAudit(**d,record_sha256=self._sha(d)))

    def _receipt(self,q,status):
        d={'operation_ref':q.operation_ref,'run_ref':q.run_ref,'task_ref':q.task_ref,'effect_ref':q.effect_ref,
           'idempotency_ref':q.idempotency_ref,'message_ref':q.message_ref,'trace_sha256':q.trace_sha256,
           'status':status,'attempt':q.attempt,'ledger_version':self._version}
        return RecoveryReceipt(**d,receipt_sha256=self._sha(d))

    @property
    def audit(self):return tuple(self._audit)

    @property
    def claims(self):return len(self._records)

    def claim(self,delivery:Delivery,health:Health,*,now_epoch:int)->RecoveryReceipt:
        q=self._validated(delivery,Delivery)
        with self._lock:
            self._check_policy(now_epoch)
            self._check_health(health,now_epoch)
            p=self.policy
            if (q.operation_ref,q.run_ref,q.trace_sha256,q.target_ref)!=(p.operation_ref,p.run_ref,p.trace_sha256,p.target_ref):
                raise RecoveryDenied('Access denied')
            if q.attempt>p.max_attempts:raise RecoveryDenied('Access denied')
            expected=(q.operation_ref,q.run_ref,q.task_ref,q.effect_ref,q.idempotency_ref,q.payload_sha256,q.target_ref,q.action)
            existing=self._records.get(q.idempotency_ref)
            if q.message_ref in self._message_ids and self._message_ids[q.message_ref]!=q.idempotency_ref:
                raise RecoveryDenied('Access denied')
            if existing:
                if existing['identity']!=expected or q.attempt<existing['max_attempt']:
                    raise RecoveryDenied('Access denied')
                existing['max_attempt']=q.attempt
                self._message_ids[q.message_ref]=q.idempotency_ref
                self._append('REPLAY',q.effect_ref)
                return self._receipt(q,'DUPLICATE' if existing['status']=='CLAIMED' else existing['status'])
            if q.message_ref in self._message_ids:raise RecoveryDenied('Access denied')
            if len(self._records)>=p.max_messages or len(self._records)>=p.max_effects:raise RecoveryDenied('Access denied')
            if any(x['effect_ref']==q.effect_ref for x in self._records.values()):raise RecoveryDenied('Access denied')
            self._version+=1
            self._records[q.idempotency_ref]={'identity':expected,'effect_ref':q.effect_ref,'status':'CLAIMED','max_attempt':q.attempt}
            self._message_ids[q.message_ref]=q.idempotency_ref
            self._append('CLAIM',q.effect_ref)
            return self._receipt(q,'CLAIMED')

    def unknown(self,delivery:Delivery)->RecoveryReceipt:
        q=self._validated(delivery,Delivery)
        with self._lock:
            rec=self._records.get(q.idempotency_ref)
            if rec is None or rec['identity']!=(q.operation_ref,q.run_ref,q.task_ref,q.effect_ref,q.idempotency_ref,q.payload_sha256,q.target_ref,q.action):raise RecoveryDenied('Access denied')
            if rec['status']=='SETTLED':raise RecoveryDenied('Access denied')
            rec['status']='UNKNOWN_QUARANTINED'
            self._version+=1
            self._append('UNKNOWN',q.effect_ref)
            return self._receipt(q,'UNKNOWN_QUARANTINED')

    def settle(self,delivery:Delivery,*,original_effect_receipt_sha256:str)->RecoveryReceipt:
        """Only a reference-shaped fixture; not a real original effect receipt."""
        q=self._validated(delivery,Delivery)
        with self._lock:
            rec=self._records.get(q.idempotency_ref)
            if rec is None or rec['identity']!=(q.operation_ref,q.run_ref,q.task_ref,q.effect_ref,q.idempotency_ref,q.payload_sha256,q.target_ref,q.action):raise RecoveryDenied('Access denied')
            if type(original_effect_receipt_sha256) is not str or not SHA.fullmatch(original_effect_receipt_sha256):raise RecoveryDenied('Access denied')
            if rec['status']!='CLAIMED':raise RecoveryDenied('Access denied')
            rec['status']='SETTLED'
            self._version+=1
            self._append('SETTLE',q.effect_ref)
            return self._receipt(q,'SETTLED')

    def cancel(self)->None:
        with self._lock:
            if not self._cancelled:
                self._cancelled=True
                self._version+=1
                self._append('CANCEL','Cancellation_001')

    def verify_audit(self)->bool:
        with self._lock:
            last='0'*64
            for i,e in enumerate(self._audit,1):
                d={'seq':i,'event':e.event,'effect_sha256':e.effect_sha256,'trace_sha256':e.trace_sha256,'previous_sha256':last}
                if e.seq!=i or e.previous_sha256!=last or e.trace_sha256!=self.policy.trace_sha256 or self._sha(d)!=e.record_sha256:
                    raise RecoveryDenied('Access denied')
                last=e.record_sha256
            return True

def lambda_handler(event,context):
    return {'statusCode':403,'body':'DENIED: no live fault/replay adapter'}
