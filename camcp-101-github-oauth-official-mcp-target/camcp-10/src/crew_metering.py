"""CAMCP-88: atomic *in-process simulation* of bounded crew cost reservations.

Do not use as a production ledger: process memory is not shared or durable.
No IAM, Cedar, CrewAI, LangGraph, provider, GitHub, or MCP API is called.
The only provenance-safe outputs are allowlisted metadata receipts and audit events.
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
ROLES = ('repository','security','compliance')

class MeteringDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra='forbid')

class MeteringPolicy(Strict):
    operation_ref: str
    run_ref: str
    trace_sha256: str
    principal_ref: str
    tenant_ref: str
    revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    deadline_epoch: int = Field(ge=1)
    roles: tuple[Literal['repository','security','compliance'], ...]
    per_agent_token_caps: tuple[int, int, int]
    per_agent_microusd_caps: tuple[int, int, int]
    total_token_cap: int = Field(ge=1,le=1000000)
    total_microusd_cap: int = Field(ge=1,le=1000000000)
    user_token_cap: int = Field(ge=1,le=10000000)
    user_microusd_cap: int = Field(ge=1,le=10000000000)
    max_calls: int = Field(ge=1,le=100)
    max_agent_calls: int = Field(ge=1,le=50)
    identity_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    consent_current: bool
    broker_user_bound: bool
    no_write_tools: bool
    dependencies_healthy: bool
    cancelled: bool
    revoked: bool
    logging_safe: bool
    @model_validator(mode='after')
    def valid(self):
        if not all(ID.fullmatch(x) for x in (self.operation_ref,self.run_ref,self.principal_ref,self.tenant_ref)):
            raise ValueError('invalid protected identifiers')
        if not SHA.fullmatch(self.trace_sha256) or self.roles != ROLES:
            raise ValueError('invalid graph/trace binding')
        if (len(self.per_agent_token_caps)!=3 or len(self.per_agent_microusd_caps)!=3 or
            any(type(x) is not int or x<=0 for x in self.per_agent_token_caps+self.per_agent_microusd_caps)):
            raise ValueError('invalid role caps')
        if (sum(self.per_agent_token_caps)>self.total_token_cap or
            sum(self.per_agent_microusd_caps)>self.total_microusd_cap):
            raise ValueError('role allocations exceed run cap')
        if self.deadline_epoch <= self.observed_epoch:
            raise ValueError('invalid deadline')
        return self

class BudgetRequest(Strict):
    """Untrusted reference and size request: cannot set principal, policy or credentials."""
    operation_ref: str
    run_ref: str
    trace_sha256: str
    agent_role: Literal['repository','security','compliance']
    task_ref: str
    invocation_ref: str
    reserve_tokens: int = Field(ge=1,le=1000000)
    reserve_microusd: int = Field(ge=1,le=1000000000)
    @model_validator(mode='after')
    def refs(self):
        if not all(ID.fullmatch(x) for x in (self.operation_ref,self.run_ref,self.task_ref,self.invocation_ref)) or not SHA.fullmatch(self.trace_sha256):
            raise ValueError('invalid request references')
        return self

class ProviderUsage(Strict):
    """Shape for metered usage from a trusted provider adapter, not LLM output."""
    input_tokens: int = Field(ge=0,le=1000000)
    output_tokens: int = Field(ge=0,le=1000000)
    total_tokens: int = Field(ge=0,le=2000000)
    billed_microusd: int = Field(ge=0,le=1000000000)
    @model_validator(mode='after')
    def total(self):
        if self.input_tokens+self.output_tokens!=self.total_tokens:
            raise ValueError('inconsistent token accounting')
        return self

class BudgetReceipt(Strict):
    mode: Literal['OFFLINE_ATOMIC_MEMORY_SIMULATION'] = 'OFFLINE_ATOMIC_MEMORY_SIMULATION'
    trace_sha256: str
    run_ref: str
    task_ref: str
    invocation_ref: str
    role: Literal['repository','security','compliance']
    status: Literal['RESERVED','SETTLED','UNKNOWN_OUTCOME']
    tokens_reserved: int
    microusd_reserved: int
    ledger_version: int
    entry_digest: str
    durable_claim: Literal[False] = False
    external_provider_called: Literal[False] = False
    live_authorization_verified: Literal[False] = False
    production_certified: Literal[False] = False

class AuditRecord(Strict):
    schema_version: Literal['camcp88.audit.v1'] = 'camcp88.audit.v1'
    trace_sha256: str
    event_sha256: str
    role: Literal['repository','security','compliance']
    action: Literal['RESERVE','SETTLE','UNKNOWN','CANCEL','DENY']
    tokens: int = Field(ge=0)
    microusd: int = Field(ge=0)
    ledger_version: int = Field(ge=0)
    mode: Literal['OFFLINE_SIMULATED'] = 'OFFLINE_SIMULATED'

class InMemoryCrewLedger:
    """Atomic only inside one Python process. Intended as contract test double.

    Reservation counters include both spent and pending/unknown holds. Identical
    retries return the original claim; mismatched retries deny. Cancel does not
    release outstanding holds; explicit future reconciliation is required.
    """
    def __init__(self, policy:MeteringPolicy, *, now_epoch:int):
        self._lock=threading.RLock()
        self.policy=self._checked(policy,MeteringPolicy)
        self._now_epoch=now_epoch
        self._entries={}
        self._events=[]
        self._version=0
        self._cancelled=False
        self._spent_user_tokens=0
        self._spent_user_cost=0
        self._user_holds_tokens=0
        self._user_holds_cost=0
        self._agent_tokens={r:0 for r in ROLES}
        self._agent_cost={r:0 for r in ROLES}
        self._agent_calls={r:0 for r in ROLES}
        self._check_policy(now_epoch)

    @staticmethod
    def _checked(value,typ):
        if type(value) is not typ or set(vars(value))!=set(typ.model_fields) or value.__pydantic_extra__:
            raise MeteringDenied('Access denied')
        try: return typ.model_validate(value.model_dump(mode='python'))
        except Exception as exc: raise MeteringDenied('Access denied') from exc

    def _check_policy(self,now_epoch):
        p=self.policy
        if type(now_epoch) is not int or not (p.observed_epoch<=now_epoch<=p.observed_epoch+5) or now_epoch>=p.deadline_epoch:
            raise MeteringDenied('Access denied')
        if self._cancelled or p.cancelled or p.revoked or not all((p.identity_current,p.cedar_enforce,
            p.cedar_permit,p.consent_current,p.broker_user_bound,p.no_write_tools,
            p.dependencies_healthy,p.logging_safe)):
            raise MeteringDenied('Access denied')

    @staticmethod
    def _hash(value):
        return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

    def _event(self, role,action,tokens,cost,invocation):
        ev=AuditRecord(trace_sha256=self.policy.trace_sha256,
            event_sha256=self._hash({'trace':self.policy.trace_sha256,'role':role,'action':action,
                'version':self._version,'invocation':invocation}),role=role,action=action,
            tokens=tokens,microusd=cost,ledger_version=self._version)
        self._events.append(ev)

    def _receipt(self,record):
        q=record['request']
        return BudgetReceipt(trace_sha256=q.trace_sha256,run_ref=q.run_ref,
            task_ref=q.task_ref,invocation_ref=q.invocation_ref,role=q.agent_role,
            status=record['status'],tokens_reserved=q.reserve_tokens,
            microusd_reserved=q.reserve_microusd,ledger_version=record['version'],
            entry_digest=self._hash({'request':q.model_dump(mode='json'),'version':record['version']}))

    def reserve(self,request:BudgetRequest,*,now_epoch:int)->BudgetReceipt:
        q=self._checked(request,BudgetRequest)
        with self._lock:
            self._check_policy(now_epoch)
            p=self.policy
            if (q.operation_ref,q.run_ref,q.trace_sha256)!=(p.operation_ref,p.run_ref,p.trace_sha256):
                raise MeteringDenied('Access denied')
            old=self._entries.get(q.invocation_ref)
            if old is not None:
                if old['request']!=q:raise MeteringDenied('Access denied')
                # Idempotent replay; no new quota mutation or tool invocation.
                return self._receipt(old)
            role=q.agent_role
            j=ROLES.index(role)
            if (len(self._entries)>=p.max_calls or self._agent_calls[role]>=p.max_agent_calls or
                self._agent_tokens[role]+q.reserve_tokens>p.per_agent_token_caps[j] or
                self._agent_cost[role]+q.reserve_microusd>p.per_agent_microusd_caps[j] or
                self._user_holds_tokens+q.reserve_tokens>p.user_token_cap or
                self._user_holds_cost+q.reserve_microusd>p.user_microusd_cap or
                self._user_holds_tokens+q.reserve_tokens>p.total_token_cap or
                self._user_holds_cost+q.reserve_microusd>p.total_microusd_cap):
                raise MeteringDenied('Access denied')
            self._agent_calls[role]+=1
            self._agent_tokens[role]+=q.reserve_tokens
            self._agent_cost[role]+=q.reserve_microusd
            self._user_holds_tokens+=q.reserve_tokens
            self._user_holds_cost+=q.reserve_microusd
            self._version+=1
            record={'request':q,'status':'RESERVED','version':self._version,'usage':None}
            self._entries[q.invocation_ref]=record
            self._event(role,'RESERVE',q.reserve_tokens,q.reserve_microusd,q.invocation_ref)
            return self._receipt(record)

    def settle(self,invocation_ref:str,usage:ProviderUsage,*,now_epoch:int)->BudgetReceipt:
        u=self._checked(usage,ProviderUsage)
        with self._lock:
            if type(now_epoch) is not int or now_epoch<self.policy.observed_epoch:
                raise MeteringDenied('Access denied')
            record=self._entries.get(invocation_ref)
            if record is None or not ID.fullmatch(invocation_ref):raise MeteringDenied('Access denied')
            q=record['request']
            if record['status']=='SETTLED':
                if u!=record['usage']:raise MeteringDenied('Access denied')
                return self._receipt(record)
            if record['status']=='UNKNOWN_OUTCOME':
                # Unknown spend must not be silently credited or overwritten.
                raise MeteringDenied('Access denied')
            if record['status']!='RESERVED' or u.total_tokens>q.reserve_tokens or u.billed_microusd>q.reserve_microusd:
                raise MeteringDenied('Access denied')
            # Holds remain charged even after settlement: conservative ceiling.
            self._spent_user_tokens+=u.total_tokens
            self._spent_user_cost+=u.billed_microusd
            self._version+=1
            record['status']='SETTLED';record['usage']=u;record['version']=self._version
            self._event(q.agent_role,'SETTLE',u.total_tokens,u.billed_microusd,q.invocation_ref)
            return self._receipt(record)

    def unknown(self,invocation_ref:str)->BudgetReceipt:
        with self._lock:
            r=self._entries.get(invocation_ref)
            if r is None or r['status']!='RESERVED':raise MeteringDenied('Access denied')
            self._version+=1;r['status']='UNKNOWN_OUTCOME';r['version']=self._version
            self._event(r['request'].agent_role,'UNKNOWN',0,0,invocation_ref)
            return self._receipt(r)

    def cancel(self):
        with self._lock:
            if not self._cancelled:
                self._cancelled=True;self._version+=1
                self._event('repository','CANCEL',0,0,'Cancel_000')
            # No refund: pending/unknown provider calls may have consumed resources.

    def snapshot(self):
        with self._lock:
            return {'mode':'OFFLINE_IN_PROCESS_LEDGER','version':self._version,'cancelled':self._cancelled,
                'claims':len(self._entries),'held_tokens':self._user_holds_tokens,
                'held_microusd':self._user_holds_cost,'observed_tokens':self._spent_user_tokens,
                'observed_microusd':self._spent_user_cost,'agent_claims':dict(self._agent_calls),
                'unknown_outcomes':sum(x['status']=='UNKNOWN_OUTCOME' for x in self._entries.values()),
                'durable':False,'production_certified':False}

    def audit(self):
        with self._lock:
            return tuple(self._events)


def lambda_handler(event,context):
    return {'decision':'DENIED','reason':'CAMCP88_NO_LIVE_LEDGER_ADAPTER'}
