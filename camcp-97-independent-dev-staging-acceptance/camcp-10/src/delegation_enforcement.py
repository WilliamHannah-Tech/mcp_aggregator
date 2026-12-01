"""CAMCP-83: per-task least-privilege delegation review, no credential or tool dispatch.

All protected sources are typed adapters awaiting independent live identity/Cedar/broker
attestation. The output is a structural review, NEVER an executable bearer capability.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .crew_contracts import (
    TrustedPrincipal, SpecialistPlan, SpecialistIntent, PrincipalSource,
    DelegatedSpecialist, review_delegation, SpecialistDenied, strict,
)

IDENT = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
SAFE_PATH = re.compile(r'[A-Za-z0-9_./-]{1,200}\Z')

class TaskDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class SpecialistTask(Strict):
    """Untrusted agent task proposal: no secrets, provider, grant, or role assertion."""
    operation_ref: str
    task_ref: str
    role: Literal['repository','security','compliance']
    tool: Literal['repo_metadata_read','repo_file_read','repo_tree_read']
    repo_ref: str
    repo_revision: str
    path: str
    argument_sha256: str
    @model_validator(mode='after')
    def valid(self):
        if not all(IDENT.fullmatch(x) for x in (self.operation_ref,self.task_ref,self.repo_ref,self.repo_revision)):
            raise ValueError('invalid task binding')
        if not SAFE_PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or '//' in self.path or '\\' in self.path:
            raise ValueError('invalid task path')
        if not SHA.fullmatch(self.argument_sha256):
            raise ValueError('invalid digest')
        return self

class BrokerScope(Strict):
    """Server-owned review snapshot, not a cryptographically proven permit."""
    operation_ref: str
    task_ref: str
    tenant_ref: str
    subject_ref: str
    repo_ref: str
    repo_revision: str
    role: Literal['repository','security','compliance']
    tool: Literal['repo_metadata_read','repo_file_read','repo_tree_read']
    path: str
    expected_argument_sha256: str
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    scope_current: bool
    oauth_user_bound: bool
    broker_healthy: bool
    credential_lease_available: bool
    repo_readonly: bool
    resource_scope_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    revoked: bool
    @model_validator(mode='after')
    def valid(self):
        if not all(IDENT.fullmatch(x) for x in (self.operation_ref,self.task_ref,self.tenant_ref,self.subject_ref,self.repo_ref,self.repo_revision)):
            raise ValueError('invalid broker identity')
        if not SAFE_PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or '//' in self.path:
            raise ValueError('invalid resource')
        if not SHA.fullmatch(self.expected_argument_sha256):
            raise ValueError('invalid expected hash')
        return self

class ProtectedTaskLedger(Strict):
    """Read-only snapshot for a future transactional claim ledger."""
    operation_ref: str
    task_ref: str
    ledger_revision: int = Field(ge=0)
    observed_epoch: int = Field(ge=1)
    completed: bool
    uncertain_outcome: bool
    cancelled: bool
    already_claimed_calls: int = Field(ge=0,le=32)
    global_claimed_calls: int = Field(ge=0,le=32)
    @model_validator(mode='after')
    def valid(self):
        if not IDENT.fullmatch(self.operation_ref) or not IDENT.fullmatch(self.task_ref):
            raise ValueError('invalid ledger ref')
        return self

class TaskSource(Protocol):
    def current_broker_scope(self,operation_ref:str,task_ref:str)->BrokerScope: ...
    def current_task_ledger(self,operation_ref:str,task_ref:str)->ProtectedTaskLedger: ...

class TaskReview(Strict):
    mode: Literal['OFFLINE_TASK_SCOPE_REVIEW_ONLY'] = 'OFFLINE_TASK_SCOPE_REVIEW_ONLY'
    operation_fingerprint: str
    task_fingerprint: str
    ledger_revision: int
    principal_policy_revision: int
    role: Literal['repository','security','compliance']
    tool: Literal['repo_metadata_read','repo_file_read','repo_tree_read']
    broker_credentials_embedded: Literal[False] = False
    broker_credential_leased: Literal[False] = False
    actual_ledger_claim: Literal[False] = False
    mcp_dispatched: Literal[False] = False
    crewai_invoked: Literal[False] = False
    live_authorization_verified: Literal[False] = False
    execution_permitted: Literal[False] = False

def checked(value,typ):
    if type(value) is not typ or set(vars(value)) != set(typ.model_fields) or value.__pydantic_extra__:
        raise TaskDenied('Access denied')
    try:
        return typ.model_validate(value.model_dump(mode='python'))
    except Exception as exc:
        raise TaskDenied('Access denied') from exc

def _fresh(observed:int,now_epoch:int)->bool:
    return type(now_epoch) is int and 1<=now_epoch and observed<=now_epoch<=observed+5

def canonical_args(task:SpecialistTask)->bytes:
    """Reference-only serialization. Real broker must hash exact outbound MCP args."""
    return json.dumps({'repo_ref':task.repo_ref,'repo_revision':task.repo_revision,
        'path':task.path,'tool':task.tool},sort_keys=True,separators=(',',':')).encode('ascii')

def review_task(task:SpecialistTask, intent:SpecialistIntent, plan:SpecialistPlan,
                principal_source:PrincipalSource, task_source:TaskSource,*,now_epoch:int)->TaskReview:
    """Two-phase structural check; no actual remote tool call, no credential lease.

    Sources are independently trusted by a future host; their booleans do NOT
    prove actual Entra/Cedar/GitHub validation. Recheck at actual dispatch.
    """
    try:
        t=checked(task,SpecialistTask)
        i=strict(intent,SpecialistIntent)
        p=strict(plan,SpecialistPlan)
        delegation=review_delegation(i,p,principal_source,now_epoch=now_epoch)
        first=strict(principal_source.current_principal(i.operation_ref),TrustedPrincipal)
        b=checked(task_source.current_broker_scope(t.operation_ref,t.task_ref),BrokerScope)
        ledger=checked(task_source.current_task_ledger(t.operation_ref,t.task_ref),ProtectedTaskLedger)
        if not _fresh(b.observed_epoch,now_epoch) or not _fresh(ledger.observed_epoch,now_epoch):
            raise TaskDenied('Access denied')
        if (t.operation_ref!=i.operation_ref or t.repo_ref!=i.repo_ref or t.repo_ref!=first.repo_ref or
            t.repo_revision!=first.repo_revision or
            b.operation_ref!=t.operation_ref or b.task_ref!=t.task_ref or
            b.tenant_ref!=first.tenant_ref or b.subject_ref!=first.subject_ref or
            b.repo_ref!=t.repo_ref or b.repo_revision!=t.repo_revision or
            b.tool!=t.tool or b.path!=t.path or b.role!=t.role or
            b.policy_revision!=first.policy_revision or b.expected_argument_sha256!=t.argument_sha256 or
            ledger.operation_ref!=t.operation_ref or ledger.task_ref!=t.task_ref):
            raise TaskDenied('Access denied')
        if not all((b.scope_current,b.oauth_user_bound,b.broker_healthy,b.credential_lease_available,
                    b.repo_readonly,b.resource_scope_current,b.cedar_enforce,b.cedar_permit)) or b.revoked:
            raise TaskDenied('Access denied')
        if ledger.completed or ledger.uncertain_outcome or ledger.cancelled:
            raise TaskDenied('Access denied')
        if hashlib.sha256(canonical_args(t)).hexdigest()!=t.argument_sha256:
            raise TaskDenied('Access denied')
        matches=[a for a in p.proposed if a.role==t.role]
        if len(matches)!=1:
            raise TaskDenied('Access denied')
        spec=strict(matches[0],DelegatedSpecialist)
        if t.role not in i.requested_roles or t.role not in first.allowed_roles or \
           t.tool not in spec.tools or t.tool not in first.allowed_tools or \
           t.path not in spec.paths or t.path not in first.allowed_paths:
            raise TaskDenied('Access denied')
        if ledger.already_claimed_calls>=spec.max_calls or ledger.global_claimed_calls>=min(first.max_total_calls,delegation.total_call_ceiling):
            raise TaskDenied('Access denied')
        # Re-read all source decisions; preserves no runtime credentials.
        after=strict(principal_source.current_principal(i.operation_ref),TrustedPrincipal)
        after_b=checked(task_source.current_broker_scope(t.operation_ref,t.task_ref),BrokerScope)
        after_l=checked(task_source.current_task_ledger(t.operation_ref,t.task_ref),ProtectedTaskLedger)
        if after!=first or after_b!=b or after_l!=ledger:
            raise TaskDenied('Access denied')
        fp=hashlib.sha256(json.dumps({'delegation':delegation.operation_fingerprint,
            'task':t.model_dump(mode='json'),'ledger_revision':ledger.ledger_revision},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return TaskReview(operation_fingerprint=delegation.operation_fingerprint,
           task_fingerprint=fp,ledger_revision=ledger.ledger_revision,
           principal_policy_revision=first.policy_revision,role=t.role,tool=t.tool)
    except TaskDenied:
        raise
    except Exception as exc:
        raise TaskDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_TASK_SCOPE_REVIEW_ONLY'}
