"""CAMCP-7 / CAMCP-59 offline Cedar RBAC foundation.

Not an authenticated principal source, verified Cedar policy, approval ledger, or
real Gateway enforcement. Runtime must derive every trusted record from separate
IAM-protected identity, resource, approval, and policy services.
"""
from __future__ import annotations
import hashlib
import json
import re
from enum import Enum
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

_ID = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.:-]{2,95}$')
_REPO = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$')
_REF = re.compile(r'^refs/(heads|tags)/[a-zA-Z0-9][a-zA-Z0-9_./-]{0,127}$')
_SHA = re.compile(r'^[0-9a-f]{64}$')

class PolicyDenied(Exception):
    """Constant error to prevent leaking tenant, role or resource details."""
    def __init__(self): super().__init__('CEDAR_POLICY_DENIED')

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class Role(str, Enum):
    READER='Reader'
    DEVELOPER='Developer'
    ADMIN='Admin'

class Action(str, Enum):
    READ_FILE='get_file_contents'
    SEARCH_REPOSITORIES='search_repositories'
    CREATE_BRANCH='create_branch'
    PUSH_FILES='push_files'
    DELETE_FILE='delete_file'

# For the first GitHub target, non-resource-scoped searches remain denied.
# Roles authorize at most these actions; repo grant and approval are separate.
ROLE_ACTIONS = {
    Role.READER: frozenset({Action.READ_FILE}),
    Role.DEVELOPER: frozenset({Action.READ_FILE, Action.CREATE_BRANCH, Action.PUSH_FILES}),
    Role.ADMIN: frozenset({Action.READ_FILE, Action.CREATE_BRANCH, Action.PUSH_FILES, Action.DELETE_FILE}),
}
PRIVILEGED = frozenset({Action.CREATE_BRANCH, Action.PUSH_FILES, Action.DELETE_FILE})

class ToolIntent(Strict):
    """Caller supplied only; cannot supply role, tenant, approval, OAuth or verdict."""
    target_id: str
    operation_ref: str
    action: Action
    owner: str
    repo: str
    path: str
    ref: str
    arguments_sha256: str

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(x) for x in (self.target_id,self.operation_ref)):
            raise ValueError('invalid target or operation reference')
        if not all(_REPO.fullmatch(x) and x not in ('.','..') and '..' not in x for x in (self.owner,self.repo)):
            raise ValueError('invalid repo address')
        if not _REF.fullmatch(self.ref) or '..' in self.ref or self.ref.endswith('/'):
            raise ValueError('invalid ref')
        if not self.path or self.path.startswith('/') or len(self.path)>512 or any(
            x in ('','.','..') or not _REPO.fullmatch(x) or '..' in x for x in self.path.split('/')
        ):
            raise ValueError('invalid path')
        if not _SHA.fullmatch(self.arguments_sha256):
            raise ValueError('invalid canonical arguments digest')
        return self

class VerifiedActor(Strict):
    """Trust boundary input from actual JWT/Graph adapter, NOT authenticated by Pydantic."""
    tenant_id: str
    subject_id: str
    roles: tuple[Role,...]
    current: bool
    revoked: bool
    observed_epoch: int = Field(ge=1)

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(x) for x in (self.tenant_id,self.subject_id)) or not self.roles or len(set(self.roles))!=len(self.roles):
            raise ValueError('invalid actor metadata')
        return self

class ApprovedResource(Strict):
    """Tenant-scoped IAM protected repository grant and tool catalog evidence."""
    tenant_id: str
    target_id: str
    owner: str
    repo: str
    path: str
    ref: str
    tools: tuple[Action,...]
    policy_revision: int = Field(ge=1)
    catalog_revision: int = Field(ge=1)
    expires_epoch: int = Field(ge=1)
    active: bool

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(x) for x in (self.tenant_id,self.target_id)):
            raise ValueError('invalid scope')
        if len(set(self.tools))!=len(self.tools) or not self.tools:
            raise ValueError('invalid tool catalog')
        return self

class ApprovalRecord(Strict):
    """Trusted service's protected, one-operation approval receipt metadata only."""
    tenant_id: str
    subject_id: str
    operation_ref: str
    action: Action
    resource_sha256: str
    arguments_sha256: str
    approved: bool
    consumed: bool
    expires_epoch: int = Field(ge=1)

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(x) for x in (self.tenant_id,self.subject_id,self.operation_ref)) or not all(_SHA.fullmatch(x) for x in (self.resource_sha256,self.arguments_sha256)):
            raise ValueError('invalid approval')
        return self

class PolicyRuntime(Protocol):
    def actor(self) -> VerifiedActor: ...
    def resource(self, tenant_id: str, target_id: str) -> ApprovedResource: ...
    def approval(self, tenant_id: str, operation_ref: str) -> ApprovalRecord | None: ...
    def policy_engine_mode(self) -> str: ...
    def policy_service_healthy(self) -> bool: ...

def resource_digest(intent: ToolIntent) -> str:
    return hashlib.sha256(json.dumps({'target':intent.target_id,'owner':intent.owner,'repo':intent.repo,'path':intent.path,'ref':intent.ref},sort_keys=True,separators=(',',':')).encode()).hexdigest()

class PolicyPreflight(Strict):
    mode: str = 'OFFLINE_REVIEW_ONLY'
    action: Action
    operation_digest: str
    policy_revision: int
    catalog_revision: int
    requires_human_approval: bool
    actual_cedar_checked: bool = False
    live_gateway_enforced: bool = False
    approval_atomically_consumed: bool = False
    execution_permitted_by_this_plan: bool = False

def evaluate_policy(intent:ToolIntent, source:PolicyRuntime, *, now_epoch:int) -> PolicyPreflight:
    """Fail-closed offline reference intersection, never an execution permit."""
    try:
        if set(vars(intent)) != set(ToolIntent.model_fields): raise PolicyDenied()
        intent=ToolIntent.model_validate(vars(intent))
        if now_epoch<1 or source.policy_engine_mode()!='ENFORCE' or not source.policy_service_healthy():
            raise PolicyDenied()
        raw_actor=source.actor()
        if set(vars(raw_actor)) != set(VerifiedActor.model_fields): raise PolicyDenied()
        actor=VerifiedActor.model_validate(vars(raw_actor))
        if not actor.current or actor.revoked or actor.observed_epoch>now_epoch or now_epoch-actor.observed_epoch>30:
            raise PolicyDenied()
        raw_grant=source.resource(actor.tenant_id,intent.target_id)
        if set(vars(raw_grant)) != set(ApprovedResource.model_fields): raise PolicyDenied()
        grant=ApprovedResource.model_validate(vars(raw_grant))
        if not grant.active or now_epoch>=grant.expires_epoch or grant.tenant_id!=actor.tenant_id or grant.target_id!=intent.target_id:
            raise PolicyDenied()
        if (grant.owner,grant.repo,grant.path,grant.ref)!=(intent.owner,intent.repo,intent.path,intent.ref):
            raise PolicyDenied()
        if intent.action not in grant.tools:
            raise PolicyDenied()
        # Multiple verified roles grant union of permitted actions, but never bypass
        # the mandatory separate resource and privileged approval requirements.
        if not any(intent.action in ROLE_ACTIONS[r] for r in actor.roles):
            raise PolicyDenied()
        privileged=intent.action in PRIVILEGED
        if privileged:
            record=source.approval(actor.tenant_id,intent.operation_ref)
            if record is None: raise PolicyDenied()
            if set(vars(record)) != set(ApprovalRecord.model_fields): raise PolicyDenied()
            record=ApprovalRecord.model_validate(vars(record))
            if not (record.approved and not record.consumed and now_epoch<record.expires_epoch and
                record.tenant_id==actor.tenant_id and record.subject_id==actor.subject_id and
                record.operation_ref==intent.operation_ref and record.action==intent.action and
                record.resource_sha256==resource_digest(intent) and record.arguments_sha256==intent.arguments_sha256):
                raise PolicyDenied()
        # A read-only plan is intentionally NOT a runtime permit.
        return PolicyPreflight(action=intent.action,operation_digest=hashlib.sha256(intent.operation_ref.encode()).hexdigest(),
            policy_revision=grant.policy_revision,catalog_revision=grant.catalog_revision,requires_human_approval=privileged)
    except (PolicyDenied,ValueError,TypeError,KeyError,AttributeError,RuntimeError,TimeoutError,ConnectionError):
        raise PolicyDenied() from None
