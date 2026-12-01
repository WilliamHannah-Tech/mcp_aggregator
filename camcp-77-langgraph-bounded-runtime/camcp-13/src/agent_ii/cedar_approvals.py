"""CAMCP-62 offline reference: privileged approvals, atomic one-use claim.

Approval issuer, active user and protected storage MUST be authenticated by external
IAM/Entra/Cedar adapters. This code does not authorize real GitHub writes.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Protocol, Any
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .cedar_rbac import Action, PRIVILEGED, PolicyDenied, Role, ROLE_ACTIONS

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{2,95}$')
_HEX = re.compile(r'^[0-9a-f]{64}$')

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class PrivilegedIntent(Strict):
    """Untrusted request: only operation reference and the verified tool args digest."""
    operation_ref: str
    arguments_sha256: str
    @model_validator(mode='after')
    def check(self):
        if not _ID.fullmatch(self.operation_ref) or not _HEX.fullmatch(self.arguments_sha256):
            raise ValueError('invalid intent')
        return self

class VerifiedOperation(Strict):
    """Protected dispatcher projection of the ACTUAL tool operation, not user input."""
    tenant_id: str
    subject_id: str
    target_name: str
    action: Action
    owner: str
    repo: str
    path: str
    ref: str
    arguments_sha256: str
    operation_ref: str
    role: Role
    role_current: bool
    role_revoked: bool
    cedar_enforce: bool
    cedar_permitted: bool
    resource_permitted: bool
    catalog_revision: int = Field(ge=1)
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(s) for s in (self.tenant_id,self.subject_id,self.target_name,self.operation_ref)):
            raise ValueError('invalid verified identity')
        if not _HEX.fullmatch(self.arguments_sha256):raise ValueError('invalid digest')
        if not all(isinstance(s,str) and s and not any(x in s for x in ('\\','%','\x00','?','#','..')) for s in (self.owner,self.repo,self.path,self.ref)):
            raise ValueError('unsafe target arguments')
        return self

class Approval(Strict):
    """Current protected approval record. No bearer tokens or raw identities in reports."""
    tenant_id: str
    subject_id: str
    operation_ref: str
    target_name: str
    action: Action
    resource_sha256: str
    arguments_sha256: str
    catalog_revision: int = Field(ge=1)
    policy_revision: int = Field(ge=1)
    approved_by: str
    approval_ticket: str
    human_mfa_attested: bool
    expires_epoch: int = Field(ge=1)
    issued_epoch: int = Field(ge=1)
    revision: int = Field(ge=1)
    status: str
    nonce_sha256: str

    @model_validator(mode='after')
    def check(self):
        if not all(_ID.fullmatch(x) for x in (self.tenant_id,self.subject_id,self.operation_ref,self.target_name,self.approved_by,self.approval_ticket)):
            raise ValueError('bad approval identifiers')
        if not all(_HEX.fullmatch(x) for x in (self.resource_sha256,self.arguments_sha256,self.nonce_sha256)):
            raise ValueError('bad approval digest')
        if self.status not in ('APPROVED','CLAIMED','REVOKED') or self.issued_epoch>=self.expires_epoch:
            raise ValueError('bad approval state')
        return self

class ClaimReceipt(Strict):
    mode: str = 'CLAIMED_OFFLINE_REFERENCE'
    operation_sha256: str
    approval_revision: int
    claimed_once: bool = True
    actual_cedar_validated: bool = False
    github_request_performed: bool = False
    execution_authorized_by_receipt: bool = False

class ApprovalSource(Protocol):
    def current_operation(self, operation_ref: str) -> VerifiedOperation: ...
    def approval(self, tenant_id: str, operation_ref: str) -> Approval | None: ...
    def claim_once(self, approval: Approval, *, now_epoch: int) -> bool: ...
    def healthy(self) -> bool: ...

def _trusted(value: Any, cls: type[Strict]):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields):
        raise PolicyDenied()
    return cls.model_validate(vars(value))

def resource_sha256(operation: VerifiedOperation) -> str:
    return hashlib.sha256(json.dumps({'target':operation.target_name,'owner':operation.owner,'repo':operation.repo,
           'path':operation.path,'ref':operation.ref},sort_keys=True,separators=(',',':')).encode()).hexdigest()

def claim_privileged_approval(intent: PrivilegedIntent, source: ApprovalSource, *, now_epoch: int) -> ClaimReceipt:
    """One-way claim, no rollback/replay upon failed downstream operation."""
    try:
        intent=_trusted(intent,PrivilegedIntent)
        if type(now_epoch) is not int or now_epoch<1 or not source.healthy():raise PolicyDenied()
        op=_trusted(source.current_operation(intent.operation_ref),VerifiedOperation)
        if (op.operation_ref!=intent.operation_ref or op.arguments_sha256!=intent.arguments_sha256 or
            op.action not in PRIVILEGED or op.action not in ROLE_ACTIONS[op.role] or not op.role_current or
            op.role_revoked or not op.cedar_enforce or not op.cedar_permitted or not op.resource_permitted or
            op.observed_epoch>now_epoch or now_epoch-op.observed_epoch>30):raise PolicyDenied()
        approval=_trusted(source.approval(op.tenant_id,op.operation_ref),Approval)
        if (approval.status!='APPROVED' or not approval.human_mfa_attested or approval.approved_by==op.subject_id or
            approval.issued_epoch>now_epoch or now_epoch>=approval.expires_epoch or
            (approval.tenant_id,approval.subject_id,approval.operation_ref,approval.target_name,approval.action)!=
            (op.tenant_id,op.subject_id,op.operation_ref,op.target_name,op.action) or
            approval.resource_sha256!=resource_sha256(op) or approval.arguments_sha256!=op.arguments_sha256 or
            approval.catalog_revision!=op.catalog_revision or approval.policy_revision!=op.policy_revision):raise PolicyDenied()
        # Mandatory atomic CAS at storage boundary: inspect-only read is not enough.
        if source.claim_once(approval,now_epoch=now_epoch) is not True:raise PolicyDenied()
        return ClaimReceipt(operation_sha256=hashlib.sha256(op.operation_ref.encode()).hexdigest(),approval_revision=approval.revision)
    except Exception:
        raise PolicyDenied() from None

class DynamoApprovalClaims:
    """IAM-protected DynamoDB table adapter with strict exact-key operations.

    The Table MUST only be reachable by authorized isolated runtime role. Producer
    of Approval objects MUST be a separate MFA-protected reviewer workflow.
    """
    def __init__(self, table):self.table=table
    @staticmethod
    def key(tenant_id:str,operation_ref:str)->dict:
        if not _ID.fullmatch(tenant_id) or not _ID.fullmatch(operation_ref):raise PolicyDenied()
        return {'PK':f'TENANT#{tenant_id}','SK':f'APPROVAL#{operation_ref}'}
    def read(self,tenant_id:str,operation_ref:str)->Approval:
        try:
            result=self.table.get_item(Key=self.key(tenant_id,operation_ref),ConsistentRead=True)
            item=result['Item']
            if set(item)!=set(Approval.model_fields)|{'PK','SK'}:raise PolicyDenied()
            record=Approval.model_validate({k:(Action(item[k]) if k=='action' else item[k]) for k in Approval.model_fields})
            if record.tenant_id!=tenant_id or record.operation_ref!=operation_ref:raise PolicyDenied()
            return record
        except Exception:raise PolicyDenied() from None
    def claim_once(self,approval:Approval,*,now_epoch:int)->bool:
        """DynamoDB serializes competing conditional writes. No retry-on-failure."""
        try:
            a=_trusted(approval,Approval)
            if type(now_epoch) is not int or now_epoch<1:raise PolicyDenied()
            self.table.update_item(
                Key=self.key(a.tenant_id,a.operation_ref),
                UpdateExpression='SET #s = :claimed, claimed_epoch = :now',
                ConditionExpression=(
                    '#s = :approved AND revision = :rev AND expires_epoch > :now '
                    'AND issued_epoch <= :now AND tenant_id = :tenant AND subject_id = :subject '
                    'AND target_name = :target AND #action = :action '
                    'AND resource_sha256 = :resource AND arguments_sha256 = :args '
                    'AND nonce_sha256 = :nonce AND approved_by = :approver AND human_mfa_attested = :yes '
                    'AND catalog_revision = :cat AND policy_revision = :pol'),
                ExpressionAttributeNames={'#s':'status','#action':'action'},
                ExpressionAttributeValues={
                    ':claimed':'CLAIMED',':approved':'APPROVED',':now':now_epoch,':rev':a.revision,
                    ':tenant':a.tenant_id,':subject':a.subject_id,':target':a.target_name,
                    ':action':a.action.value,':resource':a.resource_sha256,':args':a.arguments_sha256,
                    ':nonce':a.nonce_sha256,':approver':a.approved_by,':yes':True,
                    ':cat':a.catalog_revision,':pol':a.policy_revision},
                ReturnValues='NONE')
            return True
        except Exception:raise PolicyDenied() from None
