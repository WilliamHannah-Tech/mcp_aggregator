"""CAMCP-71: review-only checkpoint contracts and injectable storage adapters.

Do NOT wire fake protected evidence into production. The S3/Dynamo methods only
execute against callers' injected clients; no client is ever created here.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol, Any
from pydantic import BaseModel, ConfigDict, Field, model_validator

OPAQUE=re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,63}$')
SHA=re.compile(r'^[a-f0-9]{64}$')
BUCKET=re.compile(r'^[a-z0-9][a-z0-9.-]{2,62}$')
OBJECT_KEY=re.compile(r'^camcp/[A-Za-z][A-Za-z0-9_-]{2,63}/v[1-9][0-9]{0,8}/[a-f0-9]{64}\.json$')
REGION=re.compile(r'^[a-z]{2}-[a-z-]+-[1-9]$')
KMS=re.compile(r'^arn:aws:kms:([a-z0-9-]+):(\d{12}):key/[0-9a-f-]{36}$')
SENSITIVE=re.compile(r'(?i)(access[_-]?token|refresh[_-]?token|task[_-]?token|client[_-]?secret|authorization|password|private[_-]?key|api[_-]?key|bearer|credential|secret)')

class CheckpointDenied(PermissionError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class CheckpointIntent(Strict):
    """Exactly the untrusted reference-only fields permitted in Step Functions."""
    operation_ref: str
    checkpoint_ref: str
    expected_version: int=Field(ge=0,le=100000000)
    proposed_version: int=Field(ge=1,le=100000001)
    payload_sha256: str
    @model_validator(mode='after')
    def valid(self):
        if not OPAQUE.fullmatch(self.operation_ref) or not OPAQUE.fullmatch(self.checkpoint_ref): raise ValueError('Bad ref')
        if not SHA.fullmatch(self.payload_sha256) or self.proposed_version!=self.expected_version+1: raise ValueError('Bad revision')
        return self

class ProtectedCheckpoint(Strict):
    """Must come from independently authenticated, IAM-isolated sources."""
    operation_ref: str
    checkpoint_ref: str
    tenant_id: str
    subject_id: str
    account_id: str
    region: str
    bucket: str
    object_key: str
    kms_key_arn: str
    payload_sha256: str
    expected_version: int=Field(ge=0)
    proposed_version: int=Field(ge=1)
    stored_version: int=Field(ge=0)
    policy_revision: int=Field(ge=1)
    catalog_sha256: str
    workflow_revision: int=Field(ge=1)
    ttl_epoch: int=Field(gt=0)
    observed_epoch: int=Field(gt=0)
    registry_active: bool
    user_current: bool
    cedar_enforce: bool
    repository_authorized: bool
    consent_current: bool
    broker_healthy: bool
    s3_write_authorized: bool
    ddb_write_authorized: bool
    bucket_versioning_enabled: bool
    bucket_public_access_blocked: bool
    bucket_tls_enforced: bool
    emergency_revoked: bool
    status: Literal['ACTIVE','REVOKED','COMPLETED']
    @model_validator(mode='after')
    def valid(self):
        if any(not OPAQUE.fullmatch(x) for x in (self.operation_ref,self.checkpoint_ref,self.tenant_id,self.subject_id)):
            raise ValueError('Bad identifier')
        if not re.fullmatch(r'\d{12}',self.account_id) or not REGION.fullmatch(self.region) or not BUCKET.fullmatch(self.bucket):
            raise ValueError('Bad account or bucket')
        kms=KMS.fullmatch(self.kms_key_arn)
        if not kms or kms.group(1)!=self.region or kms.group(2)!=self.account_id:
            raise ValueError('KMS binding mismatch')
        if not OBJECT_KEY.fullmatch(self.object_key) or self.object_key != f'camcp/{self.operation_ref}/v{self.proposed_version}/{self.payload_sha256}.json':
            raise ValueError('Object key binding mismatch')
        if not SHA.fullmatch(self.payload_sha256) or not SHA.fullmatch(self.catalog_sha256): raise ValueError('Bad digest')
        if self.proposed_version!=self.expected_version+1: raise ValueError('Bad revision')
        return self

class CheckpointReview(Strict):
    mode: Literal['OFFLINE_CHECKPOINT_REVIEW_ONLY']='OFFLINE_CHECKPOINT_REVIEW_ONLY'
    fingerprint: str
    execution_permitted: bool=False
    payload_written_live: bool=False
    dynamodb_updated_live: bool=False
    recovery_authorized_live: bool=False
    production_ready: bool=False

class ProtectedCheckpointSource(Protocol):
    def current(self, operation_ref: str) -> ProtectedCheckpoint: ...
    def reread(self, operation_ref: str) -> ProtectedCheckpoint: ...

def _checked(value:Any,cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields) or getattr(value,'__pydantic_extra__',None):
        raise CheckpointDenied('Access denied')
    try: return cls.model_validate(vars(value))
    except Exception as exc: raise CheckpointDenied('Access denied') from exc

def _valid(s:ProtectedCheckpoint, i:CheckpointIntent, now:int):
    s=_checked(s,ProtectedCheckpoint)
    if (s.status!='ACTIVE' or s.operation_ref!=i.operation_ref or s.checkpoint_ref!=i.checkpoint_ref
        or s.payload_sha256!=i.payload_sha256 or s.expected_version!=i.expected_version
        or s.proposed_version!=i.proposed_version or s.stored_version!=i.expected_version
        or not all((s.registry_active,s.user_current,s.cedar_enforce,s.repository_authorized,
                    s.consent_current,s.broker_healthy,s.s3_write_authorized,s.ddb_write_authorized,
                    s.bucket_versioning_enabled,s.bucket_public_access_blocked,s.bucket_tls_enforced))
        or s.emergency_revoked or now>=s.ttl_epoch or s.observed_epoch>now or now-s.observed_epoch>5):
        raise CheckpointDenied('Access denied')
    return s

def review_checkpoint(intent:CheckpointIntent, source:ProtectedCheckpointSource,*,now_epoch:int)->CheckpointReview:
    """Never returns a permission to perform S3/DynamoDB or a workflow resume."""
    try:
        i=_checked(intent,CheckpointIntent)
        if type(now_epoch) is not int or now_epoch<=0: raise CheckpointDenied('Access denied')
        a=_valid(source.current(i.operation_ref),i,now_epoch)
        b=_valid(source.reread(i.operation_ref),i,now_epoch)
        if a.model_dump(exclude={'observed_epoch'})!=b.model_dump(exclude={'observed_epoch'}):
            raise CheckpointDenied('Access denied')
        fp=hashlib.sha256(json.dumps({'operation':i.operation_ref,'version':i.proposed_version,
            'digest':i.payload_sha256,'policy_revision':a.policy_revision,
            'catalog':a.catalog_sha256,'workflow_revision':a.workflow_revision},sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return CheckpointReview(fingerprint=fp)
    except CheckpointDenied: raise
    except Exception as exc: raise CheckpointDenied('Access denied') from exc


def validate_referenced_payload(payload:bytes, *,expected_sha256:str, max_bytes:int=32768)->dict:
    """Payload is intentionally a tiny JSON metadata record, never OAuth/PII data."""
    try:
        if type(payload) is not bytes or not 0<len(payload)<=max_bytes or not SHA.fullmatch(expected_sha256):
            raise ValueError('Invalid payload size')
        if hashlib.sha256(payload).hexdigest()!=expected_sha256: raise ValueError('Digest mismatch')
        obj=json.loads(payload)
        if type(obj) is not dict or set(obj)!={'operation_ref','checkpoint_ref','state','sequence'}: raise ValueError('Unexpected keys')
        if any(type(obj[k]) is not str or not OPAQUE.fullmatch(obj[k]) for k in ('operation_ref','checkpoint_ref')): raise ValueError('Invalid ids')
        if type(obj['state']) is not str or obj['state'] not in ('PENDING','WAITING_APPROVAL','AUTHORIZED','CHECKPOINTED'): raise ValueError('Bad state')
        if type(obj['sequence']) is not int or not 0<=obj['sequence']<=100000000: raise ValueError('Bad sequence')
        if SENSITIVE.search(payload.decode('utf-8')): raise ValueError('Credential-like field')
        return obj
    except Exception as exc:
        raise CheckpointDenied('Access denied') from exc


class InjectedCheckpointStorage:
    """Unprivileged reference adapter for mocks; requires real runtime IAM guards.

    Write S3 immutable object FIRST, then DynamoDB version CAS. An orphaned S3
    object can remain if DynamoDB CAS fails; garbage-collect only after audit.
    No retry on ambiguous writes. No AWS session constructed by this class.
    """
    def __init__(self, s3_client, dynamodb_table):
        self.s3=s3_client
        self.table=dynamodb_table

    def put_then_advance(self, *,evidence:ProtectedCheckpoint,payload:bytes, now_epoch:int)->dict:
        """Mock/adapter contract only; caller MUST do live trusted auth at dispatch."""
        p=_checked(evidence,ProtectedCheckpoint)
        i=CheckpointIntent(operation_ref=p.operation_ref, checkpoint_ref=p.checkpoint_ref,
            expected_version=p.expected_version, proposed_version=p.proposed_version,
            payload_sha256=p.payload_sha256)
        _valid(p,i,now_epoch)
        meta=validate_referenced_payload(payload,expected_sha256=p.payload_sha256)
        if meta['operation_ref']!=p.operation_ref or meta['checkpoint_ref']!=p.checkpoint_ref or meta['sequence']!=p.proposed_version:
            raise CheckpointDenied('Access denied')
        # Must be invoked ONLY after an actual trusted authorization adapter.
        try:
            self.s3.put_object(Bucket=p.bucket,Key=p.object_key,Body=payload,
                ServerSideEncryption='aws:kms',SSEKMSKeyId=p.kms_key_arn,
                ContentType='application/json',IfNoneMatch='*')
            self.table.update_item(Key={'operation_ref':p.operation_ref},
                UpdateExpression='SET #v = :next_v, #k = :key, #d = :digest, #ttl = :ttl, #status = :active',
                ConditionExpression='#v = :expected_v AND #ttl > :now AND #status = :active AND #rev = :rev AND #tenant = :tenant AND #subject = :subject',
                ExpressionAttributeNames={'#v':'version','#k':'object_key','#d':'payload_sha256',
                    '#ttl':'ttl_epoch','#status':'status','#rev':'policy_revision','#tenant':'tenant_id','#subject':'subject_id'},
                ExpressionAttributeValues={':next_v':p.proposed_version,':key':p.object_key,
                    ':digest':p.payload_sha256,':ttl':p.ttl_epoch,':now':now_epoch,
                    ':expected_v':p.expected_version,':active':'ACTIVE',':rev':p.policy_revision,
                    ':tenant':p.tenant_id,':subject':p.subject_id})
            return {'mode':'INJECTED_STORAGE_ADAPTER','conditional_version_advance_requested':True,
                    'execution_permitted_by_review':False,'github_invoked':False}
        except Exception as exc:
            raise CheckpointDenied('Access denied; outcome may be ambiguous, reconcile before retry') from exc


def recovery_reference(record:dict, *,now_epoch:int, expected_operation:str, expected_tenant:str, expected_subject:str)->dict:
    """Validate a *strongly-consistent* DynamoDB record supplied by real adapter.

    Does not fetch S3 payload or grant resume; live runtime must reauthorize and
    verify S3 version/digest/KMS/storage provenance before resuming.
    """
    try:
        if type(record) is not dict or set(record)!={'operation_ref','tenant_id','subject_id','version','object_key','payload_sha256','ttl_epoch','status','policy_revision'}:
            raise ValueError('Invalid record')
        if type(now_epoch) is not int or now_epoch<=0 or record['status']!='ACTIVE' or now_epoch>=record['ttl_epoch']:
            raise ValueError('Expired/revoked')
        if record['operation_ref']!=expected_operation or record['tenant_id']!=expected_tenant or record['subject_id']!=expected_subject:
            raise ValueError('Identity mismatch')
        if type(record['version']) is not int or record['version']<1 or type(record['policy_revision']) is not int or record['policy_revision']<1:
            raise ValueError('Bad version')
        if not SHA.fullmatch(record['payload_sha256']) or record['object_key']!=f"camcp/{expected_operation}/v{record['version']}/{record['payload_sha256']}.json":
            raise ValueError('Wrong key')
        for val in (expected_operation,expected_tenant,expected_subject):
            if type(val) is not str or not OPAQUE.fullmatch(val): raise ValueError('Wrong identity')
        return {'mode':'RECOVERY_REFERENCE_REVIEW_ONLY','version':record['version'],
                'fingerprint':hashlib.sha256((record['object_key']+record['payload_sha256']).encode()).hexdigest(),
                'resume_permitted':False,'s3_object_verified_live':False,'authorization_refreshed_live':False}
    except Exception as exc: raise CheckpointDenied('Access denied') from exc


def lambda_handler(_event, _context=None):
    """Fail-closed placeholder: cannot claim checkpoint storage is durable."""
    return {'decision':'DENIED','mode':'OFFLINE_CHECKPOINT_REVIEW_ONLY'}
