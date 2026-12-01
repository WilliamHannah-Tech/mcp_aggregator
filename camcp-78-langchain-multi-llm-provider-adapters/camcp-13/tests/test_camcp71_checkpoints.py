import copy
import hashlib
import json
import unittest
from unittest.mock import Mock
from pydantic import ValidationError
from src.workflows.durable_checkpoint import (CheckpointIntent,ProtectedCheckpoint,CheckpointDenied,
    review_checkpoint, validate_referenced_payload, InjectedCheckpointStorage, recovery_reference,lambda_handler)

NOW=1900000100

def payload(state='CHECKPOINTED', sequence=1, **changes):
    v=dict(operation_ref='Operation_123',checkpoint_ref='Checkpoint_123',state=state,sequence=sequence)
    v.update(changes)
    return json.dumps(v,sort_keys=True,separators=(',',':')).encode()

def intent():
    b=payload()
    return CheckpointIntent(operation_ref='Operation_123', checkpoint_ref='Checkpoint_123',
                            expected_version=0,proposed_version=1,payload_sha256=hashlib.sha256(b).hexdigest())

def record():
    i=intent()
    return ProtectedCheckpoint(operation_ref=i.operation_ref,checkpoint_ref=i.checkpoint_ref,
        tenant_id='Tenant_123',subject_id='Subject_123',account_id='123456789012',region='us-east-1',
        bucket='camcp-checkpoints-dev',object_key=f'camcp/{i.operation_ref}/v1/{i.payload_sha256}.json',
        kms_key_arn='arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111',
        payload_sha256=i.payload_sha256,expected_version=0,proposed_version=1,stored_version=0,
        policy_revision=2,catalog_sha256='b'*64,workflow_revision=2,ttl_epoch=NOW+3600,
        observed_epoch=NOW,registry_active=True,user_current=True,cedar_enforce=True,
        repository_authorized=True,consent_current=True,broker_healthy=True,
        s3_write_authorized=True,ddb_write_authorized=True,bucket_versioning_enabled=True,
        bucket_public_access_blocked=True,bucket_tls_enforced=True,emergency_revoked=False,status='ACTIVE')

class Source:
    def __init__(self,a=None,b=None,fail=False): self.a=a or record();self.b=b or self.a;self.fail=fail
    def current(self,ref):
        if self.fail: raise RuntimeError('secret access_token')
        return self.a
    def reread(self,ref):return self.b

class TestCheckpoint(unittest.TestCase):
    def check_deny(self,**changes):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent(),Source(record().model_copy(update=changes)),now_epoch=NOW)
    def test_good_review(self):
        d=review_checkpoint(intent(),Source(),now_epoch=NOW)
        self.assertEqual(d.mode,'OFFLINE_CHECKPOINT_REVIEW_ONLY');self.assertFalse(d.execution_permitted)
    def test_good_fingerprint(self): self.assertEqual(len(review_checkpoint(intent(),Source(),now_epoch=NOW).fingerprint),64)
    def test_no_live_storage(self): self.assertFalse(review_checkpoint(intent(),Source(),now_epoch=NOW).payload_written_live)
    def test_no_live_dynamodb(self): self.assertFalse(review_checkpoint(intent(),Source(),now_epoch=NOW).dynamodb_updated_live)
    def test_no_live_recovery(self): self.assertFalse(review_checkpoint(intent(),Source(),now_epoch=NOW).recovery_authorized_live)
    def test_bad_operation(self): self.check_deny(operation_ref='Other_123')
    def test_bad_checkpoint(self): self.check_deny(checkpoint_ref='Other_123')
    def test_bad_digest(self): self.check_deny(payload_sha256='c'*64)
    def test_bad_expected_version(self): self.check_deny(expected_version=1)
    def test_bad_proposed_version(self): self.check_deny(proposed_version=2)
    def test_bad_stored_version(self): self.check_deny(stored_version=1)
    def test_registry_inactive(self): self.check_deny(registry_active=False)
    def test_user_revoked(self): self.check_deny(user_current=False)
    def test_cedar_log_only(self): self.check_deny(cedar_enforce=False)
    def test_repo_revoked(self): self.check_deny(repository_authorized=False)
    def test_consent_revoked(self): self.check_deny(consent_current=False)
    def test_broker_outage(self): self.check_deny(broker_healthy=False)
    def test_s3_not_authorized(self): self.check_deny(s3_write_authorized=False)
    def test_ddb_not_authorized(self): self.check_deny(ddb_write_authorized=False)
    def test_bucket_unversioned(self): self.check_deny(bucket_versioning_enabled=False)
    def test_bucket_public(self): self.check_deny(bucket_public_access_blocked=False)
    def test_tls_disabled(self): self.check_deny(bucket_tls_enforced=False)
    def test_emergency_revoke(self): self.check_deny(emergency_revoked=True)
    def test_status_revoked(self): self.check_deny(status='REVOKED')
    def test_status_completed(self): self.check_deny(status='COMPLETED')
    def test_ttl_expiry(self): self.check_deny(ttl_epoch=NOW)
    def test_stale_observation(self): self.check_deny(observed_epoch=NOW-6)
    def test_future_observation(self): self.check_deny(observed_epoch=NOW+1)
    def test_mid_read_policy_change(self):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent(),Source(b=record().model_copy(update={'policy_revision':3})),now_epoch=NOW)
    def test_mid_read_tenant_change(self):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent(),Source(b=record().model_copy(update={'tenant_id':'Tenant_999'})),now_epoch=NOW)
    def test_mid_read_revoke(self):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent(),Source(b=record().model_copy(update={'user_current':False})),now_epoch=NOW)
    def test_hidden_forged_intent(self):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent().model_copy(update={'admin':True}),Source(),now_epoch=NOW)
    def test_hidden_forged_source(self):
        with self.assertRaises(CheckpointDenied):review_checkpoint(intent(),Source(record().model_copy(update={'approval':True})),now_epoch=NOW)
    def test_bad_intent_version(self):
        with self.assertRaises(ValidationError):CheckpointIntent(**(intent().model_dump()|{'proposed_version':3}))
    def test_public_extra_role(self):
        with self.assertRaises(ValidationError):CheckpointIntent(**(intent().model_dump()|{'role':'Admin'}))
    def test_source_outage_redaction(self):
        with self.assertRaisesRegex(CheckpointDenied,'^Access denied$'):review_checkpoint(intent(),Source(fail=True),now_epoch=NOW)
    def test_invalid_kms_region(self):
        with self.assertRaises(ValidationError):ProtectedCheckpoint(**(record().model_dump()|{'kms_key_arn':'arn:aws:kms:us-west-2:123456789012:key/11111111-1111-1111-1111-111111111111'}))
    def test_invalid_object_key(self):
        with self.assertRaises(ValidationError):ProtectedCheckpoint(**(record().model_dump()|{'object_key':'../escape'}))
    def test_payload_good(self): self.assertEqual(validate_referenced_payload(payload(),expected_sha256=intent().payload_sha256)['sequence'],1)
    def test_payload_mismatch(self):
        with self.assertRaises(CheckpointDenied):validate_referenced_payload(payload(),expected_sha256='c'*64)
    def test_payload_has_secret(self):
        b=payload(**{'access_token':'abc'});
        with self.assertRaises(CheckpointDenied):validate_referenced_payload(b,expected_sha256=hashlib.sha256(b).hexdigest())
    def test_payload_oversized(self):
        with self.assertRaises(CheckpointDenied):validate_referenced_payload(b'x'*33000,expected_sha256='a'*64)
    def test_payload_sequence_wrong_type(self):
        b=payload(sequence=True)
        with self.assertRaises(CheckpointDenied):validate_referenced_payload(b,expected_sha256=hashlib.sha256(b).hexdigest())
    def test_adapter_calls_conditional_apis(self):
        s,t=Mock(),Mock();a=InjectedCheckpointStorage(s,t)
        out=a.put_then_advance(evidence=record(),payload=payload(),now_epoch=NOW)
        self.assertFalse(out['github_invoked']);self.assertEqual(s.put_object.call_args.kwargs['IfNoneMatch'],'*')
        self.assertEqual(s.put_object.call_args.kwargs['ServerSideEncryption'],'aws:kms')
        self.assertIn('#v = :expected_v',t.update_item.call_args.kwargs['ConditionExpression'])
        self.assertIn('#ttl > :now',t.update_item.call_args.kwargs['ConditionExpression'])
    def test_adapter_s3_failure_no_pointer_advance(self):
        s,t=Mock(),Mock();s.put_object.side_effect=RuntimeError('access_token leaked')
        with self.assertRaisesRegex(CheckpointDenied,'^Access denied; outcome may be ambiguous, reconcile before retry$'):
            InjectedCheckpointStorage(s,t).put_then_advance(evidence=record(),payload=payload(),now_epoch=NOW)
        t.update_item.assert_not_called()
    def test_adapter_ddb_failure_orphan_s3(self):
        s,t=Mock(),Mock();t.update_item.side_effect=RuntimeError('conflict')
        with self.assertRaises(CheckpointDenied):InjectedCheckpointStorage(s,t).put_then_advance(evidence=record(),payload=payload(),now_epoch=NOW)
        s.put_object.assert_called_once()
    def test_adapter_reject_payload_cross_operation(self):
        b=payload(operation_ref='Operation_999'); p=record().model_copy(update={'payload_sha256':hashlib.sha256(b).hexdigest(),'object_key':f'camcp/Operation_123/v1/{hashlib.sha256(b).hexdigest()}.json'})
        with self.assertRaises(CheckpointDenied):InjectedCheckpointStorage(Mock(),Mock()).put_then_advance(evidence=p,payload=b,now_epoch=NOW)
    def test_adapter_reject_expiry(self):
        with self.assertRaises(CheckpointDenied):InjectedCheckpointStorage(Mock(),Mock()).put_then_advance(evidence=record(),payload=payload(),now_epoch=NOW+3600)
    def test_recovery_valid_but_not_permitted(self):
        p=record();r=dict(operation_ref=p.operation_ref,tenant_id=p.tenant_id,subject_id=p.subject_id,version=1,
            object_key=p.object_key,payload_sha256=p.payload_sha256,ttl_epoch=p.ttl_epoch,status='ACTIVE',policy_revision=p.policy_revision)
        o=recovery_reference(r,now_epoch=NOW,expected_operation=p.operation_ref,expected_tenant=p.tenant_id,expected_subject=p.subject_id)
        self.assertFalse(o['resume_permitted']);self.assertFalse(o['s3_object_verified_live'])
    def test_recovery_expired(self):
        p=record();r=dict(operation_ref=p.operation_ref,tenant_id=p.tenant_id,subject_id=p.subject_id,version=1,
            object_key=p.object_key,payload_sha256=p.payload_sha256,ttl_epoch=NOW,status='ACTIVE',policy_revision=2)
        with self.assertRaises(CheckpointDenied):recovery_reference(r,now_epoch=NOW,expected_operation=p.operation_ref,expected_tenant=p.tenant_id,expected_subject=p.subject_id)
    def test_recovery_revoked(self):
        p=record();r=dict(operation_ref=p.operation_ref,tenant_id=p.tenant_id,subject_id=p.subject_id,version=1,
            object_key=p.object_key,payload_sha256=p.payload_sha256,ttl_epoch=p.ttl_epoch,status='REVOKED',policy_revision=2)
        with self.assertRaises(CheckpointDenied):recovery_reference(r,now_epoch=NOW,expected_operation=p.operation_ref,expected_tenant=p.tenant_id,expected_subject=p.subject_id)
    def test_recovery_foreign_user(self):
        p=record();r=dict(operation_ref=p.operation_ref,tenant_id=p.tenant_id,subject_id=p.subject_id,version=1,
            object_key=p.object_key,payload_sha256=p.payload_sha256,ttl_epoch=p.ttl_epoch,status='ACTIVE',policy_revision=2)
        with self.assertRaises(CheckpointDenied):recovery_reference(r,now_epoch=NOW,expected_operation=p.operation_ref,expected_tenant=p.tenant_id,expected_subject='Subject_999')
    def test_lambda_never_succeeds(self): self.assertEqual(lambda_handler({'credentials':'bad'})['decision'],'DENIED')

if __name__=='__main__':unittest.main()
