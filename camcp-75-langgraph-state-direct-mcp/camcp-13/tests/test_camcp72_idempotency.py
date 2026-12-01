"""CAMCP-72 tests only: no AWS/GitHub or real identities."""
import unittest
from unittest.mock import Mock
from pydantic import ValidationError
from workflows.github_idempotency import *

NOW=1900001000
H='a'*64
CONTENT='b'*64
BLOB='c'*40
BRANCH='d'*40

def intent(**changes):
    d=dict(operation_ref='Operation_123',args_sha256=H,expected_ledger_version=1)
    d.update(changes)
    return WriteIntent(**d)

def protected(**changes):
    d=dict(operation_ref='Operation_123',args_sha256=H,tenant_id='Tenant_123',subject_id='User_123',
        target_name='GitHubWrite',owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',
        ref='refs/heads/main',tool='create_or_update_file',expected_blob_sha=BLOB,
        expected_branch_sha=BRANCH,intended_content_sha256=CONTENT,unique_operation_marker='CamcpWrite_123',
        ledger_version=1,policy_revision=2,approval_revision=3,observed_epoch=NOW-1,
        expires_epoch=NOW+300,status='NEW',actor_current=True,cedar_enforce=True,cedar_permit_current=True,
        repo_grant_current=True,human_approval_current=True,approval_claimed_once=True,
        github_user_consent_current=True,user_bound_credential_available=True,registry_current=True,
        emergency_revoked=False,readonly_target=False,verified_write_target=True)
    d.update(changes)
    return TrustedWrite(**d)

def remote(**changes):
    d=dict(operation_ref='Operation_123',owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',
        ref='refs/heads/main',observed_commit_sha=BLOB,observed_content_sha256=CONTENT,
        verified_commit_marker='CamcpWrite_123',permission_verified=True,branch_lineage_verified=True,
        commit_provenance_verified=True,observed_epoch=NOW-1)
    d.update(changes)
    return RemoteObservation(**d)

class Source:
    def __init__(self,first=None,second=None):
        self.first=first if first is not None else protected()
        self.second=second if second is not None else self.first
    def current(self,ref): return self.first
    def reread(self,ref): return self.second

class TestIdempotency(unittest.TestCase):
    def assertDenied(self, fn):
        with self.assertRaises(WriteDenied) as caught: fn()
        self.assertEqual(str(caught.exception),'Access denied')

    def test_first_attempt_only_review(self):
        r=review_write(intent(),Source(),now_epoch=NOW)
        self.assertEqual(r.disposition,'FIRST_ATTEMPT_REVIEW')
        self.assertFalse(r.github_write_permitted)
        self.assertFalse(r.github_write_called)
    def test_reserved_never_retry(self):
        self.assertEqual(review_write(intent(),Source(protected(status='RESERVED')),now_epoch=NOW).disposition,'HOLD_UNKNOWN')
    def test_in_flight_never_retry(self):
        self.assertEqual(review_write(intent(),Source(protected(status='IN_FLIGHT')),now_epoch=NOW).disposition,'HOLD_UNKNOWN')
    def test_unknown_never_retry(self):
        self.assertEqual(review_write(intent(),Source(protected(status='UNKNOWN_OUTCOME')),now_epoch=NOW).disposition,'HOLD_UNKNOWN')
    def test_confirmed_no_new_write(self):
        self.assertEqual(review_write(intent(),Source(protected(status='CONFIRMED')),now_epoch=NOW).disposition,'ALREADY_CONFIRMED')
    def test_cancelled_denied(self): self.assertDenied(lambda: review_write(intent(),Source(protected(status='CANCELLED')),now_epoch=NOW))
    def test_args_mismatch(self): self.assertDenied(lambda: review_write(intent(args_sha256='f'*64),Source(),now_epoch=NOW))
    def test_version_mismatch(self): self.assertDenied(lambda: review_write(intent(expected_ledger_version=0),Source(),now_epoch=NOW))
    def test_role_revoked(self): self.assertDenied(lambda: review_write(intent(),Source(protected(actor_current=False)),now_epoch=NOW))
    def test_cedar_missing(self): self.assertDenied(lambda: review_write(intent(),Source(protected(cedar_enforce=False)),now_epoch=NOW))
    def test_cedar_deny(self): self.assertDenied(lambda: review_write(intent(),Source(protected(cedar_permit_current=False)),now_epoch=NOW))
    def test_repo_denied(self): self.assertDenied(lambda: review_write(intent(),Source(protected(repo_grant_current=False)),now_epoch=NOW))
    def test_approval_revoked(self): self.assertDenied(lambda: review_write(intent(),Source(protected(human_approval_current=False)),now_epoch=NOW))
    def test_approval_not_claimed(self): self.assertDenied(lambda: review_write(intent(),Source(protected(approval_claimed_once=False)),now_epoch=NOW))
    def test_consent_revoked(self): self.assertDenied(lambda: review_write(intent(),Source(protected(github_user_consent_current=False)),now_epoch=NOW))
    def test_broker_down(self): self.assertDenied(lambda: review_write(intent(),Source(protected(user_bound_credential_available=False)),now_epoch=NOW))
    def test_registry_outage(self): self.assertDenied(lambda: review_write(intent(),Source(protected(registry_current=False)),now_epoch=NOW))
    def test_emergency_revoked(self): self.assertDenied(lambda: review_write(intent(),Source(protected(emergency_revoked=True)),now_epoch=NOW))
    def test_readonly_target(self): self.assertDenied(lambda: review_write(intent(),Source(protected(readonly_target=True)),now_epoch=NOW))
    def test_unverified_write_target(self): self.assertDenied(lambda: review_write(intent(),Source(protected(verified_write_target=False)),now_epoch=NOW))
    def test_expired(self): self.assertDenied(lambda: review_write(intent(),Source(protected(expires_epoch=NOW)),now_epoch=NOW))
    def test_stale_source(self): self.assertDenied(lambda: review_write(intent(),Source(protected(observed_epoch=NOW-9)),now_epoch=NOW))
    def test_snapshot_modified_after_read(self):
        self.assertDenied(lambda: review_write(intent(),Source(protected(),protected(subject_id='User_456')),now_epoch=NOW))
    def test_source_outage_sanitized(self):
        class Broken(Source):
            def current(self,ref): raise RuntimeError('Bearer leaked_secret')
        self.assertDenied(lambda: review_write(intent(),Broken(),now_epoch=NOW))
    def test_extra_identity_in_intent(self):
        self.assertDenied(lambda: review_write(intent().model_copy(update={'is_admin':True}),Source(),now_epoch=NOW))
    def test_extra_claim_in_protected(self):
        self.assertDenied(lambda: review_write(intent(),Source(protected().model_copy(update={'admin_override':True})),now_epoch=NOW))
    def test_invalid_path(self):
        with self.assertRaises(ValidationError): protected(path='../escape')
    def test_encoded_path(self):
        with self.assertRaises(ValidationError): protected(path='file%2Fpath')
    def test_invalid_branch(self):
        with self.assertRaises(ValidationError): protected(ref='refs/heads/../main')
    def test_reconcile_exact_commit_proof(self):
        r=reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(),now_epoch=NOW)
        self.assertEqual(r.disposition,'ALREADY_CONFIRMED')
        self.assertFalse(r.github_effect_verified_live)
    def test_reconcile_same_content_not_proof(self):
        self.assertEqual(reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(verified_commit_marker=None),now_epoch=NOW).disposition,'MANUAL_REVIEW')
    def test_reconcile_untrusted_provenance(self):
        self.assertEqual(reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(commit_provenance_verified=False),now_epoch=NOW).disposition,'MANUAL_REVIEW')
    def test_reconcile_wrong_commit_content(self):
        self.assertEqual(reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(observed_content_sha256='f'*64),now_epoch=NOW).disposition,'MANUAL_REVIEW')
    def test_reconcile_wrong_path_denied(self):
        self.assertDenied(lambda: reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(path='another.md'),now_epoch=NOW))
    def test_reconcile_wrong_owner_denied(self):
        self.assertDenied(lambda: reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(owner='Attacker'),now_epoch=NOW))
    def test_reconcile_requires_unknown_state(self):
        self.assertDenied(lambda: reconcile_unknown(protected(),remote(),now_epoch=NOW))
    def test_reconcile_revoked_user_denied(self):
        self.assertDenied(lambda: reconcile_unknown(protected(status='UNKNOWN_OUTCOME',actor_current=False),remote(),now_epoch=NOW))
    def test_reconcile_stale_observation_denied_by_no_proof(self):
        self.assertDenied(lambda: reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(observed_epoch=NOW-20),now_epoch=NOW))
    def test_reconcile_extra_model_fields(self):
        self.assertDenied(lambda: reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote().model_copy(update={'verified':True}),now_epoch=NOW))
    def test_atomic_mock_claim_shape(self):
        table=Mock()
        result=InjectedLedger(table).claim_new(protected(),now_epoch=NOW)
        self.assertTrue(result['claimed_in_injected_table'])
        self.assertFalse(result['github_write_called'])
        args=table.update_item.call_args.kwargs
        self.assertIn('attribute_not_exists(claimed_epoch)',args['ConditionExpression'])
        self.assertEqual(args['ExpressionAttributeValues'][':expected'],1)
    def test_atomic_mock_claim_conflict(self):
        table=Mock()
        table.update_item.side_effect=RuntimeError('ConditionalCheckFailedException credentials')
        self.assertDenied(lambda: InjectedLedger(table).claim_new(protected(),now_epoch=NOW))
    def test_atomic_no_claim_for_unknown(self):
        self.assertDenied(lambda: InjectedLedger(Mock()).claim_new(protected(status='UNKNOWN_OUTCOME'),now_epoch=NOW))
    def test_lambda_always_denied(self):
        self.assertEqual(lambda_handler({'approve':True,'role':'Admin','token':'SHOULD_NOT_LOG'},None)['decision'],'DENIED')
    def test_review_no_pii_leak(self):
        self.assertNotIn('Tenant_123',str(review_write(intent(),Source(),now_epoch=NOW).model_dump()))
    def test_bad_untrusted_extra_field(self):
        with self.assertRaises(ValidationError): WriteIntent(operation_ref='Operation_123',args_sha256=H,expected_ledger_version=1,role='Admin')
    def test_wrong_digest_format(self):
        with self.assertRaises(ValidationError): intent(args_sha256='abcd')

if __name__=='__main__': unittest.main()
