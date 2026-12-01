"""CAMCP-69 offline approval callback security tests; no AWS calls."""
import unittest
from pydantic import ValidationError
from src.workflows.approval_callback import (DecisionIntent,ProtectedApproval,CallbackDenied,
    review_human_callback,DynamoCallbackClaims,callback_initializer_handler,reviewer_decision_handler)
NOW=1900000000

def intent(**kw):
    d=dict(approval_ref='Approval_123',decision='APPROVE');d.update(kw);return DecisionIntent(**d)
def approval(**kw):
    d=dict(approval_ref='Approval_123',operation_ref='Operation_123',operation_args_sha256='a'*64,
        tenant_id='Tenant_123',requester_subject='Subject_123',reviewer_subject='Reviewer_456',
        reviewer_tenant_id='Tenant_123',aws_account_id='123456789012',
        execution_arn='arn:aws:states:us-east-1:123456789012:execution:CAMCPDEV:Execution_123',
        task_generation=1,vault_secret_ref='Vault_123',status='PENDING',policy_revision=4,consent_revision=3,
        created_epoch=NOW-10,expires_epoch=NOW+100,observed_epoch=NOW,
        reviewer_authenticated=True,reviewer_current_role=True,reviewer_mfa_verified=True,
        independent_reviewer=True,requester_current=True,cedar_enforce=True,resource_grant_current=True,
        consent_current=True,emergency_revoked=False,services_healthy=True)
    d.update(kw);return ProtectedApproval(**d)
class Source:
    def __init__(self,before=None,after=None,claimed=False):
        self.before=before or approval();self.after=after;self.claimed=claimed;self.calls=0
    def current(self,ref):self.calls+=1;return self.before
    def claim_once(self,ref,generation,status,now):
        self.calls+=1
        if self.claimed:return False
        self.claimed=True;return True
    def after_claim(self,ref):
        self.calls+=1
        return self.after if self.after is not None else self.before.model_copy(update={'status':'CLAIMED'})
class Outage:
    def current(self,ref):raise RuntimeError('access_token: extremely secret')

class Tests(unittest.TestCase):
    def denied(self,**kw):
        with self.assertRaisesRegex(CallbackDenied,'^Access denied$'):
            review_human_callback(intent(),Source(before=approval(**kw)),now_epoch=NOW)
    def test_positive_review_never_aws(self):
        x=review_human_callback(intent(),Source(),now_epoch=NOW)
        self.assertEqual(x.decision,'REVIEW_ONLY')
        self.assertFalse(x.callback_authorized_to_execute or x.token_retrieved or x.send_task_success_called or x.production_ready)
    def test_rejection_is_not_approval(self):
        a=review_human_callback(intent(decision='REJECT'),Source(),now_epoch=NOW)
        b=review_human_callback(intent(),Source(),now_epoch=NOW)
        self.assertNotEqual(a.review_digest,b.review_digest)
        self.assertFalse(a.callback_authorized_to_execute)
    def test_hash_stable(self):
        self.assertEqual(review_human_callback(intent(),Source(),now_epoch=NOW).review_digest,
                         review_human_callback(intent(),Source(),now_epoch=NOW).review_digest)
    def test_replay(self):
        s=Source();review_human_callback(intent(),s,now_epoch=NOW)
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),s,now_epoch=NOW)
    def test_different_ref(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(approval_ref='Approval_456'),Source(),now_epoch=NOW)
    def test_expired(self):self.denied(expires_epoch=NOW)
    def test_future(self):self.denied(created_epoch=NOW+1,expires_epoch=NOW+100)
    def test_stale(self):self.denied(observed_epoch=NOW-6)
    def test_future_observation(self):self.denied(observed_epoch=NOW+1)
    def test_revoked(self):self.denied(status='REVOKED')
    def test_completed(self):self.denied(status='COMPLETED')
    def test_claimed(self):self.denied(status='CLAIMED')
    def test_identity_unverified(self):self.denied(reviewer_authenticated=False)
    def test_mfa_missing(self):self.denied(reviewer_mfa_verified=False)
    def test_reviewer_role_revoked(self):self.denied(reviewer_current_role=False)
    def test_same_reviewer_as_requester(self):self.denied(reviewer_subject='Subject_123')
    def test_unapproved_independence(self):self.denied(independent_reviewer=False)
    def test_cross_tenant_reviewer(self):self.denied(reviewer_tenant_id='Tenant_999')
    def test_requester_revoked(self):self.denied(requester_current=False)
    def test_cedar_log_only(self):self.denied(cedar_enforce=False)
    def test_resource_revoked(self):self.denied(resource_grant_current=False)
    def test_consent_revoked(self):self.denied(consent_current=False)
    def test_emergency_revoked(self):self.denied(emergency_revoked=True)
    def test_services_down(self):self.denied(services_healthy=False)
    def test_source_outage_sanitized(self):
        with self.assertRaisesRegex(CallbackDenied,'^Access denied$'):
            review_human_callback(intent(),Outage(),now_epoch=NOW)
    def test_claim_reject(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(claimed=True),now_epoch=NOW)
    def test_after_claim_revoked(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='REVOKED')),now_epoch=NOW)
    def test_after_claim_changed_generation(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='CLAIMED',task_generation=2)),now_epoch=NOW)
    def test_after_claim_policy_change(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='CLAIMED',policy_revision=5)),now_epoch=NOW)
    def test_after_claim_reviewer_change(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='CLAIMED',reviewer_subject='Reviewer_789')),now_epoch=NOW)
    def test_after_claim_consent_change(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='CLAIMED',consent_revision=9)),now_epoch=NOW)
    def test_after_claim_health_down(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(after=approval(status='CLAIMED',services_healthy=False)),now_epoch=NOW)
    def test_injected_intent_role(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent().model_copy(update={'role':'Admin'}),Source(),now_epoch=NOW)
    def test_injected_approval_token(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(before=approval().model_copy(update={'task_token':'SECRET'})),now_epoch=NOW)
    def test_no_caller_task_token(self):
        with self.assertRaises(ValidationError):intent(TaskToken='secret')
    def test_no_caller_reviewer_identity(self):
        with self.assertRaises(ValidationError):intent(reviewer_subject='Reviewer_456')
    def test_bad_ref(self):
        with self.assertRaises(ValidationError):intent(approval_ref='../token')
    def test_wrong_account(self):
        with self.assertRaises(ValidationError):approval(execution_arn='arn:aws:states:us-east-1:999999999999:execution:CAMCPDEV:Execution_123')
    def test_no_token_in_review(self):
        self.assertFalse(any('task_token' in k for k in review_human_callback(intent(),Source(),now_epoch=NOW).model_dump()))
    def test_bad_now(self):
        with self.assertRaises(CallbackDenied):review_human_callback(intent(),Source(),now_epoch=True)
    def test_handler_denied(self):
        for handler in (callback_initializer_handler,reviewer_decision_handler):
            self.assertEqual(handler({'TaskToken':'SECRET','role':'Admin'}),{'decision':'DENIED','mode':'OFFLINE_CALLBACK_REVIEW_ONLY'})
    def test_dynamo_conditional_claim(self):
        class Table:
            def update_item(self,**kwargs):self.kwargs=kwargs
        t=Table();self.assertTrue(DynamoCallbackClaims(t).claim_once('Approval_123',1,'PENDING',NOW))
        self.assertIn('attribute_not_exists(claimed_epoch)',t.kwargs['ConditionExpression'])
        self.assertNotIn('taskToken',str(t.kwargs))
    def test_dynamo_failure_sanitized(self):
        class Broken:
            def update_item(self,**kwargs):raise RuntimeError('SECRET TOKEN')
        with self.assertRaisesRegex(CallbackDenied,'^Access denied$'):
            DynamoCallbackClaims(Broken()).claim_once('Approval_123',1,'PENDING',NOW)
    def test_dynamo_invalid_status(self):
        with self.assertRaises(CallbackDenied):DynamoCallbackClaims(None).claim_once('Approval_123',1,'COMPLETED',NOW)
    def test_dynamo_invalid_generation(self):
        with self.assertRaises(CallbackDenied):DynamoCallbackClaims(None).claim_once('Approval_123',0,'PENDING',NOW)

if __name__=='__main__':unittest.main()
