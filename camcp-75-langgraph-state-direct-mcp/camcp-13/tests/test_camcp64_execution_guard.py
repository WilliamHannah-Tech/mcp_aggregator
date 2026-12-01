import unittest
from src.agent_ii.cedar_execution_guard import (
    DispatchIntent,QueueIntent,CurrentAuthorization,StoredQueueOperation,GuardDenied,
    review_sync,review_queue)

DIG='a'*64
class Source:
    def __init__(self):
        self.down=set();self.n=0;self.change=None;self.claims=0;self.claimed=False
        self.auth=CurrentAuthorization(operation_ref='op_123',tenant_id='tenant_123',principal_id='user_123',target_id='github_mcp',gateway_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/abc',policy_engine_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/abc',tool_name='GitHubRemote___get_file_contents',tool_args_sha256=DIG,role_revision=1,registry_revision=1,catalog_revision=1,approval_revision=0,observed_epoch=100,token_verified=True,role_current=True,emergency_revoked=False,policy_mode='ENFORCE',policy_permit=True,registry_active=True,resource_permit=True,credential_available=True,approval_required=False,approval_claimed_for_operation=False)
        self.job=StoredQueueOperation(job_id='job_123',operation_ref='op_123',tenant_id='tenant_123',principal_id='user_123',tool_args_sha256=DIG)
    def health(self,name):return name not in self.down
    def current_authorization(self,ref):
        self.n+=1
        if self.change is not None and self.n>=2:return self.auth.model_copy(update=self.change)
        return self.auth
    def read_job(self,id):return self.job
    def claim_job_once(self,id):
        self.claims+=1
        if self.claimed:return False
        self.claimed=True;return True
class TestExecutionGuard(unittest.TestCase):
    def setUp(self):self.s=Source();self.intent=DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG)
    def ok(self):return review_sync(self.intent,self.s,now_epoch=101)
    def deny(self):
        with self.assertRaises(GuardDenied):self.ok()
    def test_valid_review_is_not_execution(self):
        p=self.ok();self.assertFalse(p.execution_permitted_by_this_review);self.assertFalse(p.live_cloud_verified);self.assertEqual(self.s.n,2)
    def test_no_sensitive_output(self):
        self.assertNotIn('user_123',self.ok().model_dump_json());self.assertNotIn('tenant_123',self.ok().model_dump_json())
    def test_each_outage(self):
        for c in ('cedar','graph','registry','approval','credential_broker'):
            with self.subTest(c=c):
                s=Source();s.down.add(c)
                with self.assertRaises(GuardDenied):review_sync(self.intent,s,now_epoch=101)
    def test_each_failure(self):
        cases={'token_verified':False,'role_current':False,'emergency_revoked':True,'policy_mode':'LOG_ONLY','policy_permit':False,'registry_active':False,'resource_permit':False,'credential_available':False,'observed_epoch':90,'approval_required':True,'tool_args_sha256':'b'*64}
        for field,value in cases.items():
            with self.subTest(field=field):
                s=Source();s.auth=s.auth.model_copy(update={field:value})
                with self.assertRaises(GuardDenied):review_sync(self.intent,s,now_epoch=101)
    def test_missing_policy(self):self.s.auth=self.s.auth.model_copy(update={'policy_mode':'MISSING'});self.deny()
    def test_future_observation(self):self.s.auth=self.s.auth.model_copy(update={'observed_epoch':105});self.deny()
    def test_current_approval(self):self.s.auth=self.s.auth.model_copy(update={'approval_required':True,'approval_claimed_for_operation':True});self.ok()
    def test_revoked_mid_check(self):self.s.change={'emergency_revoked':True};self.deny()
    def test_revision_change_mid_check(self):self.s.change={'registry_revision':2};self.deny()
    def test_role_change_mid_check(self):self.s.change={'role_revision':2};self.deny()
    def test_credential_outage_mid_check(self):
        prior=self.s.current_authorization
        def auth(ref):
            a=prior(ref)
            if self.s.n==1:self.s.down.add('credential_broker')
            return a
        self.s.current_authorization=auth;self.deny()
    def test_source_exceptions(self):
        self.s.current_authorization=lambda ref:(_ for _ in ()).throw(RuntimeError('token SECRET'))
        with self.assertRaisesRegex(GuardDenied,'^Access denied$'):self.ok()
    def test_forged_intent(self):
        bad=self.intent.model_copy(update={'principal_id':'admin'})
        with self.assertRaises(GuardDenied):review_sync(bad,self.s,now_epoch=101)
    def test_forged_snapshot(self):self.s.auth=self.s.auth.model_copy(update={'admin_override':True});self.deny()
    def test_bad_intent(self):
        with self.assertRaises(Exception):DispatchIntent(operation_ref='..',tool_args_sha256=DIG)
    def test_queue_ok_and_replay(self):
        p=review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
        self.assertFalse(p.execution_permitted_by_this_review)
        with self.assertRaises(GuardDenied):review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
        self.assertEqual(self.s.claims,2)
    def test_queue_identity_mismatch(self):
        self.s.job=self.s.job.model_copy(update={'principal_id':'other'})
        with self.assertRaises(GuardDenied):review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
    def test_queue_revoked_after_claim(self):
        self.s.change={'role_current':False}
        with self.assertRaises(GuardDenied):review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
        self.assertTrue(self.s.claimed)
    def test_queue_bad_job(self):
        self.s.job=self.s.job.model_copy(update={'policy_permit':True})
        with self.assertRaises(GuardDenied):review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
    def test_queue_no_claim(self):
        self.s.claimed=True
        with self.assertRaises(GuardDenied):review_queue(QueueIntent(job_id='job_123'),self.s,now_epoch=101)
    def test_stale_allow_cache_not_consulted(self):
        self.s.auth=self.s.auth.model_copy(update={'policy_permit':False})
        self.deny()
if __name__=='__main__':unittest.main()
