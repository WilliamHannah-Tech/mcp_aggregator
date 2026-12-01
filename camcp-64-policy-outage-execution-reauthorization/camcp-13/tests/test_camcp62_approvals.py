"""CAMCP-62 adversarial local reference, no live AWS authorization proof."""
import copy
import unittest
from src.agent_ii.cedar_approvals import *

NOW=1796100000
SHA='a'*64

def op(**overrides):
    d=dict(tenant_id='tenant_123',subject_id='user_123',target_name='GitHubRemote',action=Action.PUSH_FILES,
       owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',ref='refs/heads/main',
       arguments_sha256=SHA,operation_ref='op_1234',role=Role.DEVELOPER,role_current=True,
       role_revoked=False,cedar_enforce=True,cedar_permitted=True,resource_permitted=True,
       catalog_revision=2,policy_revision=3,observed_epoch=NOW)
    d.update(overrides);return VerifiedOperation(**d)
def approval(operation=None,**overrides):
    x=operation or op()
    d=dict(tenant_id=x.tenant_id,subject_id=x.subject_id,operation_ref=x.operation_ref,
       target_name=x.target_name,action=x.action,resource_sha256=resource_sha256(x),
       arguments_sha256=x.arguments_sha256,catalog_revision=x.catalog_revision,policy_revision=x.policy_revision,
       approved_by='reviewer_123',approval_ticket='CAMCP_62_APPROVAL',human_mfa_attested=True,
       expires_epoch=NOW+200,issued_epoch=NOW-10,revision=1,status='APPROVED',nonce_sha256='b'*64)
    d.update(overrides);return Approval(**d)
class Fake:
    def __init__(self,o=None,a=None):self.o=o or op();self.a=a if a is not None else approval(self.o);self.claims=0;self.available=True;self.reject=False
    def current_operation(self,operation_ref):return self.o
    def approval(self,tenant_id,operation_ref):return self.a
    def healthy(self):return self.available
    def claim_once(self,a,*,now_epoch):
        if self.reject or self.claims:return False
        self.claims+=1;return True

def claim(f=None,intent=None):
    f=f or Fake();return claim_privileged_approval(intent or PrivilegedIntent(operation_ref='op_1234',arguments_sha256=SHA),f,now_epoch=NOW)

class Tests(unittest.TestCase):
    def denied(self,f=None,intent=None):
        with self.assertRaises(PolicyDenied):claim(f,intent)
    def test_claim_success(self):self.assertTrue(claim().claimed_once)
    def test_claim_no_execution(self):self.assertFalse(claim().execution_authorized_by_receipt)
    def test_claim_no_cedar_assertion(self):self.assertFalse(claim().actual_cedar_validated)
    def test_claim_no_github_request(self):self.assertFalse(claim().github_request_performed)
    def test_no_secret_in_receipt(self):self.assertNotIn('subject',claim().model_dump_json())
    def test_atomic_replay(self):
        f=Fake();claim(f);self.denied(f);self.assertEqual(f.claims,1)
    def test_store_reject(self):
        f=Fake();f.reject=True;self.denied(f);self.assertEqual(f.claims,0)
    def test_unhealthy(self):
        f=Fake();f.available=False;self.denied(f)
    def test_store_claim_failure(self):
        f=Fake();f.reject=True;self.denied(f)
    def test_missing_approval(self):
        f=Fake();f.a=None;self.denied(f)
    def test_revoked_approval(self):self.denied(Fake(a=approval(status='REVOKED')))
    def test_claimed_approval(self):self.denied(Fake(a=approval(status='CLAIMED')))
    def test_approval_expired(self):self.denied(Fake(a=approval(expires_epoch=NOW)))
    def test_approval_not_yet_issued(self):self.denied(Fake(a=approval(issued_epoch=NOW+2)))
    def test_missing_mfa(self):self.denied(Fake(a=approval(human_mfa_attested=False)))
    def test_self_approval(self):self.denied(Fake(a=approval(approved_by='user_123')))
    def test_wrong_tenant(self):self.denied(Fake(a=approval(tenant_id='tenant_456')))
    def test_wrong_subject(self):self.denied(Fake(a=approval(subject_id='user_456')))
    def test_wrong_operation(self):self.denied(Fake(a=approval(operation_ref='op_9999')))
    def test_wrong_target(self):self.denied(Fake(a=approval(target_name='OtherTarget')))
    def test_wrong_action(self):self.denied(Fake(a=approval(action=Action.DELETE_FILE)))
    def test_wrong_resource(self):self.denied(Fake(a=approval(resource_sha256='c'*64)))
    def test_wrong_arguments(self):self.denied(Fake(a=approval(arguments_sha256='c'*64)))
    def test_wrong_catalog_revision(self):self.denied(Fake(a=approval(catalog_revision=4)))
    def test_wrong_policy_revision(self):self.denied(Fake(a=approval(policy_revision=4)))
    def test_wrong_digest_intent(self):self.denied(intent=PrivilegedIntent(operation_ref='op_1234',arguments_sha256='c'*64))
    def test_wrong_operation_intent(self):self.denied(intent=PrivilegedIntent(operation_ref='op_7777',arguments_sha256=SHA))
    def test_role_reader(self):self.denied(Fake(o=op(role=Role.READER)))
    def test_dev_delete(self):self.denied(Fake(o=op(role=Role.DEVELOPER,action=Action.DELETE_FILE)))
    def test_admin_delete(self):
        o=op(role=Role.ADMIN,action=Action.DELETE_FILE);self.assertTrue(claim(Fake(o,approval(o))).claimed_once)
    def test_nonprivileged_read(self):self.denied(Fake(o=op(action=Action.READ_FILE)))
    def test_role_revoked(self):self.denied(Fake(o=op(role_revoked=True)))
    def test_role_stale(self):self.denied(Fake(o=op(observed_epoch=NOW-31)))
    def test_role_future(self):self.denied(Fake(o=op(observed_epoch=NOW+2)))
    def test_role_not_current(self):self.denied(Fake(o=op(role_current=False)))
    def test_engine_log_only(self):self.denied(Fake(o=op(cedar_enforce=False)))
    def test_cedar_deny(self):self.denied(Fake(o=op(cedar_permitted=False)))
    def test_resource_deny(self):self.denied(Fake(o=op(resource_permitted=False)))
    def test_forged_intent_extra(self):self.denied(intent=PrivilegedIntent(operation_ref='op_1234',arguments_sha256=SHA).model_copy(update={'role':'Admin'}))
    def test_forged_operation_extra(self):self.denied(Fake(o=op().model_copy(update={'allow':True})))
    def test_forged_approval_extra(self):self.denied(Fake(a=approval().model_copy(update={'service_token':'bad'})))
    def test_strict_prevent_raw_token(self):
        with self.assertRaises(Exception):PrivilegedIntent(operation_ref='op_1234',arguments_sha256=SHA,bearer='x')
    def test_wrong_arg_type(self):
        with self.assertRaises(Exception):PrivilegedIntent(operation_ref='op_1234',arguments_sha256=17)

class FakeTable:
    def __init__(self,item):self.item=copy.deepcopy(item);self.updates=[]
    def get_item(self,**kw):self.last_get=kw;return {'Item':self.item}
    def update_item(self,**kw):
        self.updates.append(kw)
        if self.item['status']!='APPROVED':raise RuntimeError('ConditionalCheckFailedException')
        # Emulate CAS for test, not DynamoDB concurrency itself.
        self.item['status']='CLAIMED'

class DynamoTests(unittest.TestCase):
    def make(self):
        a=approval();table=FakeTable({**a.model_dump(mode='json'),'PK':'TENANT#tenant_123','SK':'APPROVAL#op_1234'});return a,table,DynamoApprovalClaims(table)
    def test_read_consistent(self):
        a,t,d=self.make();self.assertEqual(d.read('tenant_123','op_1234'),a);self.assertIs(t.last_get['ConsistentRead'],True)
    def test_read_bad_tenant(self):
        a,t,d=self.make()
        with self.assertRaises(PolicyDenied):d.read('tenant_999','op_1234')
    def test_read_missing(self):
        a,t,d=self.make();t.item={}
        with self.assertRaises(PolicyDenied):d.read('tenant_123','op_1234')
    def test_read_extra_secret(self):
        a,t,d=self.make();t.item['access_token']='bad'
        with self.assertRaises(PolicyDenied):d.read('tenant_123','op_1234')
    def test_atomic_claim_once(self):
        a,t,d=self.make();self.assertTrue(d.claim_once(a,now_epoch=NOW))
        with self.assertRaises(PolicyDenied):d.claim_once(a,now_epoch=NOW)
    def test_condition_includes_revision(self):
        a,t,d=self.make();d.claim_once(a,now_epoch=NOW)
        self.assertIn('revision = :rev',t.updates[0]['ConditionExpression'])
    def test_condition_includes_digest_and_expiry(self):
        a,t,d=self.make();d.claim_once(a,now_epoch=NOW)
        x=t.updates[0]['ConditionExpression'];self.assertIn('arguments_sha256 = :args',x);self.assertIn('expires_epoch > :now',x)
    def test_claim_no_token_in_dynamo_args(self):
        a,t,d=self.make();d.claim_once(a,now_epoch=NOW)
        self.assertNotIn('Bearer',repr(t.updates[0]));self.assertNotIn('client_secret',repr(t.updates[0]))
    def test_claim_cas_state(self):
        a,t,d=self.make();d.claim_once(a,now_epoch=NOW)
        self.assertIn('#s = :approved',t.updates[0]['ConditionExpression'])
    def test_dynamo_outage(self):
        a,t,d=self.make()
        def broken(**k):raise ConnectionError('outage')
        t.update_item=broken
        with self.assertRaises(PolicyDenied):d.claim_once(a,now_epoch=NOW)

if __name__=='__main__':unittest.main()
