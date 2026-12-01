import unittest
from src.agent_ii.cedar_rbac import *

NOW=1796100000
DIGEST='a'*64

def intent(**kw):
    v=dict(target_id='github_mcp',operation_ref='operation_12345',action=Action.READ_FILE,
           owner='BalericaAI',repo='SEIR-Foundations',path='README.md',ref='refs/heads/main',arguments_sha256=DIGEST)
    v.update(kw);return ToolIntent(**v)

def actor(**kw):
    v=dict(tenant_id='tenant_123',subject_id='employee_123',roles=(Role.READER,),current=True,revoked=False,observed_epoch=NOW)
    v.update(kw);return VerifiedActor(**v)

def resource(**kw):
    v=dict(tenant_id='tenant_123',target_id='github_mcp',owner='BalericaAI',repo='SEIR-Foundations',path='README.md',
           ref='refs/heads/main',tools=(Action.READ_FILE,Action.CREATE_BRANCH,Action.PUSH_FILES,Action.DELETE_FILE),
           policy_revision=2,catalog_revision=4,expires_epoch=NOW+100,active=True)
    v.update(kw);return ApprovedResource(**v)

def approval(i=None,**kw):
    i=i or intent(action=Action.PUSH_FILES)
    v=dict(tenant_id='tenant_123',subject_id='employee_123',operation_ref=i.operation_ref,action=i.action,
           resource_sha256=resource_digest(i),arguments_sha256=i.arguments_sha256,approved=True,consumed=False,expires_epoch=NOW+60)
    v.update(kw);return ApprovalRecord(**v)

class Source:
    def __init__(self,p=None,g=None,a=None,mode='ENFORCE',healthy=True):
        self.p=p or actor();self.g=g or resource();self.a=a;self.mode=mode;self.healthy=healthy
    def actor(self):return self.p
    def resource(self, tenant_id,target_id):return self.g
    def approval(self, tenant_id,operation_ref):return self.a
    def policy_engine_mode(self):return self.mode
    def policy_service_healthy(self):return self.healthy

class RBAC(unittest.TestCase):
    def good(self,i=None,s=None):
        return evaluate_policy(i or intent(),s or Source(),now_epoch=NOW)
    def deny(self,i=None,s=None):
        with self.assertRaises(PolicyDenied):self.good(i,s)
    def test_reader_read(self):self.assertFalse(self.good().execution_permitted_by_this_plan)
    def test_reader_write(self):self.deny(intent(action=Action.PUSH_FILES))
    def test_developer_read(self):self.good(s=Source(p=actor(roles=(Role.DEVELOPER,))))
    def test_developer_delete(self):self.deny(intent(action=Action.DELETE_FILE),Source(p=actor(roles=(Role.DEVELOPER,))))
    def test_admin_needs_approval(self):self.deny(intent(action=Action.DELETE_FILE),Source(p=actor(roles=(Role.ADMIN,))))
    def test_developer_write_with_approval(self):
        i=intent(action=Action.PUSH_FILES);self.assertTrue(self.good(i,Source(p=actor(roles=(Role.DEVELOPER,)),a=approval(i))).requires_human_approval)
    def test_admin_delete_approval(self):
        i=intent(action=Action.DELETE_FILE);self.good(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i)))
    def test_approval_consumed(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,consumed=True)))
    def test_approval_expired(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,expires_epoch=NOW-1)))
    def test_approval_wrong_user(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,subject_id='employee_999')))
    def test_approval_wrong_arguments(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,arguments_sha256='b'*64)))
    def test_approval_wrong_resource(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,resource_sha256='b'*64)))
    def test_approval_wrong_op(self):
        i=intent(action=Action.PUSH_FILES);self.deny(i,Source(p=actor(roles=(Role.ADMIN,)),a=approval(i,operation_ref='operation_different')))
    def test_policy_log_only(self):self.deny(s=Source(mode='LOG_ONLY'))
    def test_policy_missing(self):self.deny(s=Source(mode='NOT_CONFIGURED'))
    def test_policy_outage(self):self.deny(s=Source(healthy=False))
    def test_role_revoked(self):self.deny(s=Source(p=actor(revoked=True)))
    def test_role_stale(self):self.deny(s=Source(p=actor(observed_epoch=NOW-31)))
    def test_expired_grant(self):self.deny(s=Source(g=resource(expires_epoch=NOW-1)))
    def test_disabled_grant(self):self.deny(s=Source(g=resource(active=False)))
    def test_wrong_tenant(self):self.deny(s=Source(g=resource(tenant_id='tenant_999')))
    def test_wrong_repo(self):self.deny(intent(repo='OtherRepo'))
    def test_wrong_path(self):self.deny(intent(path='src/app.py'))
    def test_wrong_ref(self):self.deny(intent(ref='refs/heads/develop'))
    def test_unknown_target(self):self.deny(intent(target_id='other_mcp'))
    def test_missing_tool(self):self.deny(s=Source(g=resource(tools=(Action.PUSH_FILES,))))
    def test_search_blocked(self):self.deny(intent(action=Action.SEARCH_REPOSITORIES))
    def test_forged_intent_role(self):
        with self.assertRaises(Exception):ToolIntent(**(intent().model_dump()|{'roles':['Admin']}))
    def test_forged_copied_intent(self):
        i=intent().model_copy(update={'roles':['Admin']});self.deny(i)
    def test_private_path(self):
        with self.assertRaises(Exception):intent(path='../secrets')
    def test_bad_ref(self):
        with self.assertRaises(Exception):intent(ref='refs/heads/../bad')
    def test_safe_result(self):
        data=self.good().model_dump_json();self.assertNotIn('employee_123',data);self.assertNotIn('BalericaAI',data)
    def test_outage_exception(self):
        class Broken(Source):
            def policy_service_healthy(self):raise TimeoutError()
        self.deny(s=Broken())
    def test_retry_revoke(self):
        s=Source();self.good(s=s);s.p=actor(revoked=True);self.deny(s=s)
    def test_approval_not_consumed_by_preflight(self):
        i=intent(action=Action.PUSH_FILES);a=approval(i);self.good(i,Source(p=actor(roles=(Role.ADMIN,)),a=a));self.assertFalse(a.consumed)

if __name__=='__main__':unittest.main()
