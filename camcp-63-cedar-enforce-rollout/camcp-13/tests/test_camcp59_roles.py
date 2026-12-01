import unittest
from src.agent_ii.cedar_role_contract import *
from src.agent_ii.cedar_rbac import PolicyDenied

N=1796200000
R='10000000-0000-4000-8000-000000000001'
D='10000000-0000-4000-8000-000000000002'
A='10000000-0000-4000-8000-000000000003'
ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/test123'

def intent(**kw):
    v=dict(target_name='GitHubRemote',action=Action.READ_FILE,operation_ref='operation_123',arguments_sha256='a'*64)
    v.update(kw);return RoleToolIntent(**v)

def claims(**kw):
    v=dict(tenant_id='tenant_123',subject_id='user_123',audience_app_id='app_123',app_role_ids=(R,),signature_verified=True,issuer_verified=True,audience_verified=True,current_entitlements=True,revoked=False,observed_epoch=N)
    v.update(kw);return VerifiedRoleClaims(**v)

def conf(**kw):
    v=dict(tenant_id='tenant_123',application_id='app_123',reader_app_role_id=R,developer_app_role_id=D,admin_app_role_id=A,revision=2,active=True)
    v.update(kw);return RoleConfiguration(**v)

def catalog(**kw):
    v=dict(gateway_arn=ARN,target_name='GitHubRemote',enabled_actions=(Action.READ_FILE,Action.CREATE_BRANCH,Action.PUSH_FILES,Action.DELETE_FILE),revision=3,active=True)
    v.update(kw);return ExactActionCatalog(**v)

class Source:
    def __init__(self,c=None,r=None,t=None,mode='ENFORCE',healthy=True):
        self.c=c or claims();self.r=r or conf();self.t=t or catalog();self.mode=mode;self.healthy=healthy
    def current_claims(self):return self.c
    def approved_role_configuration(self,tenant_id):return self.r
    def approved_catalog(self,tenant_id,target_name):return self.t
    def gateway_policy_mode(self):return self.mode
    def policy_service_healthy(self):return self.healthy

class TestRoles(unittest.TestCase):
    def good(self,i=None,s=None): return review_role_action(i or intent(),s or Source(),now_epoch=N)
    def deny(self,i=None,s=None):
        with self.assertRaises(PolicyDenied): self.good(i,s)
    def test_reader_read(self):
        x=self.good();self.assertEqual(x.qualified_action,'GitHubRemote___get_file_contents');self.assertFalse(x.execution_permitted)
    def test_reader_no_write(self):self.deny(intent(action=Action.PUSH_FILES))
    def test_reader_no_delete(self):self.deny(intent(action=Action.DELETE_FILE))
    def test_reader_no_search(self):self.deny(intent(action=Action.SEARCH_REPOSITORIES))
    def test_developer_read(self):self.good(s=Source(c=claims(app_role_ids=(D,))))
    def test_developer_branch(self):self.assertTrue(self.good(intent(action=Action.CREATE_BRANCH),Source(c=claims(app_role_ids=(D,)))).requires_approval)
    def test_developer_push(self):self.assertTrue(self.good(intent(action=Action.PUSH_FILES),Source(c=claims(app_role_ids=(D,)))).requires_approval)
    def test_developer_no_delete(self):self.deny(intent(action=Action.DELETE_FILE),Source(c=claims(app_role_ids=(D,))))
    def test_admin_delete_needs_approval(self):self.assertTrue(self.good(intent(action=Action.DELETE_FILE),Source(c=claims(app_role_ids=(A,)))).requires_approval)
    def test_admin_read(self):self.good(s=Source(c=claims(app_role_ids=(A,))))
    def test_multi_role_union(self):self.good(intent(action=Action.PUSH_FILES),Source(c=claims(app_role_ids=(R,D))))
    def test_unknown_role(self):self.deny(s=Source(c=claims(app_role_ids=('10000000-0000-4000-8000-000000000099',))))
    def test_mixed_unknown_role(self):self.deny(s=Source(c=claims(app_role_ids=(R,'10000000-0000-4000-8000-000000000099'))))
    def test_no_role(self):
        with self.assertRaises(Exception):claims(app_role_ids=())
    def test_duplicate_role(self):
        with self.assertRaises(Exception):claims(app_role_ids=(R,R))
    def test_duplicate_mapping(self):
        with self.assertRaises(Exception):conf(admin_app_role_id=R)
    def test_role_config_inactive(self):self.deny(s=Source(r=conf(active=False)))
    def test_role_config_tenant(self):self.deny(s=Source(r=conf(tenant_id='other')))
    def test_role_config_app(self):self.deny(s=Source(r=conf(application_id='app_other')))
    def test_role_config_outage(self):
        class Broken(Source):
            def approved_role_configuration(self,tenant_id):raise TimeoutError()
        self.deny(s=Broken())
    def test_missing_signature(self):self.deny(s=Source(c=claims(signature_verified=False)))
    def test_missing_issuer(self):self.deny(s=Source(c=claims(issuer_verified=False)))
    def test_missing_audience(self):self.deny(s=Source(c=claims(audience_verified=False)))
    def test_stale_entitlement(self):self.deny(s=Source(c=claims(current_entitlements=False)))
    def test_revoked(self):self.deny(s=Source(c=claims(revoked=True)))
    def test_old_observation(self):self.deny(s=Source(c=claims(observed_epoch=N-31)))
    def test_future_observation(self):self.deny(s=Source(c=claims(observed_epoch=N+1)))
    def test_log_only(self):self.deny(s=Source(mode='LOG_ONLY'))
    def test_engine_not_present(self):self.deny(s=Source(mode='NOT_CONFIGURED'))
    def test_engine_down(self):self.deny(s=Source(healthy=False))
    def test_bad_target(self):self.deny(intent(target_name='WrongTarget'))
    def test_disabled_catalog(self):self.deny(s=Source(t=catalog(active=False)))
    def test_missing_action(self):self.deny(s=Source(t=catalog(enabled_actions=(Action.CREATE_BRANCH,))))
    def test_catalog_exception(self):
        class Broken(Source):
            def approved_catalog(self,tenant_id,target_name):raise ConnectionError()
        self.deny(s=Broken())
    def test_bad_intent_role_injection(self):
        with self.assertRaises(Exception):RoleToolIntent(**(intent().model_dump()|{'roles':['Admin']}))
    def test_copied_intent_role_injection(self):self.deny(intent().model_copy(update={'roles':['Admin']}))
    def test_copied_claim_role_injection(self):self.deny(s=Source(c=claims().model_copy(update={'is_admin':True})))
    def test_copied_catalog_injection(self):self.deny(s=Source(t=catalog().model_copy(update={'wildcard':'*'})))
    def test_copied_config_injection(self):self.deny(s=Source(r=conf().model_copy(update={'revision':0})))
    def test_caller_supplied_tenant(self):
        with self.assertRaises(Exception):intent(tenant_id='tenant_123')
    def test_wildcard_target(self):
        with self.assertRaises(Exception):intent(target_name='*')
    def test_unknown_tool_enum(self):
        with self.assertRaises(Exception):intent(action='surprise_tool')
    def test_bad_args_digest(self):
        with self.assertRaises(Exception):intent(arguments_sha256='bad')
    def test_no_pii_in_result(self):
        out=self.good().model_dump_json();self.assertNotIn('tenant_123',out);self.assertNotIn('user_123',out);self.assertNotIn(ARN,out)
    def test_qualification_pinned(self):
        self.assertEqual(self.good(intent(action=Action.READ_FILE)).qualified_action,'GitHubRemote___get_file_contents')
    def test_recheck_on_revocation(self):
        s=Source();self.good(s=s);s.c=claims(revoked=True);self.deny(s=s)
    def test_denial_is_constant(self):
        with self.assertRaisesRegex(PolicyDenied,'CEDAR_POLICY_DENIED'):self.good(intent(target_name='WrongTarget'))

if __name__=='__main__':unittest.main()
