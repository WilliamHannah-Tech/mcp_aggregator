"""CAMCP-60 offline contract tests; no live AWS or Cedar engine."""
import unittest
from pydantic import ValidationError
from src.agent_ii.cedar_rbac import Action,PolicyDenied
from src.agent_ii.cedar_role_contract import (VerifiedRoleClaims,RoleConfiguration,ExactActionCatalog)
from src.agent_ii.cedar_resource_context import *

N=1796200000
R='10000000-0000-4000-8000-000000000001'
D='10000000-0000-4000-8000-000000000002'
A='10000000-0000-4000-8000-000000000003'
ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/test123'

def make_intent(**kwargs):
    d=dict(target_name='GitHubRemote',action=Action.READ_FILE,operation_ref='operation_123',owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',ref='refs/heads/main')
    d.update(kwargs);return ResourceIntent(**d)

def claims(**kwargs):
    d=dict(tenant_id='tenant_123',subject_id='user_123',audience_app_id='app_123',app_role_ids=(R,),signature_verified=True,issuer_verified=True,audience_verified=True,current_entitlements=True,revoked=False,observed_epoch=N)
    d.update(kwargs);return VerifiedRoleClaims(**d)

def grant(**kwargs):
    d=dict(tenant_id='tenant_123',subject_id='user_123',target_name='GitHubRemote',owner='BalericaAI',repo='SEIR-Foundations',allowed_paths=('module3/README.md',),allowed_refs=('refs/heads/main',),allowed_actions=(Action.READ_FILE,),sensitivity=Sensitivity.INTERNAL,maximum_sensitivity=Sensitivity.INTERNAL,catalog_revision=3,policy_revision=8,expires_epoch=N+300,active=True)
    d.update(kwargs);return ResourceGrant(**d)

class RoleSource:
    def __init__(self,c=None,mode='ENFORCE',healthy=True,catalog_revision=3):
        self.c=c or claims(); self.mode=mode; self.healthy=healthy;self.rev=catalog_revision
    def current_claims(self):return self.c
    def approved_role_configuration(self,tenant_id):return RoleConfiguration(tenant_id='tenant_123',application_id='app_123',reader_app_role_id=R,developer_app_role_id=D,admin_app_role_id=A,revision=2,active=True)
    def approved_catalog(self,tenant_id,target_name):return ExactActionCatalog(gateway_arn=ARN,target_name='GitHubRemote',enabled_actions=(Action.READ_FILE,Action.CREATE_BRANCH,Action.PUSH_FILES,Action.DELETE_FILE),revision=self.rev,active=True)
    def gateway_policy_mode(self):return self.mode
    def policy_service_healthy(self):return self.healthy

class Source:
    def __init__(self,i=None,g=None,c=None,mode='ENFORCE',healthy=True,rev=3):
        self.i=i or make_intent();self.g=g or grant();self.roles=RoleSource(c,mode,healthy,rev)
        self.down=False
    def current_role_source(self):return self.roles
    def verified_tool_arguments(self,operation_ref):
        if self.down:raise TimeoutError()
        i=self.i
        return VerifiedArguments(**i.model_dump(),arguments_sha256=canonical_sha256(canonical_arguments(i)),observed_epoch=N,verified=True)
    def approved_resource(self,tenant_id,subject_id,target_name,owner,repo):return self.g

class TestResources(unittest.TestCase):
    def good(self,i=None,s=None):return review_resource_context(i or make_intent(),s or Source(),now_epoch=N)
    def deny(self,i=None,s=None):
        with self.assertRaisesRegex(PolicyDenied,'CEDAR_POLICY_DENIED'):
            self.good(i,s)
    def test_read_review_only(self):
        x=self.good();self.assertEqual(x.decision,'OFFLINE_REVIEW_ONLY');self.assertFalse(x.invocation_permitted)
    def test_no_cedar_policy_claim(self):self.assertFalse(self.good().cedar_source_validated)
    def test_no_dispatch_claim(self):self.assertFalse(self.good().tool_args_bound_at_dispatch)
    def test_action_qualified(self):self.assertEqual(self.good().qualified_action,'GitHubRemote___get_file_contents')
    def test_stable_digest(self):self.assertEqual(self.good().context_sha256,self.good().context_sha256)
    def test_argument_digest_determinism(self):self.assertEqual(canonical_sha256({'a':1,'b':2}),canonical_sha256({'b':2,'a':1}))
    def test_wrong_repo(self):self.deny(make_intent(repo='Unapproved'))
    def test_wrong_owner(self):self.deny(make_intent(owner='Unapproved'))
    def test_wrong_path(self):self.deny(make_intent(path='module3/secret.md'))
    def test_wrong_branch(self):self.deny(make_intent(ref='refs/heads/dev'))
    def test_wrong_target(self):self.deny(make_intent(target_name='DifferentTarget'))
    def test_wrong_action(self):self.deny(make_intent(action=Action.SEARCH_REPOSITORIES))
    def test_write_reader(self):self.deny(make_intent(action=Action.PUSH_FILES))
    def test_write_developer_eligible(self):
        i=make_intent(action=Action.PUSH_FILES)
        s=Source(i=i,g=grant(allowed_actions=(Action.READ_FILE,Action.PUSH_FILES)),c=claims(app_role_ids=(D,)))
        x=self.good(i,s);self.assertTrue(x.requires_human_approval);self.assertFalse(x.invocation_permitted)
    def test_write_admin_eligible(self):
        i=make_intent(action=Action.DELETE_FILE)
        s=Source(i=i,g=grant(allowed_actions=(Action.READ_FILE,Action.DELETE_FILE)),c=claims(app_role_ids=(A,)))
        self.assertTrue(self.good(i,s).requires_human_approval)
    def test_disabled_grant(self):self.deny(s=Source(g=grant(active=False)))
    def test_expired_grant(self):self.deny(s=Source(g=grant(expires_epoch=N)))
    def test_wrong_tenant(self):self.deny(s=Source(g=grant(tenant_id='another')))
    def test_wrong_subject(self):self.deny(s=Source(g=grant(subject_id='another')))
    def test_wrong_grant_target(self):self.deny(s=Source(g=grant(target_name='AnotherTarget')))
    def test_stale_catalog(self):self.deny(s=Source(g=grant(catalog_revision=4)))
    def test_sensitivity_escalation(self):self.deny(s=Source(g=grant(sensitivity=Sensitivity.RESTRICTED)))
    def test_sensitivity_within_grant(self):self.good(s=Source(g=grant(sensitivity=Sensitivity.PUBLIC)))
    def test_stale_user(self):self.deny(s=Source(c=claims(observed_epoch=N-31)))
    def test_revoked_user(self):self.deny(s=Source(c=claims(revoked=True)))
    def test_bad_jwt(self):self.deny(s=Source(c=claims(signature_verified=False)))
    def test_log_only(self):self.deny(s=Source(mode='LOG_ONLY'))
    def test_policy_outage(self):self.deny(s=Source(healthy=False))
    def test_args_outage(self):s=Source();s.down=True;self.deny(s=s)
    def test_args_different(self):self.deny(s=Source(i=make_intent(path='different.md')))
    def test_args_digest_forgery(self):
        class Bad(Source):
            def verified_tool_arguments(self,operation_ref):return super().verified_tool_arguments(operation_ref).model_copy(update={'arguments_sha256':'0'*64})
        self.deny(s=Bad())
    def test_args_observation_stale(self):
        class Bad(Source):
            def verified_tool_arguments(self,operation_ref):return super().verified_tool_arguments(operation_ref).model_copy(update={'observed_epoch':N-31})
        self.deny(s=Bad())
    def test_args_not_verified(self):
        class Bad(Source):
            def verified_tool_arguments(self,operation_ref):return super().verified_tool_arguments(operation_ref).model_copy(update={'verified':False})
        self.deny(s=Bad())
    def test_copied_intent_identity_injection(self):self.deny(make_intent().model_copy(update={'tenant_id':'admin'}))
    def test_copied_grant_injection(self):self.deny(s=Source(g=grant().model_copy(update={'override':True})))
    def test_copied_args_injection(self):
        class Bad(Source):
            def verified_tool_arguments(self,operation_ref):return super().verified_tool_arguments(operation_ref).model_copy(update={'headers':{'Authorization':'Bearer secret'}})
        self.deny(s=Bad())
    def test_no_caller_identity(self):
        with self.assertRaises(ValidationError):make_intent(subject_id='user_123')
    def test_reject_traversal(self):
        for p in ['../secret','.hidden/../thing','/etc/passwd','module3//README.md','module3/%2e%2e/X','module3\\X','module3/?x=1']:
            with self.subTest(p=p),self.assertRaises(ValidationError):make_intent(path=p)
    def test_reject_ambiguous_ref(self):
        for r in ['main','refs/heads/../main','refs/heads/main%2fother','refs/heads//main','refs/heads/main?x']:
            with self.subTest(r=r),self.assertRaises(ValidationError):make_intent(ref=r)
    def test_duplicate_paths(self):
        with self.assertRaises(ValidationError):grant(allowed_paths=('a.md','a.md'))
    def test_empty_repo_scope(self):
        with self.assertRaises(ValidationError):grant(allowed_refs=())
    def test_no_pii(self):
        s=self.good().model_dump_json()
        for private in ('tenant_123','user_123','BalericaAI','SEIR-Foundations','module3/README.md'):
            self.assertNotIn(private,s)
    def test_retry_recheck(self):
        s=Source();self.good(s=s);s.roles.c=claims(revoked=True);self.deny(s=s)
    def test_policy_version_in_output(self):self.assertEqual(self.good().policy_revision,8)

if __name__=='__main__':unittest.main()
