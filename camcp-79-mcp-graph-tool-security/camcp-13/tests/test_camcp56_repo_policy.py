"""CAMCP-56 offline repository argument and entitlement tests."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import TrustDenied
from src.mcp_trust.github_repo_policy import (RepoReadIntent,RepositoryGrant,
    prepare_repo_read,safe_path,safe_ref,safe_repo_part)
from tests.test_camcp55_consent import (Source as ConsentSource, NOW, principal,
    association, target)

class Source(ConsentSource):
    def __init__(self,**kw):
        repo=kw.pop('grant',None);super().__init__(**kw);self.grant=repo or approved_grant()
    def current_repo_policy(self,**kw):self.calls.append('repo');return self.grant
    def current_catalog_version(self,**kw):self.calls.append('catalog');return 'catalog_v1234'

def approved_grant(**kw):
    d=dict(tenant_id='tenant_123',subject_id='employee_A',target_id='github_mcp',
        owner='BalericaAI',repo='SEIR-Foundations',approved_paths=('', 'README.md','module3/lesson2_cobol'),
        approved_refs=('refs/heads/main',),permitted_tools=('get_file_contents',),
        approved_scopes=('repo',),registry_revision=3,catalog_version='catalog_v1234',
        policy_revision=2,observed_at_epoch=NOW,expires_at_epoch=NOW+300,enabled=True)
    d.update(kw);return RepositoryGrant(**d)

def intent(**kw):
    d=dict(target_id='github_mcp',operation_ref='operation_1234',tool='get_file_contents',
        owner='BalericaAI',repo='SEIR-Foundations',path='README.md',ref='refs/heads/main',
        requested_scopes=('repo',))
    d.update(kw);return RepoReadIntent(**d)

def src(**kw):
    values=dict(t=target(approved_scopes=('repo',)),
        a=association(approved_scopes=('repo',),granted_scopes=('repo',)))
    values.update(kw)
    return Source(**values)

def execute(s=None,i=None):return prepare_repo_read(execution_ref='execution_1234',
    intent=i or intent(),source=s or src(),now_epoch=NOW)

class RepositoryPolicyTests(unittest.TestCase):
    def test_approved_read_is_nonexecutable(self):
        r=execute();self.assertEqual(r.mode,'REVIEW_ONLY');self.assertFalse(r.execution_permitted_by_this_plan)
        self.assertFalse(r.github_request_performed);self.assertFalse(r.actual_github_permission_verified)
    def test_reads_repository_root(self):self.assertEqual(execute(i=intent(path='')).tool,'get_file_contents')
    def test_reads_approved_directory(self):self.assertEqual(execute(i=intent(path='module3/lesson2_cobol')).mode,'REVIEW_ONLY')
    def test_source_rechecks(self):
        s=src();execute(s);self.assertEqual(s.calls,['user','user','target','association','repo','catalog','user','target','association'])
    def test_no_sensitive_output(self):
        j=execute().model_dump_json()
        for word in ('employee_A','tenant_123','BalericaAI','SEIR-Foundations','repo"','token-vault','Bearer','github123','README.md'):
            self.assertNotIn(word,j)
    def deny(self,**kw):
        with self.assertRaises(TrustDenied):execute(**kw)
    def test_wrong_tenant(self):self.deny(s=src(grant=approved_grant(tenant_id='tenant_999')))
    def test_wrong_subject(self):self.deny(s=src(grant=approved_grant(subject_id='employee_B')))
    def test_wrong_target(self):self.deny(s=src(grant=approved_grant(target_id='other_mcp')))
    def test_wrong_owner(self):self.deny(s=src(grant=approved_grant(owner='OtherOrg')))
    def test_wrong_repo(self):self.deny(s=src(grant=approved_grant(repo='private-other')))
    def test_wrong_catalog_version(self):self.deny(s=src(grant=approved_grant(catalog_version='catalog_old12')))
    def test_wrong_registry_revision(self):self.deny(s=src(grant=approved_grant(registry_revision=2)))
    def test_disabled_policy(self):self.deny(s=src(grant=approved_grant(enabled=False)))
    def test_expired_policy(self):self.deny(s=src(grant=approved_grant(expires_at_epoch=NOW)))
    def test_stale_policy(self):self.deny(s=src(grant=approved_grant(observed_at_epoch=NOW-31)))
    def test_future_policy(self):self.deny(s=src(grant=approved_grant(observed_at_epoch=NOW+1)))
    def test_wrong_scopes(self):self.deny(s=src(grant=approved_grant(approved_scopes=('read:user',))))
    def test_unapproved_path(self):self.deny(i=intent(path='src/main.py'))
    def test_unapproved_ref(self):self.deny(i=intent(ref='refs/heads/develop'))
    def test_unapproved_repo_request(self):self.deny(i=intent(repo='Other'))
    def test_revoked_consent(self):self.deny(s=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),consent_state='REVOKED')))
    def test_wrong_user_consent(self):self.deny(s=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),subject_id='employee_B',jwt_subject='employee_B')))
    def test_revoked_entra(self):self.deny(s=src(p=principal(actor_current=False)))
    def test_revoked_target(self):self.deny(s=src(t=target(approved_scopes=('repo',),target_ready=False)))
    def test_search_repositories_blocked(self):
        with self.assertRaises(ValidationError):intent(tool='search_repositories')
    def test_mutation_blocked(self):
        with self.assertRaises(ValidationError):intent(tool='push_files')
    def test_unknown_argument_blocked(self):
        with self.assertRaises(ValidationError):RepoReadIntent(**(intent().model_dump()|{'headers':{'Authorization':'Bearer abc'}}))
    def test_forged_model_copy_blocked(self):
        self.deny(i=intent().model_copy(update={'subject_id':'employee_B'}))
    def test_forged_path_copy_blocked(self):
        self.deny(i=intent().model_copy(update={'path':'../../secrets'}))
    def test_forged_grant_copy_blocked(self):
        self.deny(s=src(grant=approved_grant().model_copy(update={'enabled':'yes'})))
    def test_bad_repo_parts(self):
        for x in ('..','.','my..repo','.git','abc.','a/b','%2e%2e',' a','https://github.com'):
            self.assertFalse(safe_repo_part(x),x)
    def test_bad_paths(self):
        for x in ('../secrets','a/../b','/root','a//b','a/','a\\b','a/%2f/b','a?x=1','a#x','a/./b','a/.git'):
            self.assertFalse(safe_path(x),x)
    def test_bad_refs(self):
        for x in ('main','refs/heads/../other','refs/heads/main..evil','refs/pull/123/head','refs/heads/main/','refs/heads/x%2f','refs/heads/feature\\x'):
            self.assertFalse(safe_ref(x),x)
    def test_retry_reauthorization(self):
        s=src();execute(s);s.grant=approved_grant(enabled=False)
        self.deny(s=s)
    def test_consent_swapped_after_policy(self):
        class Evil(Source):
            def current_repo_policy(self,**kw):
                self.a=association(approved_scopes=('repo',),granted_scopes=('repo',),consent_state='REVOKED')
                return self.grant
        self.deny(s=Evil(t=target(approved_scopes=('repo',)),a=association(approved_scopes=('repo',),granted_scopes=('repo',))))
    def test_identity_swapped_after_policy(self):
        class Evil(Source):
            def current_repo_policy(self,**kw):
                self.p=principal(subject_id='employee_B',jwt_subject='employee_B')
                return self.grant
        self.deny(s=Evil(t=target(approved_scopes=('repo',)),a=association(approved_scopes=('repo',),granted_scopes=('repo',))))
    def test_repo_source_outage(self):
        class Fail(Source):
            def current_repo_policy(self,**kw):raise TimeoutError('store down')
        self.deny(s=Fail(t=target(approved_scopes=('repo',)),a=association(approved_scopes=('repo',),granted_scopes=('repo',))))
    def test_result_stable_digest(self):self.assertEqual(execute().operation_sha256,execute().operation_sha256)
    def test_op_digest_changes_with_path(self):
        self.assertNotEqual(execute().operation_sha256,execute(i=intent(path='')).operation_sha256)

if __name__=='__main__':unittest.main()
