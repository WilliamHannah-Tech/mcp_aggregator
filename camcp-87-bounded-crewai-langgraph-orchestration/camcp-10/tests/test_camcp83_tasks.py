"""CAMCP-83 task boundary adversarial tests; offline, no external services."""
import hashlib
import json
import unittest
from pydantic import ValidationError
from src.delegation_enforcement import (SpecialistTask,BrokerScope,ProtectedTaskLedger,
    TaskDenied,review_task,canonical_args,lambda_handler)
from tests.test_camcp10_foundation import principal,intent,plan,delegate,Source,NOW


def task(**updates):
    d=dict(operation_ref='Operation_123',task_ref='Task_123',role='repository',
           tool='repo_file_read',repo_ref='Repo_123',repo_revision='Commit_123',
           path='requirements.txt')
    d.update(updates)
    d['argument_sha256']=hashlib.sha256(json.dumps({k:d[k] for k in ('repo_ref','repo_revision','path','tool')},sort_keys=True,separators=(',',':')).encode()).hexdigest() if 'argument_sha256' not in updates else updates['argument_sha256']
    return SpecialistTask(**d)

DIG=task().argument_sha256

def broker(**updates):
    d=dict(operation_ref='Operation_123',task_ref='Task_123',tenant_ref='Tenant_123',
        subject_ref='Subject_123',repo_ref='Repo_123',repo_revision='Commit_123',
        role='repository',tool='repo_file_read',path='requirements.txt',
        expected_argument_sha256=DIG,policy_revision=2,observed_epoch=NOW,
        scope_current=True,oauth_user_bound=True,broker_healthy=True,
        credential_lease_available=True,repo_readonly=True,resource_scope_current=True,
        cedar_enforce=True,cedar_permit=True,revoked=False)
    d.update(updates)
    return BrokerScope(**d)

def ledger(**updates):
    d=dict(operation_ref='Operation_123',task_ref='Task_123',ledger_revision=2,
        observed_epoch=NOW,completed=False,uncertain_outcome=False,cancelled=False,
        already_claimed_calls=0,global_claimed_calls=0)
    d.update(updates)
    return ProtectedTaskLedger(**d)

class TaskSource:
    def __init__(self,b=None,l=None):self.b=broker() if b is None else b;self.l=ledger() if l is None else l;self.bc=0;self.lc=0
    def current_broker_scope(self,op,task):self.bc+=1;return self.b
    def current_task_ledger(self,op,task):self.lc+=1;return self.l

def review(**kw):
    return review_task(kw.get('t',task()),kw.get('i',intent()),kw.get('p',plan()),
             kw.get('source',Source(kw.get('principal',principal()))),
             kw.get('task_source',TaskSource(kw.get('b',broker()),kw.get('l',ledger()))),
             now_epoch=kw.get('now',NOW))

class TaskSecurityTests(unittest.TestCase):
    def test_valid_structural_review(self):
        self.assertEqual(review().role,'repository')
    def test_no_live_grants(self):
        x=review()
        self.assertFalse(any((x.execution_permitted,x.mcp_dispatched,x.crewai_invoked,
          x.broker_credentials_embedded,x.broker_credential_leased,x.actual_ledger_claim,x.live_authorization_verified)))
    def test_ref_digests(self):
        self.assertEqual(DIG,hashlib.sha256(canonical_args(task())).hexdigest())
    def test_broker_reads_twice(self):
        s=TaskSource();review(task_source=s);self.assertEqual((s.bc,s.lc),(2,2))
    def test_no_principal_exposure(self):
        x=review().model_dump_json();self.assertNotIn('Subject_123',x);self.assertNotIn('Tenant_123',x);self.assertNotIn('requirements.txt',x)
    def test_unique_task_fingerprint(self):
        self.assertNotEqual(review().task_fingerprint,review(l=ledger(ledger_revision=3)).task_fingerprint)
    def test_request_cannot_supply_privileges(self):
        for k in ('role_override','api_key','permission','tenant_id','endpoint','oauth_token','model','allow_delegation'):
            with self.subTest(k=k),self.assertRaises(ValidationError):
                SpecialistTask.model_validate({**task().model_dump(),k:'Admin'})
    def test_invalid_paths(self):
        for path in ('../private.txt','/etc/passwd','infra//s3.tf','foo\\bar','https://example','a'*201):
            with self.subTest(path=path),self.assertRaises(ValidationError):task(path=path)
    def test_copied_task_field(self):
        with self.assertRaises(TaskDenied):review(t=task().model_copy(update={'admin':True}))
    def test_copied_broker_field(self):
        with self.assertRaises(TaskDenied):review(b=broker().model_copy(update={'token':'secret'}))
    def test_copied_ledger_field(self):
        with self.assertRaises(TaskDenied):review(l=ledger().model_copy(update={'grant':'superuser'}))
    def test_copy_nested_plan(self):
        p=plan();s=p.proposed[0].model_copy(update={'secret':'X'})
        with self.assertRaises(TaskDenied):review(p=p.model_copy(update={'proposed':(s,)+p.proposed[1:]}))
    def test_wrong_operation(self):
        with self.assertRaises(TaskDenied):review(t=task(operation_ref='Operation_456'))
    def test_wrong_repo(self):
        with self.assertRaises(TaskDenied):review(t=task(repo_ref='Repo_999'))
    def test_revision_substitution(self):
        with self.assertRaises(TaskDenied):review(t=task(repo_revision='Commit_999'))
    def test_broker_identity_subject(self):
        with self.assertRaises(TaskDenied):review(b=broker(subject_ref='Other_123'))
    def test_broker_identity_tenant(self):
        with self.assertRaises(TaskDenied):review(b=broker(tenant_ref='Other_123'))
    def test_broker_wrong_op(self):
        with self.assertRaises(TaskDenied):review(b=broker(operation_ref='Operation_999'))
    def test_broker_wrong_task(self):
        with self.assertRaises(TaskDenied):review(b=broker(task_ref='Task_999'))
    def test_broker_wrong_rev(self):
        with self.assertRaises(TaskDenied):review(b=broker(repo_revision='Commit_999'))
    def test_wrong_tool(self):
        with self.assertRaises(TaskDenied):review(t=task(tool='repo_tree_read'))
    def test_wrong_role(self):
        with self.assertRaises(TaskDenied):review(t=task(role='security'))
    def test_wrong_path(self):
        with self.assertRaises(TaskDenied):review(t=task(path='infra/storage.tf'))
    def test_broker_wrong_hash(self):
        with self.assertRaises(TaskDenied):review(b=broker(expected_argument_sha256='b'*64))
    def test_tampered_task_hash(self):
        with self.assertRaises(TaskDenied):review(t=task(argument_sha256='b'*64))
    def test_broker_policy_revision(self):
        with self.assertRaises(TaskDenied):review(b=broker(policy_revision=99))
    def test_broker_boolean_fail_closed(self):
        for k in ('scope_current','oauth_user_bound','broker_healthy','credential_lease_available',
            'repo_readonly','resource_scope_current','cedar_enforce','cedar_permit'):
            with self.subTest(k=k),self.assertRaises(TaskDenied):review(b=broker(**{k:False}))
    def test_broker_revoked(self):
        with self.assertRaises(TaskDenied):review(b=broker(revoked=True))
    def test_ledger_completed(self):
        with self.assertRaises(TaskDenied):review(l=ledger(completed=True))
    def test_ledger_unknown_outcome(self):
        with self.assertRaises(TaskDenied):review(l=ledger(uncertain_outcome=True))
    def test_ledger_cancelled(self):
        with self.assertRaises(TaskDenied):review(l=ledger(cancelled=True))
    def test_call_limit_exact_boundary(self):
        with self.assertRaises(TaskDenied):review(l=ledger(already_claimed_calls=2))
    def test_global_limit_exact_boundary(self):
        with self.assertRaises(TaskDenied):review(l=ledger(global_claimed_calls=6))
    def test_below_limit_review_only(self):
        self.assertFalse(review(l=ledger(already_claimed_calls=1,global_claimed_calls=5)).actual_ledger_claim)
    def test_stale_broker(self):
        with self.assertRaises(TaskDenied):review(b=broker(observed_epoch=NOW-6))
    def test_future_broker(self):
        with self.assertRaises(TaskDenied):review(b=broker(observed_epoch=NOW+1))
    def test_stale_ledger(self):
        with self.assertRaises(TaskDenied):review(l=ledger(observed_epoch=NOW-6))
    def test_future_ledger(self):
        with self.assertRaises(TaskDenied):review(l=ledger(observed_epoch=NOW+1))
    def test_identity_principal_revoked(self):
        with self.assertRaises(TaskDenied):review(principal=principal(revoked=True))
    def test_principal_scope_removed(self):
        with self.assertRaises(TaskDenied):review(principal=principal(allowed_paths=('infra/storage.tf',)))
    def test_principal_tool_removed(self):
        with self.assertRaises(TaskDenied):review(principal=principal(allowed_tools=('repo_tree_read',)))
    def test_principal_role_removed(self):
        with self.assertRaises(TaskDenied):review(principal=principal(allowed_roles=('security','compliance')))
    def test_broker_drift_after_first_snapshot(self):
        class Changing(TaskSource):
            def current_broker_scope(self,op,t):
                self.bc+=1
                return broker(revoked=self.bc>1)
        with self.assertRaises(TaskDenied):review(task_source=Changing())
    def test_ledger_drift_after_first_snapshot(self):
        class Changing(TaskSource):
            def current_task_ledger(self,op,t):
                self.lc+=1
                return ledger(ledger_revision=2 if self.lc==1 else 3)
        with self.assertRaises(TaskDenied):review(task_source=Changing())
    def test_principal_drift_after_review(self):
        class Changing(Source):
            def current_principal(self,op):
                self.calls+=1
                return principal() if self.calls<=3 else principal(revoked=True)
        with self.assertRaises(TaskDenied):review(source=Changing())
    def test_source_outage_redacted(self):
        class Down:
            def current_broker_scope(self,*args):raise RuntimeError('SECRET_ACCESS_TOKEN')
            def current_task_ledger(self,*args):return ledger()
        with self.assertRaisesRegex(TaskDenied,'Access denied') as e:review(task_source=Down())
        self.assertNotIn('TOKEN',str(e.exception))
    def test_ledger_outage_redacted(self):
        class Down:
            def current_broker_scope(self,*args):return broker()
            def current_task_ledger(self,*args):raise RuntimeError('secret')
        with self.assertRaises(TaskDenied):review(task_source=Down())
    def test_task_not_in_plan(self):
        p=plan(proposed=(delegate('repository',paths=('infra/storage.tf',)),delegate('security'),delegate('compliance')))
        with self.assertRaises(TaskDenied):review(p=p)
    def test_no_repository_escalation_from_agent(self):
        with self.assertRaises(TaskDenied):review(t=task(path='.github/workflows/build.yml'))
    def test_reject_bad_time_type(self):
        with self.assertRaises(TaskDenied):review(now=True)
    def test_lambda_denies(self):
        self.assertEqual(lambda_handler({'role':'Admin'},None)['decision'],'DENIED')

if __name__=='__main__':unittest.main()
