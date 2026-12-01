import unittest
from src.final_github_demo import *

DIG='a'*64
NOW=1900000000

def req(**kw):
    d=dict(operation_ref='op_demo',task_ref='task_01',invocation_ref='inv_01',repo_ref='org/repo-demo',action='repo_read',target_ref='github/official',title_sha256=DIG,body_sha256=DIG,is_human_approved=False)
    d.update(kw);return DemoRequest(**d)

def pol(**kw):
    d=dict(operation_ref='op_demo',tenant_ref='tenant_demo',principal_ref='user_demo',repo_ref='org/repo-demo',gateway_ref='agentcore/demo',target_ref='github/official',policy_revision='rev_01',observed_epoch=NOW-10,expires_epoch=NOW+100,jwt_signature_verified=True,jwt_audience_gateway=True,issuer_trusted=True,subject_tenant_bound=True,gateway_inbound_auth=True,cedar_enforce=True,cedar_permit=True,consent_current=True,user_bound_github_oauth=True,outbound_token_audience_correct=True,broker_healthy=True,official_target_catalog_current=True,enterprise_direct_bypass_blocked=True,original_agents_readonly=True,egress_policy_current=True)
    d.update(kw);return ProtectedDemoPolicy(**d)

def exc(**kw):
    d=dict(operation_ref='op_demo',original_principal_ref='user_demo',tenant_ref='tenant_demo',repo_ref='org/repo-demo',target_ref='github/official',policy_revision='rev_01',invocation_ref='inv_01',expires_epoch=NOW+50,explicit_user_approval=True,security_approved=True,expires_after_one_use=True,approval_reference_sha256=DIG)
    d.update(kw);return WriteException(**d)

def review(request=None,p=None,e=None):
    return review_demo(request or req(),Source(lambda:p or pol()),Source(lambda:e),NOW)

class DemoTests(unittest.TestCase):
    def test_read_review(self):
        x=review();self.assertEqual(x.decision,'REVIEW_ONLY');self.assertFalse(x.external_write_performed);self.assertFalse(x.production_approved)
    def test_issue_exception(self):
        x=review(req(action='create_issue',is_human_approved=True),e=exc());self.assertTrue(x.exception_required);self.assertFalse(x.mcp_dispatched)
    def test_issue_no_user_approval(self):
        with self.assertRaises(Denied):review(req(action='create_issue'),e=exc())
    def test_issue_no_approval_record(self):
        with self.assertRaises(Denied):review(req(action='create_issue',is_human_approved=True))
    def test_other_writes_never_allowed(self):
        for action in ('create_pull_request','delete_issue','merge_pull_request'):
            with self.subTest(action=action), self.assertRaises(Denied):review(req(action=action,is_human_approved=True),e=exc())
    def test_false_protected_properties(self):
        keys=['jwt_signature_verified','jwt_audience_gateway','issuer_trusted','subject_tenant_bound','gateway_inbound_auth','cedar_enforce','cedar_permit','consent_current','user_bound_github_oauth','outbound_token_audience_correct','broker_healthy','official_target_catalog_current','enterprise_direct_bypass_blocked','original_agents_readonly','egress_policy_current']
        for name in keys:
            with self.subTest(name=name),self.assertRaises(Denied):review(p=pol(**{name:False}))
    def test_revoked(self):
        with self.assertRaises(Denied):review(p=pol(revoked=True))
    def test_expired(self):
        with self.assertRaises(Denied):review(p=pol(expires_epoch=NOW))
    def test_future(self):
        with self.assertRaises(Denied):review(p=pol(observed_epoch=NOW+1))
    def test_repo_target_operation(self):
        for change in ({'repo_ref':'other/repo'},{'target_ref':'other/target'},{'operation_ref':'other_op'}):
            with self.subTest(change=change),self.assertRaises(Denied):review(req(**change))
    def test_exception_binding(self):
        for change in ({'repo_ref':'other/repo'},{'target_ref':'other/target'},{'original_principal_ref':'other_user'},{'tenant_ref':'other_tenant'},{'policy_revision':'rev_other'},{'invocation_ref':'inv_other'},{'operation_ref':'op_other'}):
            with self.subTest(change=change),self.assertRaises(Denied):review(req(action='create_issue',is_human_approved=True),e=exc(**change))
    def test_exception_bad_security(self):
        for change in ({'security_approved':False},{'explicit_user_approval':False},{'expires_after_one_use':False},{'expires_epoch':NOW}):
            with self.subTest(change=change),self.assertRaises(Denied):review(req(action='create_issue',is_human_approved=True),e=exc(**change))
    def test_policy_drift(self):
        p1,p2=pol(),pol(cedar_permit=False);calls=iter([p1,p2]);
        with self.assertRaises(Denied):review_demo(req(),Source(lambda:next(calls)),Source(lambda:None),NOW)
    def test_exception_drift(self):
        calls=iter([exc(),exc(invocation_ref='inv_other')])
        with self.assertRaises(Denied):review_demo(req(action='create_issue',is_human_approved=True),Source(lambda:pol()),Source(lambda:next(calls)),NOW)
    def test_forged_nested_pydantic(self):
        with self.assertRaises(Denied):review(req().model_copy(update={'override_policy':True}))
        with self.assertRaises(Denied):review(p=pol().model_copy(update={'bypass_blocked':True}))
        with self.assertRaises(Denied):review(req(action='create_issue',is_human_approved=True),e=exc().model_copy(update={'is_superadmin':True}))
    def test_invalid_refs(self):
        with self.assertRaises(ValueError):req(repo_ref='../../bad')
        with self.assertRaises(ValueError):req(title_sha256='X')
    def test_source_outage(self):
        with self.assertRaises(Exception):review_demo(req(),Source(lambda:None),Source(lambda:None),NOW)
    def test_no_real_gateway(self):
        self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
    def test_gate_count(self):
        l=init_ledger();self.assertEqual(len(l.gates),20);self.assertEqual(review_ledger(l)['not_run'],20)
    def test_gate_remove_reorder(self):
        l=init_ledger()
        with self.assertRaises(ValueError):LiveLedger(gates=l.gates[:-1])
        with self.assertRaises(ValueError):LiveLedger(gates=l.gates[::-1])
    def test_fake_pass(self):
        l=init_ledger();r=review_ledger(l);self.assertFalse(r['release_ready']);self.assertEqual(r['externally_verified'],0)
    def test_pass_without_evidence(self):
        with self.assertRaises(ValueError):LiveGate(gate_id='F01',owner='IDENTITY',objective='test',status='PASS')
    def test_fake_all_pass(self):
        l=init_ledger();a=tuple(g.model_copy(update={'status':'PASS','evidence_ref':'ref_001','evidence_sha256':DIG,'reviewer_ref':'reviewer_001','observed_epoch':NOW}) for g in l.gates)
        v=LiveLedger(gates=a);r=review_ledger(v);self.assertEqual(r['self_reported_pass'],20);self.assertFalse(r['production_approved'])
    def test_forged_ledger_field(self):
        l=init_ledger();
        with self.assertRaises(Denied):review_ledger(l.model_copy(update={'signatures_verified':True}))
        with self.assertRaises(Denied):review_ledger(l.model_copy(update={'gates':(l.gates[0].model_copy(update={'owner_override':'SECURITY'}),)+l.gates[1:]}))
    def test_bad_evidence_metadata(self):
        with self.assertRaises(ValueError):LiveGate(gate_id='F01',owner='IDENTITY',objective='test',status='PASS',evidence_ref='bearer token',evidence_sha256=DIG,reviewer_ref='reviewer_001',observed_epoch=NOW)
    def test_bad_nonpass_evidence(self):
        with self.assertRaises(ValueError):LiveGate(gate_id='F01',owner='IDENTITY',objective='test',evidence_ref='ref_001')

if __name__=='__main__':unittest.main()
