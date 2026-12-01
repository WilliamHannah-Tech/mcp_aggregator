"""CAMCP-89 fixture tests; NOT live security verification."""
import json
import subprocess
import sys
import unittest
from pydantic import ValidationError
from src.crew_acceptance import (Gate,AcceptanceLedger,AcceptanceDenied,LocalProbe,
    LocalReport,Readiness,GATES,initial_ledger,review_ledger,checked,assert_local_report,lambda_handler)
from src.crew_adversarial import exercise

class CAMCP89Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.local=exercise()
    def test_32_local_probes(self):self.assertEqual(len(self.local.tests),32)
    def test_all_local_probes_pass(self):self.assertEqual(self.local.passed,32)
    def test_local_never_cloud(self):self.assertFalse(self.local.external_services_used)
    def test_local_never_crewai(self):self.assertFalse(self.local.real_crewai_invoked)
    def test_local_never_langgraph(self):self.assertFalse(self.local.real_langgraph_invoked)
    def test_local_never_mcp(self):self.assertFalse(self.local.real_mcp_dispatched)
    def test_local_never_production_certified(self):self.assertFalse(self.local.production_certified)
    def test_local_live_pass_count_zero(self):self.assertEqual(self.local.live_gates_passed,0)
    def test_local_names_unique(self):self.assertEqual(len({v.name for v in self.local.tests}),32)
    def test_local_ids_unique(self):self.assertEqual([v.gate_id for v in self.local.tests],['S%02d'%j for j in range(1,33)])
    def test_local_sample_denied(self):self.assertGreaterEqual(sum(v.observed=='DENY' for v in self.local.tests),15)
    def test_local_has_actual_orchestration_review(self):self.assertTrue(self.local.tests[0].passed)
    def test_local_has_parallel_quota(self):self.assertTrue(self.local.tests[-1].passed)
    def test_local_no_secret_text(self):
        result=self.local.model_dump_json()
        for key in ('AKIAABCDEFGHIJKLMNOP','public_read = true','Subject_123','AWS_SECRET_ACCESS_KEY'):
            with self.subTest(key=key):self.assertNotIn(key,result)
    def test_local_roundtrip(self):self.assertEqual(LocalReport.model_validate_json(self.local.model_dump_json()),self.local)
    def test_exact_32_gate_catalog(self):self.assertEqual(len(GATES),32)
    def test_all_gate_ids_unique(self):self.assertEqual(len({g[0] for g in GATES}),32)
    def test_all_gate_text_unique(self):self.assertEqual(len({g[2] for g in GATES}),32)
    def test_initial_staging_32_not_run(self):self.assertEqual(sum(g.status=='NOT_RUN' for g in initial_ledger().gates),32)
    def test_dev_environment(self):self.assertTrue(all(g.environment=='DEV' for g in initial_ledger('DEV').gates))
    def test_review_not_certified(self):self.assertFalse(review_ledger(initial_ledger()).production_certified)
    def test_review_0_pass(self):self.assertEqual(review_ledger(initial_ledger()).passing_records,0)
    def test_review_staging(self):self.assertEqual(review_ledger(initial_ledger()).environment,'STAGING')
    def test_review_no_external_provenance(self):self.assertFalse(review_ledger(initial_ledger()).external_provenance_verified)
    def test_review_no_signatures(self):self.assertFalse(review_ledger(initial_ledger()).independent_signatures_verified)
    def test_review_no_cloud_proof(self):self.assertFalse(review_ledger(initial_ledger()).actual_cloud_tests_verified)
    def test_live_gate_pin(self):self.assertEqual(initial_ledger().gates[0].objective,GATES[0][2])
    def test_wrong_gate_count(self):
        x=initial_ledger()
        with self.assertRaises(ValidationError):AcceptanceLedger(gates=x.gates[:-1])
    def test_wrong_gate_order(self):
        x=initial_ledger();v=list(x.gates);v[0],v[1]=v[1],v[0]
        with self.assertRaises(ValidationError):AcceptanceLedger(gates=tuple(v))
    def test_gate_objective_mutation(self):
        x=initial_ledger();v=list(x.gates);v[0]=v[0].model_copy(update={'objective':'Forged gate verified'})
        with self.assertRaises(ValidationError):AcceptanceLedger(gates=tuple(v))
    def test_extra_gate_field(self):
        with self.assertRaises(ValidationError):Gate.model_validate({**initial_ledger().gates[0].model_dump(),'sudo':True})
    def test_forged_hidden_gate_field(self):
        x=initial_ledger();v=list(x.gates);v[0]=v[0].model_copy(update={'token':'abc'});y=x.model_copy(update={'gates':tuple(v)})
        with self.assertRaises(AcceptanceDenied):review_ledger(y)
    def test_forged_hidden_ledger_field(self):
        with self.assertRaises(AcceptanceDenied):review_ledger(initial_ledger().model_copy(update={'certified':True}))
    def test_gate_environment_mismatch(self):
        x=initial_ledger();v=list(x.gates);v[0]=v[0].model_copy(update={'environment':'DEV'})
        with self.assertRaises(ValidationError):AcceptanceLedger(gates=tuple(v))
    def test_wrong_gate_owner(self):
        x=initial_ledger();v=list(x.gates);v[0]=v[0].model_copy(update={'owner':'FINOPS'})
        with self.assertRaises(ValidationError):AcceptanceLedger(gates=tuple(v))
    def test_no_evidence_on_not_run(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],evidence_ref='a/b/c')
    def test_pass_missing_evidence_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS')
    def test_pass_missing_reviewer_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS',evidence_ref='evidence/item')
    def test_pass_missing_digest_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS',evidence_ref='evidence/item',reviewer_ref='SecurityReviewer')
    def test_pass_missing_epoch_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS',evidence_ref='evidence/item',reviewer_ref='SecurityReviewer',evidence_sha256='a'*64)
    def test_pass_valid_metadata_not_verified(self):
        x=initial_ledger();v=list(x.gates)
        v[0]=v[0].model_copy(update={'status':'PASS','evidence_ref':'evidence/live-case','reviewer_ref':'SecurityReviewer','evidence_sha256':'a'*64,'observed_epoch':1})
        y=AcceptanceLedger(gates=tuple(v));r=review_ledger(y)
        self.assertEqual(r.passing_records,1);self.assertFalse(r.production_certified)
    def test_all_synthetic_pass_not_certified(self):
        x=initial_ledger()
        new=tuple(g.model_copy(update={'status':'PASS','evidence_ref':'evidence/case-%s'%g.gate_id,
           'reviewer_ref':'SecurityReviewer','evidence_sha256':'a'*64,'observed_epoch':100}) for g in x.gates)
        r=review_ledger(AcceptanceLedger(gates=new))
        self.assertTrue(r.all_records_marked_pass);self.assertEqual(r.passing_records,32);self.assertFalse(r.production_certified)
    def test_sensitive_ref_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS',evidence_ref='secret/token',reviewer_ref='SecurityReviewer',evidence_sha256='a'*64,observed_epoch=1)
    def test_bearer_ref_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='S01',owner='IDENTITY',objective=GATES[0][2],status='PASS',evidence_ref='evidence/bearer',reviewer_ref='SecurityReviewer',evidence_sha256='a'*64,observed_epoch=1)
    def test_prompt_field_in_ledger_denied(self):
        with self.assertRaises(ValidationError):AcceptanceLedger.model_validate({**initial_ledger().model_dump(),'model_prompt':'secret'})
    def test_local_probe_forgery(self):
        y=self.local.tests[0].model_copy(update={'aws_access_key':'secret'})
        with self.assertRaises(AcceptanceDenied):assert_local_report((y,))
    def test_local_probe_fail_denied(self):
        x=LocalProbe(gate_id='S01',name='test_case',expected='DENY',observed='ACCEPT',passed=False)
        with self.assertRaises(AcceptanceDenied):assert_local_report((x,))
    def test_local_probe_empty_denied(self):
        with self.assertRaises(AcceptanceDenied):assert_local_report(())
    def test_forged_probe_true_on_denied_mismatch(self):
        with self.assertRaises(ValidationError):LocalProbe(gate_id='S01',name='forged',expected='DENY',observed='ACCEPT',passed=True)
    def test_duplicate_probe_ids_denied(self):
        p=self.local.tests[0]
        with self.assertRaises(AcceptanceDenied):assert_local_report((p,p))
    def test_report_fake_counts_denied(self):
        with self.assertRaises(ValidationError):LocalReport.model_validate({**self.local.model_dump(),'passed':999})
    def test_handler_denies(self):self.assertEqual(lambda_handler({'certified':True},None)['decision'],'DENIED')
    def test_readiness_roundtrip(self):
        x=review_ledger(initial_ledger());self.assertEqual(Readiness.model_validate_json(x.model_dump_json()),x)
    def test_expected_local_positive_and_negative(self):
        self.assertTrue(any(g.expected=='DENY' for g in self.local.tests))
        self.assertTrue(any(g.expected=='INVARIANT' for g in self.local.tests))

if __name__=='__main__':unittest.main()
