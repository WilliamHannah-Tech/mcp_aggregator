import unittest
from pydantic import ValidationError
from src.security_acceptance import (GATES,SecurityGate,SecurityLedger,EvidenceDenied,initial_ledger,review_ledger,lambda_handler)

class Tests(unittest.TestCase):
    def test_init(self):self.assertEqual(len(initial_ledger().gates),32)
    def test_default_review(self):self.assertEqual(review_ledger(initial_ledger()).not_run_records,32)
    def test_not_certified(self):
        r=review_ledger(initial_ledger());self.assertFalse(any((r.production_certified,r.signed_evidence_authenticated,r.cloud_tests_executed,r.enterprise_bypass_verified)))
    def test_env_dev(self):self.assertEqual(review_ledger(initial_ledger('DEV')).gate_count,32)
    def test_wrong_gate_order(self):
        a=initial_ledger().gates
        with self.assertRaises(ValidationError):SecurityLedger(gates=(a[1],a[0])+a[2:])
    def test_missing_gate(self):
        with self.assertRaises(ValidationError):SecurityLedger(gates=initial_ledger().gates[:-1])
    def test_modified_gate_objective(self):
        a=initial_ledger().gates
        with self.assertRaises(ValidationError):SecurityLedger(gates=(a[0].model_copy(update={'objective':'changed'}),)+a[1:])
    def test_modified_owner(self):
        a=initial_ledger().gates
        with self.assertRaises(ValidationError):SecurityLedger(gates=(a[0].model_copy(update={'owner':'SECURITY'}),)+a[1:])
    def test_pass_without_evidence(self):
        with self.assertRaises(ValidationError):SecurityGate.model_validate({**initial_ledger().gates[0].model_dump(),'status':'PASS'})
    def test_pass_structurally(self):
        a=initial_ledger().gates
        g=a[0].model_copy(update={'status':'PASS','evidence_ref':'s3://protected-proof/a1','evidence_sha256':'a'*64,'reviewer_ref':'Reviewer_123','observed_epoch':1800000000})
        r=review_ledger(SecurityLedger(gates=(g,)+a[1:]));self.assertEqual(r.pass_records,1);self.assertFalse(r.production_certified)
    def test_all_self_report_pass_still_no_certification(self):
        a=initial_ledger().gates
        g=tuple(x.model_copy(update={'status':'PASS','evidence_ref':'s3://protected-proof/a1','evidence_sha256':'a'*64,'reviewer_ref':'Reviewer_123','observed_epoch':1800000000}) for x in a)
        r=review_ledger(SecurityLedger(gates=g));self.assertEqual(r.pass_records,32);self.assertFalse(r.production_certified)
    def test_nonpass_asserts_no_evidence(self):
        with self.assertRaises(ValidationError):SecurityGate.model_validate({**initial_ledger().gates[0].model_dump(),'status':'BLOCKED','evidence_ref':'s3://fake'})
    def test_secret_path_rejected(self):
        with self.assertRaises(ValidationError):SecurityGate.model_validate({**initial_ledger().gates[0].model_dump(),'status':'PASS','evidence_ref':'s3://secret-keys/proof','evidence_sha256':'a'*64,'reviewer_ref':'Reviewer_123','observed_epoch':1800000000})
    def test_forged_nested_control(self):
        l=initial_ledger();g=l.gates[0].model_copy(update={'is_admin':True});l=l.model_copy(update={'gates':(g,)+l.gates[1:]})
        with self.assertRaises(EvidenceDenied):review_ledger(l)
    def test_forged_outer(self):
        with self.assertRaises(EvidenceDenied):review_ledger(initial_ledger().model_copy(update={'released':True}))
    def test_wrong_environment(self):
        l=initial_ledger();g=l.gates[0].model_copy(update={'environment':'DEV'})
        with self.assertRaises(ValidationError):SecurityLedger(gates=(g,)+l.gates[1:])
    def test_unknown_field(self):
        with self.assertRaises(ValidationError):SecurityGate.model_validate({**initial_ledger().gates[0].model_dump(),'signature_verified':True})
    def test_no_cloud_handler(self):self.assertEqual(lambda_handler({},None)['decision'],'DENIED')

if __name__=='__main__':unittest.main()
