import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.agent_ii.cedar_acceptance import (GATES,Gate,Ledger,template,review,trusted,
                                            safe_raw,safe_write,safe_read,offline)

class CedarAcceptanceTests(unittest.TestCase):
    def setUp(self):self.l=template()
    def test_catalog_has_twenty_six_unique(self):self.assertEqual(len(GATES),26);self.assertEqual(len({x[0] for x in GATES}),26)
    def test_all_initial_not_run(self):self.assertTrue(all(x.state=='NOT_RUN' for x in self.l.gates))
    def test_review_incomplete(self):
        x=review(self.l);self.assertEqual(x['counts']['NOT_RUN'],26);self.assertFalse(x['production_certified'])
    def test_not_live(self):
        r=review(self.l);self.assertFalse(r['actual_cedar_calls'] if 'actual_cedar_calls' in r else r['cedar_enforce_verified'])
    def test_template_staging(self):self.assertEqual(template('STAGING').environment,'STAGING')
    def test_template_bad_environment(self):
        with self.assertRaises(ValidationError):template('PROD')
    def test_pass_requires_observation(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',state='PASS')
    def test_pass_mismatch_denied(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C02',name=GATES[1][1],expected='DENY',state='PASS',observed='ALLOW',duration_ms=1,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/test001')
    def test_pass_valid_structural(self):
        g=Gate(gate_id='C02',name=GATES[1][1],expected='DENY',state='PASS',observed='DENY',duration_ms=1,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/test001')
        self.assertEqual(g.state,'PASS')
    def test_forged_expected(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C02',name=GATES[1][1],expected='ALLOW')
    def test_forged_name(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C02',name='pretend_allow',expected='DENY')
    def test_missing_gate(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates[:-1])
    def test_reordered_gate(self):
        gates=(self.l.gates[1],self.l.gates[0])+self.l.gates[2:]
        with self.assertRaises(ValidationError):Ledger(gates=gates)
    def test_duplicate_gate(self):
        with self.assertRaises(ValidationError):Ledger(gates=(self.l.gates[0],)+self.l.gates[:-1])
    def test_wrong_schema(self):
        with self.assertRaises(ValidationError):Ledger(schema_version='camcp65.live.v0',gates=self.l.gates)
    def test_no_prod_environment(self):
        with self.assertRaises(ValidationError):Ledger(environment='PROD',gates=self.l.gates)
    def test_unrun_observation(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',observed='ALLOW')
    def test_blocked_evidence(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',state='BLOCKED',evidence_ref='logs/test0001')
    def test_failed_requires_observed(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',state='FAIL')
    def test_failed_can_record_denial(self):
        g=Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',state='FAIL',observed='DENY',duration_ms=12,evidence_ref='logs/test0001')
        self.assertEqual(g.state,'FAIL')
    def test_bad_duration(self):
        with self.assertRaises(ValidationError):Gate(gate_id='C01',name=GATES[0][1],expected='ALLOW',state='PASS',observed='ALLOW',duration_ms=-1,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/test001')
    def test_bad_reference(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates,signed_evidence_ref='https://x?token=secret')
    def test_no_secrets(self):
        for secret in (b'Bearer abcdef',b'github_pat_12345678',b'access_token: abc',b'eyJabcdefghijklmno.more.stuff'):
            with self.subTest(secret=secret[:5]),self.assertRaises(ValueError):safe_raw(secret)
    def test_max_size(self):
        with self.assertRaises(ValueError):safe_raw(b'A'*200001)
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'ledger.json';safe_write(p,self.l.model_dump(mode='json'))
            self.assertEqual(safe_read(p),self.l)
    def test_extra_fields_rejected(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates,admin_override=True)
    def test_model_copy_ledger_extra(self):
        with self.assertRaises(ValueError):trusted(self.l.model_copy(update={'production_certified':True}))
    def test_model_copy_gate_extra(self):
        g=self.l.gates[0].model_copy(update={'fake_pass':True})
        with self.assertRaises(ValueError):trusted(self.l.model_copy(update={'gates':(g,)+self.l.gates[1:]}))
    def test_structural_completion_not_certification(self):
        gates=tuple(Gate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=8,evidence_ref=f'logs/{i}0000',reviewer_ref=f'review/{i}000',environment_ref='env/dev0000') for i,n,e in GATES)
        l=Ledger(gates=gates,independent_security_reviewer='reviewer/sec001',signed_evidence_ref='signatures/ref001')
        r=review(l);self.assertTrue(r['structurally_complete']);self.assertFalse(r['production_certified']);self.assertFalse(r['evidence_authenticity_verified'])
    def test_signoff_missing_incomplete(self):
        gates=tuple(Gate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=8,evidence_ref=f'logs/{i}0000',reviewer_ref='review/sec001',environment_ref='env/dev0000') for i,n,e in GATES)
        self.assertFalse(review(Ledger(gates=gates))['structurally_complete'])
    def test_offline_count_and_mode(self):
        x=offline();self.assertEqual(x['total'],18);self.assertEqual(x['passed'],18);self.assertFalse(x['actual_aws_calls']);self.assertFalse(x['live_security_acceptance_complete'])
    def test_offline_negative_cases(self):self.assertGreaterEqual(sum('outage' in x['case'] for x in offline()['scenarios']),3)
    def test_offline_contains_queue(self):self.assertTrue(any('queue' in x['case'] for x in offline()['scenarios']))
    def test_unique_synthetic_case_names(self):
        x=offline()['scenarios'];self.assertEqual(len({v['case'] for v in x}),len(x))
    def test_no_identity_leak(self):
        raw=json.dumps(offline());self.assertNotIn('user_123',raw);self.assertNotIn('tenant_123',raw)

if __name__=='__main__':unittest.main()
