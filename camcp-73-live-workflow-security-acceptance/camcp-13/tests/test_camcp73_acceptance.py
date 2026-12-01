"""CAMCP-73 evidence schema and synthetic attacks; not a cloud acceptance test."""
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from workflows.live_acceptance import GATES,Gate,Ledger,template,trusted,review,safe_read,safe_write,safe_raw,offline

class TestCAMCP73(unittest.TestCase):
    def setUp(self):self.l=template()
    def test_gate_count(self):self.assertEqual(len(GATES),32)
    def test_ids_unique(self):self.assertEqual(len(set(x[0] for x in GATES)),32)
    def test_exact_gate_order(self):self.assertEqual([x.gate_id for x in self.l.gates],[x[0] for x in GATES])
    def test_all_initial_not_run(self):self.assertTrue(all(g.state=='NOT_RUN' for g in self.l.gates))
    def test_no_live_success(self):self.assertEqual(review(self.l)['counts']['PASS'],0)
    def test_incomplete(self):self.assertFalse(review(self.l)['structurally_complete'])
    def test_production_false(self):self.assertFalse(review(self.l)['production_certified'])
    def test_signatures_not_checked(self):self.assertFalse(review(self.l)['signature_cryptographically_verified'])
    def test_no_actual_aws(self):self.assertFalse(review(self.l)['actual_step_functions_verified'])
    def test_no_github_write(self):self.assertFalse(review(self.l)['actual_github_write_verified'])
    def test_env_staging(self):self.assertEqual(template('STAGING').environment,'STAGING')
    def test_env_prod_forbidden(self):
        with self.assertRaises(ValidationError):template('PROD')
    def test_gate_name_forgery(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W01',name='changed',expected='EVIDENCE')
    def test_gate_expected_forgery(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='ALLOW')
    def test_gate_unknown(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W33',name='fake',expected='DENY')
    def test_unrun_observed_forbidden(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W01',name=GATES[0][1],expected='EVIDENCE',observed='EVIDENCE')
    def test_pass_needs_evidence(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='PASS')
    def test_pass_wrong_observed(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='PASS',observed='ALLOW',duration_ms=10,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/dev001')
    def test_pass_valid_structure(self):
        g=Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='PASS',observed='DENY',duration_ms=10,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/dev001')
        self.assertEqual(g.state,'PASS')
    def test_missing_evidence_ref(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='PASS',observed='DENY',duration_ms=10,reviewer_ref='review/test01',environment_ref='env/dev001')
    def test_bad_duration(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='PASS',observed='DENY',duration_ms=-10,evidence_ref='logs/test0001',reviewer_ref='review/test01',environment_ref='env/dev001')
    def test_fail_requires_observation(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='FAIL')
    def test_fail_is_recordable(self):
        self.assertEqual(Gate(gate_id='W02',name=GATES[1][1],expected='DENY',state='FAIL',observed='ALLOW',duration_ms=9,evidence_ref='logs/test0001').state,'FAIL')
    def test_blocked_cannot_claim_evidence(self):
        with self.assertRaises(ValidationError):Gate(gate_id='W01',name=GATES[0][1],expected='EVIDENCE',state='BLOCKED',evidence_ref='logs/test0001')
    def test_missing_gate(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates[:-1])
    def test_reorder_gate(self):
        with self.assertRaises(ValidationError):Ledger(gates=(self.l.gates[1],self.l.gates[0])+self.l.gates[2:])
    def test_duplicate_gate(self):
        with self.assertRaises(ValidationError):Ledger(gates=(self.l.gates[0],)+self.l.gates[:-1])
    def test_bad_schema_version(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates,schema_version='camcp73.workflow-live.v0')
    def test_extra_ledger_field(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates,production_certified=True)
    def test_forged_copy_ledger(self):
        with self.assertRaises(ValueError):trusted(self.l.model_copy(update={'production_certified':True}))
    def test_forged_copy_gate(self):
        g=self.l.gates[0].model_copy(update={'pass_override':True})
        with self.assertRaises(ValueError):trusted(self.l.model_copy(update={'gates':(g,)+self.l.gates[1:]}))
    def test_token_redaction_raw(self):
        for raw in (b'Bearer SECRET',b'github_pat_abcdefghijkl',b'access_token:xxx',b'taskToken:raw'):
            with self.subTest(raw=raw[:5]),self.assertRaises(ValueError):safe_raw(raw)
    def test_oversized_raw(self):
        with self.assertRaises(ValueError):safe_raw(b'x'*250001)
    def test_evidence_ref_with_secret(self):
        with self.assertRaises(ValidationError):Ledger(gates=self.l.gates,signed_evidence_ref='Bearer_SECRETEXAMPLE')
    def test_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'ledger.json';safe_write(p,self.l.model_dump(mode='json'))
            self.assertEqual(safe_read(p),self.l)
    def test_synthetic_all_pass_structural_not_proof(self):
        gates=tuple(Gate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=10,evidence_ref=f'logs/{i}0000',reviewer_ref='review/test01',environment_ref='env/dev001') for i,n,e in GATES)
        l=Ledger(gates=gates,independent_security_reviewer='reviewer/security001',signed_evidence_ref='signature/review001')
        r=review(l)
        self.assertTrue(r['structurally_complete']);self.assertFalse(r['production_certified']);self.assertFalse(r['evidence_authenticity_verified'])
    def test_full_pass_missing_review_incomplete(self):
        gates=tuple(Gate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=10,evidence_ref=f'logs/{i}0000',reviewer_ref='review/test01',environment_ref='env/dev001') for i,n,e in GATES)
        self.assertFalse(review(Ledger(gates=gates))['structurally_complete'])
    def test_offline_coverage(self):
        data=offline();self.assertEqual(data['total'],18);self.assertEqual(data['passed'],18)
    def test_offline_never_cloud(self):
        data=offline();self.assertFalse(data['actual_aws_calls']);self.assertFalse(data['actual_github_calls'])
    def test_offline_cases_unique(self):
        cases=offline()['scenarios'];self.assertEqual(len(set(x['case'] for x in cases)),len(cases))
    def test_offline_no_credentials(self):
        data=offline();safe_raw(str(data).encode())

if __name__=='__main__':unittest.main()
