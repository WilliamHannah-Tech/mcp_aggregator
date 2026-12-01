import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.agent_ii.cedar_operator import (CONTROLS,RUBRIC,Control,Score,Manifest,template,review,save,load,DANGER)
from src.agent_ii.cedar_acceptance import template as live_template,Gate,Ledger,GATES

R='audit/security/CAMCP-66-01'

class TestCedarOperator(unittest.TestCase):
    def setUp(self):
        self.m=template(); self.live=live_template()
    def test_template(self):
        self.assertEqual(len(self.m.controls),20)
        self.assertEqual(len(self.m.defense),8)
        self.assertEqual(sum(x for _,x in RUBRIC),100)
        self.assertTrue(all(x.status=='NOT_RUN' for x in self.m.controls))
    def test_default_incomplete(self):
        x=review(self.m,self.live)
        self.assertFalse(x['handoff_structurally_complete'])
        self.assertFalse(x['production_certified'])
        self.assertEqual(x['operator_counts']['NOT_RUN'],20)
        self.assertEqual(x['cedar_live_counts']['NOT_RUN'],26)
    def test_missing_control(self):
        with self.assertRaises(ValueError):review(self.m.model_copy(update={'controls':self.m.controls[:-1]}),self.live)
    def test_missing_reordered_repeated(self):
        for v in (self.m.controls[:-1],self.m.controls[::-1],self.m.controls[:-1]+(self.m.controls[0],)):
            with self.subTest(v=len(v)),self.assertRaises(ValidationError):
                Manifest.model_validate({**self.m.model_dump(),'controls':[x.model_dump() for x in v]})
    def test_unknown_control(self):
        with self.assertRaises(ValidationError):Control(id='unreviewed_external_tool')
    def test_pass_without_evidence(self):
        with self.assertRaises(ValidationError):Control(id=CONTROLS[0],status='PASS')
    def test_pass_requires_both(self):
        with self.assertRaises(ValidationError):Control(id=CONTROLS[0],status='PASS',evidence_ref=R)
        self.assertEqual(Control(id=CONTROLS[0],status='PASS',evidence_ref=R,reviewer_ref=R).status,'PASS')
    def test_not_run_no_evidence(self):
        with self.assertRaises(ValidationError):Control(id=CONTROLS[0],evidence_ref=R)
    def test_reference_secret(self):
        for v in ('ghp_abcdefghijklmnopqrstuvwxyz123','Bearer somevalue','password:foobar','short','x'*200):
            with self.subTest(v=v[:10]),self.assertRaises(ValidationError):Control(id=CONTROLS[0],status='PASS',evidence_ref=v,reviewer_ref=R)
    def test_defense_bounds(self):
        with self.assertRaises(ValidationError):Score(section=RUBRIC[0][0],points=16,examiner_ref=R,evidence_ref=R)
    def test_exam_positive_needs_evidence(self):
        with self.assertRaises(ValidationError):Score(section=RUBRIC[0][0],points=5)
    def test_score_unknown(self):
        with self.assertRaises(ValidationError):Score(section='fabricated',points=0)
    def test_exam_order(self):
        with self.assertRaises(ValidationError):Manifest.model_validate({**self.m.model_dump(),'defense':[x.model_dump() for x in self.m.defense[::-1]]})
    def test_defense_80_not_enough_without_signatures(self):
        scores=[Score(section=k,points=v,examiner_ref=R,evidence_ref=R) for k,v in RUBRIC]
        m=self.m.model_copy(update={'defense':tuple(scores),'student_ref':R})
        self.assertTrue(review(m,self.live)['defense_paperwork_complete'])
        self.assertFalse(review(m,self.live)['handoff_structurally_complete'])
    def test_all_fabricated_paperwork_still_never_certified(self):
        controls=tuple(Control(id=k,status='PASS',evidence_ref=R,reviewer_ref=R) for k in CONTROLS)
        scores=tuple(Score(section=k,points=v,examiner_ref=R,evidence_ref=R) for k,v in RUBRIC)
        m=self.m.model_copy(update={'controls':controls,'defense':scores,'student_ref':R,
           'independent_security_reviewer':R,'signed_security_evidence_ref':R,'change_ticket_ref':R})
        gates=tuple(Gate(gate_id=k,name=n,expected=e,state='PASS',observed=e,duration_ms=20,
                    evidence_ref=R,reviewer_ref=R,environment_ref=R) for k,n,e in GATES)
        l=Ledger(gates=gates,independent_security_reviewer=R,signed_evidence_ref=R)
        result=review(m,l)
        self.assertTrue(result['handoff_structurally_complete'])
        for flag in ('production_certified','signature_cryptographically_verified','evidence_authenticity_verified','aws_calls_performed','live_tests_performed_by_this_tool'):
            self.assertFalse(result[flag])
    def test_environment_mismatch(self):
        self.assertFalse(review(self.m,live_template('STAGING'))['environment_matches_live_ledger'])
    def test_forged_model_copy_extra(self):
        for obj in (self.m.model_copy(update={'admin_override':True}),):
            with self.assertRaises(ValueError):review(obj,self.live)
        forged=self.m.controls[0].model_copy(update={'issuer':'synthetic'})
        with self.assertRaises(ValueError):review(self.m.model_copy(update={'controls':(forged,)+self.m.controls[1:]}),self.live)
        forged_score=self.m.defense[0].model_copy(update={'bypass':True})
        with self.assertRaises(ValueError):review(self.m.model_copy(update={'defense':(forged_score,)+self.m.defense[1:]}),self.live)
    def test_json_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'operator.json'
            save(path,self.m.model_dump(mode='json'))
            self.assertEqual(load(path),self.m)
    def test_secret_written_denied(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):save(Path(t)/'x.json',{'secret':'Bearer abcdef'})
    def test_garbage_input(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'x.json';path.write_text('not json')
            with self.assertRaises(Exception):load(path)
    def test_invalid_schema(self):
        with self.assertRaises(ValidationError):Manifest.model_validate({**self.m.model_dump(),'schema_version':'v2'})
    def test_incorrect_roles_and_evidence_flags_never_true(self):
        o=review(self.m,self.live)
        self.assertFalse(o['reviewer_identity_verified'])
        self.assertEqual(o['review_mode'],'STRUCTURAL_REVIEW_ONLY')
        self.assertEqual(o['exam_points'],0)

if __name__=='__main__':unittest.main()
