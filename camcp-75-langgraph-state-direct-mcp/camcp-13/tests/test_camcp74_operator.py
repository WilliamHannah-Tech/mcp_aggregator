import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.workflows.workflow_operator import *
from src.workflows.live_acceptance import template as live_template, Gate, GATES, Ledger

ER='evidence/camcp74/check_0001'
RR='reviewer/security_team_0001'
ENV='environment/dev_account_001'

def completed_controls():
    return tuple(Control(control_id=i,name=n,state='PASS',evidence_ref=ER,reviewer_ref=RR,environment_ref=ENV) for i,n in CONTROLS)
def completed_grades():
    return tuple(Grade(section=s,max_points=p,earned=p,examiner_ref=RR,defense_evidence_ref=ER) for s,p in SECTIONS)
def completed_live():
    return Ledger(gates=tuple(Gate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=10,evidence_ref=ER,reviewer_ref=RR,environment_ref=ENV) for i,n,e in GATES),independent_security_reviewer=RR,signed_evidence_ref=ER)

class OperatorTests(unittest.TestCase):
    def test_control_count(self):self.assertEqual(len(CONTROLS),24)
    def test_grade_count(self):self.assertEqual(len(SECTIONS),8)
    def test_grade_total(self):self.assertEqual(sum(x[1] for x in SECTIONS),100)
    def test_default(self):self.assertEqual(len(template().controls),24)
    def test_staging(self):self.assertEqual(template('STAGING').environment,'STAGING')
    def test_pending_review(self):self.assertFalse(review(template(),live_template())['structurally_complete'])
    def test_pending_has_zero_grade(self):self.assertEqual(review(template(),live_template())['student_score'],0)
    def test_no_production_claim(self):self.assertFalse(review(template(),live_template())['production_certified'])
    def test_pending_live_32(self):self.assertEqual(review(template(),live_template())['live_gate_total'],32)
    def test_pending_operator_24(self):self.assertEqual(review(template(),live_template())['operator_counts']['NOT_RUN'],24)
    def test_complete_only_structural(self):
        r=review(OperatorManifest(controls=completed_controls(),grades=completed_grades(),independent_security_reviewer=RR,signed_evidence_ref=ER),completed_live())
        self.assertTrue(r['structurally_complete']);self.assertFalse(r['production_certified']);self.assertFalse(r['aws_evidence_authenticated'])
    def test_complete_missing_security_reviewer(self):
        r=review(OperatorManifest(controls=completed_controls(),grades=completed_grades()),completed_live());self.assertFalse(r['structurally_complete'])
    def test_complete_missing_live_signature(self):
        live=completed_live().model_copy(update={'signed_evidence_ref':None})
        r=review(OperatorManifest(controls=completed_controls(),grades=completed_grades(),independent_security_reviewer=RR,signed_evidence_ref=ER),live);self.assertFalse(r['structurally_complete'])
    def test_grade_threshold(self):
        g=completed_grades();changed=g[0].model_copy(update={'earned':0});grades=(changed,)+g[1:]
        r=review(OperatorManifest(controls=completed_controls(),grades=grades,independent_security_reviewer=RR,signed_evidence_ref=ER),completed_live());self.assertTrue(r['student_threshold_met'])
    def test_grade_under_threshold(self):
        grades=tuple(x.model_copy(update={'earned':0}) for x in completed_grades())
        r=review(OperatorManifest(controls=completed_controls(),grades=grades,independent_security_reviewer=RR,signed_evidence_ref=ER),completed_live());self.assertFalse(r['structurally_complete'])
    def test_grade_over_limit(self):
        with self.assertRaises(ValidationError): Grade(section='trust_boundaries',max_points=15,earned=16)
    def test_grade_unknown_section(self):
        with self.assertRaises(ValidationError):Grade(section='unknown',max_points=15)
    def test_grade_without_evidence(self):
        with self.assertRaises(ValidationError):Grade(section='trust_boundaries',max_points=15,earned=5)
    def test_grade_partial_evidence(self):
        with self.assertRaises(ValidationError):Grade(section='trust_boundaries',max_points=15,examiner_ref=RR)
    def test_pass_without_evidence(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],state='PASS')
    def test_fail_without_evidence(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],state='FAIL')
    def test_not_run_cannot_have_refs(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],evidence_ref=ER)
    def test_blocked_cannot_have_refs(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],state='BLOCKED',reviewer_ref=RR)
    def test_control_name_immutable(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name='bypass')
    def test_unknown_control(self):
        with self.assertRaises(ValidationError):Control(control_id='O25',name='unknown')
    def test_missing_controls(self):
        x=template()
        with self.assertRaises(ValidationError): OperatorManifest(controls=x.controls[:-1],grades=x.grades)
    def test_duplicate_controls(self):
        x=template()
        with self.assertRaises(ValidationError):OperatorManifest(controls=x.controls[:-1]+(x.controls[0],),grades=x.grades)
    def test_reordered_grades(self):
        x=template()
        with self.assertRaises(ValidationError):OperatorManifest(controls=x.controls,grades=x.grades[::-1])
    def test_environment_mismatch(self):
        with self.assertRaises(ValueError):review(template('STAGING'),live_template('DEV'))
    def test_hidden_operator_field(self):
        forged=template().model_copy(update={'approved_for_live_deployment':True})
        with self.assertRaises(ValueError):review(forged,live_template())
    def test_hidden_control_field(self):
        x=template();cs=(x.controls[0].model_copy(update={'bypass':True}),)+x.controls[1:]
        forged=x.model_copy(update={'controls':cs})
        with self.assertRaises(ValueError):review(forged,live_template())
    def test_hidden_grade_field(self):
        x=template();gs=(x.grades[0].model_copy(update={'grade_verified':True}),)+x.grades[1:]
        with self.assertRaises(ValueError):review(x.model_copy(update={'grades':gs}),live_template())
    def test_secret_evidence(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],state='PASS',evidence_ref='github_pat_aaaaaaaaaaaaaaaa',reviewer_ref=RR,environment_ref=ENV)
    def test_bad_signature_ref(self):
        x=template()
        with self.assertRaises(ValidationError):OperatorManifest(controls=x.controls,grades=x.grades,signed_evidence_ref='client_secret=oops')
    def test_json_roundtrip(self):
        x=template();y=OperatorManifest.model_validate_json(x.model_dump_json());self.assertEqual(x,y)
    def test_safe_read_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'manifest.json';safe_write(p,template().model_dump(mode='json'));self.assertEqual(template(),safe_read(p))
    def test_safe_read_extra_field(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'manifest.json';d=template().model_dump(mode='json');d['approved']=True;p.write_text(json.dumps(d))
            with self.assertRaises(ValidationError):safe_read(p)
    def test_safe_read_secret(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'manifest.json';p.write_text('"access_token=bad"')
            with self.assertRaises(ValueError):safe_read(p)
    def test_all_review_flags_false(self):
        x=review(template(),live_template());self.assertTrue(all(x[k] is False for k in ('aws_evidence_authenticated','github_evidence_authenticated','signature_cryptographically_verified','cdk_deployed_by_this_tool','actual_callback_verified','actual_write_verified','production_certified')))
    def test_untrusted_ledger(self):
        l=live_template().model_copy(update={'aws_verified':True})
        with self.assertRaises(ValueError):review(template(),l)
    def test_only_31_live_gates(self):
        l=live_template();l=l.model_copy(update={'gates':l.gates[:-1]})
        with self.assertRaises(ValueError):review(template(),l)
    def test_control_error_ref_pattern(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',name=CONTROLS[0][1],state='FAIL',evidence_ref='bad ref')
    def test_controls_fail_not_complete(self):
        x=template();c=x.controls[0].model_copy(update={'state':'FAIL','evidence_ref':ER})
        r=review(x.model_copy(update={'controls':(c,)+x.controls[1:]}),live_template());self.assertFalse(r['structurally_complete'])

if __name__=='__main__':unittest.main()
