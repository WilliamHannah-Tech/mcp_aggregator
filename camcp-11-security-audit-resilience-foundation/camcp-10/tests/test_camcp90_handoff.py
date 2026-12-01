"""CAMCP-90 individual defense, live-acceptance and operator controls."""
import unittest
from pydantic import ValidationError
from src.crew_acceptance import AcceptanceLedger,Gate,initial_ledger
from src.crew_operator_handoff import (CONTROL_ROWS,RUBRIC,OperatorDenied,OperatorControl,OperatorManifest,StudentDefense,
   Grade,initial_manifest,initial_defense,review_handoff,lambda_handler)

def default():return review_handoff(initial_ledger(),initial_manifest(),initial_defense())
def operator(**changes):
    d=initial_manifest().controls[0].model_dump();d.update(changes)
    return OperatorControl(**d)
def graded(**scores):
    return StudentDefense(student_ref='Student_001',sections=tuple(Grade(category=k,maximum=m,awarded=scores.get(k,0)) for k,m in RUBRIC))
def allpass():return {k:m for k,m in RUBRIC}

class Tests(unittest.TestCase):
    def test_01_defaults(self):
        x=default();self.assertEqual((x.live_acceptance_not_run,x.operator_not_run,x.student_points),(32,24,0))
    def test_02_mode(self):self.assertEqual(default().mode,'STRUCTURAL_HANDOFF_ONLY')
    def test_03_never_certified(self):
        x=default();self.assertFalse(any((x.production_certified,x.release_ready,x.actual_cloud_tests_verified,x.original_evidence_authenticated,x.independent_signatures_verified)))
    def test_04_counts(self):self.assertEqual(len(CONTROL_ROWS),24)
    def test_05_rubric_sums(self):self.assertEqual(sum(m for _,m in RUBRIC),100)
    def test_06_approved_score(self):
        x=review_handoff(initial_ledger(),initial_manifest(),graded(**allpass()));self.assertEqual(x.student_points,100);self.assertTrue(x.student_academic_pass);self.assertFalse(x.release_ready)
    def test_07_low_score(self):self.assertFalse(default().student_academic_pass)
    def test_08_critical_overrides(self):
        g=graded(**allpass()).model_copy(update={'critical_failures':('UNAUTHORIZED_WRITE',)})
        x=review_handoff(initial_ledger(),initial_manifest(),g)
        self.assertEqual(x.student_points,100);self.assertFalse(x.student_academic_pass)
    def test_09_critical_duplicate(self):
        with self.assertRaises(ValidationError):StudentDefense(student_ref='Student_001',sections=graded().sections,critical_failures=('UNAUTHORIZED_WRITE','UNAUTHORIZED_WRITE'))
    def test_10_critical_unknown(self):
        with self.assertRaises(ValidationError):StudentDefense(student_ref='Student_001',sections=graded().sections,critical_failures=('NONEXISTENT',))
    def test_11_forged_role(self):
        with self.assertRaises(ValidationError):OperatorControl.model_validate({**operator().model_dump(),'admin':True})
    def test_12_hidden_control(self):
        c=operator().model_copy(update={'credential':'secret'})
        m=initial_manifest().model_copy(update={'controls':(c,)+initial_manifest().controls[1:]})
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger(),m,graded())
    def test_13_hidden_grade(self):
        g=graded().model_copy(update={'sections':(graded().sections[0].model_copy(update={'pass_override':True}),)+graded().sections[1:]})
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger(),initial_manifest(),g)
    def test_14_hidden_manifest(self):
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger(),initial_manifest().model_copy(update={'security_approved':True}),graded())
    def test_15_hidden_defense(self):
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger(),initial_manifest(),graded().model_copy(update={'certified':True}))
    def test_16_hidden_ledger(self):
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger().model_copy(update={'security_approved':True}),initial_manifest(),graded())
    def test_17_hidden_live_gate(self):
        l=initial_ledger();g=l.gates[0].model_copy(update={'proof':'fake'});l=l.model_copy(update={'gates':(g,)+l.gates[1:]})
        with self.assertRaises((OperatorDenied,Exception)):review_handoff(l,initial_manifest(),graded())
    def test_18_missing_operator(self):
        with self.assertRaises(ValidationError):OperatorManifest(controls=initial_manifest().controls[:-1])
    def test_19_order_swapped(self):
        c=initial_manifest().controls
        with self.assertRaises(ValidationError):OperatorManifest(controls=(c[1],c[0])+c[2:])
    def test_20_fake_owner(self):
        c=initial_manifest().controls
        with self.assertRaises(ValidationError):OperatorManifest(controls=(c[0].model_copy(update={'owner':'SECURITY'}),)+c[1:])
    def test_21_modified_objective(self):
        c=initial_manifest().controls
        with self.assertRaises(ValidationError):OperatorManifest(controls=(c[0].model_copy(update={'objective':'something else'}),)+c[1:])
    def test_22_wrong_environment_control(self):
        c=initial_manifest().controls
        with self.assertRaises(ValidationError):OperatorManifest(controls=(c[0].model_copy(update={'environment':'DEV'}),)+c[1:])
    def test_23_mixed_environment_live(self):
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger('DEV'),initial_manifest(),graded())
    def test_24_mixed_environment_grade(self):
        with self.assertRaises(OperatorDenied):review_handoff(initial_ledger(),initial_manifest(),graded().model_copy(update={'environment':'DEV'}))
    def test_25_empty_evidence_pass(self):
        with self.assertRaises(ValidationError):operator(status='PASS')
    def test_26_pass_with_evidence(self):
        c=operator(status='PASS',evidence_ref='s3://secure-archive/evidence',reviewer_ref='Reviewer_001',evidence_sha256='a'*64,observed_epoch=1800000000)
        m=initial_manifest().model_copy(update={'controls':(c,)+initial_manifest().controls[1:]})
        self.assertEqual(review_handoff(initial_ledger(),m,graded()).operator_pass_records,1)
    def test_27_blocked_no_fake_evidence(self):
        with self.assertRaises(ValidationError):operator(status='BLOCKED',evidence_ref='s3://fake',reviewer_ref='Reviewer_001',evidence_sha256='a'*64,observed_epoch=1800000000)
    def test_28_failed_no_fake_evidence(self):
        with self.assertRaises(ValidationError):operator(status='FAIL',evidence_ref='s3://fake')
    def test_29_secret_ref(self):
        with self.assertRaises(ValidationError):operator(status='PASS',evidence_ref='s3://secret-evidence',reviewer_ref='Reviewer_001',evidence_sha256='a'*64,observed_epoch=1800000000)
    def test_30_secret_reviewer(self):
        with self.assertRaises(ValidationError):operator(status='PASS',evidence_ref='s3://secure-evidence',reviewer_ref='BearerToken123',evidence_sha256='a'*64,observed_epoch=1800000000)
    def test_31_invalid_hash(self):
        with self.assertRaises(ValidationError):operator(status='PASS',evidence_ref='s3://safe-evidence',reviewer_ref='Reviewer_001',evidence_sha256='ABC',observed_epoch=1800000000)
    def test_32_bad_grade(self):
        with self.assertRaises(ValidationError):Grade(category='identity_and_cedar',maximum=15,awarded=16)
    def test_33_grade_reordering(self):
        g=graded();with_swapped=(g.sections[1],g.sections[0])+g.sections[2:]
        with self.assertRaises(ValidationError):StudentDefense(student_ref='Student_001',sections=with_swapped)
    def test_34_modified_rubric(self):
        g=graded();new=(Grade(category='identity_and_cedar',maximum=16,awarded=0),)+g.sections[1:]
        with self.assertRaises(ValidationError):StudentDefense(student_ref='Student_001',sections=new)
    def test_35_invalid_student_id(self):
        with self.assertRaises(ValidationError):StudentDefense(student_ref='email@example.com',sections=graded().sections)
    def test_36_cross_stage_allpass_no_certificate(self):
        c=[]
        for x in initial_manifest().controls:
            c.append(x.model_copy(update={'status':'PASS','evidence_ref':'s3://redacted/evidence','reviewer_ref':'Reviewer_001','evidence_sha256':'b'*64,'observed_epoch':1800000000}))
        m=OperatorManifest(controls=tuple(c))
        from src.crew_acceptance import Gate
        l=initial_ledger()
        gates=tuple(g.model_copy(update={'status':'PASS','evidence_ref':'s3://redacted/evidence','reviewer_ref':'Reviewer_001','evidence_sha256':'b'*64,'observed_epoch':1800000000}) for g in l.gates)
        l=AcceptanceLedger(gates=gates)
        x=review_handoff(l,m,graded(**allpass()))
        self.assertEqual(x.operator_pass_records,24);self.assertEqual(x.live_acceptance_pass_records,32);self.assertEqual(x.student_points,100)
        self.assertFalse(x.production_certified);self.assertFalse(x.release_ready)
    def test_37_wrong_schema(self):
        with self.assertRaises(ValidationError):OperatorManifest.model_validate({**initial_manifest().model_dump(),'schema_version':'unknown'})
    def test_38_wrong_story(self):
        with self.assertRaises(ValidationError):OperatorManifest.model_validate({**initial_manifest().model_dump(),'story':'CAMCP-89'})
    def test_39_incorrect_total(self):
        with self.assertRaises(ValidationError):StudentDefense(student_ref='Student_001',sections=tuple())
    def test_40_cancelled_source_is_no_signoff(self):
        self.assertFalse(default().production_certified)
    def test_41_denied_lambda(self):self.assertEqual(lambda_handler({'admin':True},None)['decision'],'DENIED')
    def test_42_environment_dev(self):
        self.assertEqual(review_handoff(initial_ledger('DEV'),initial_manifest('DEV'),initial_defense('DEV')).environment,'DEV')
    def test_43_review_is_deterministic(self):self.assertEqual(default(),default())
    def test_44_cannot_claim_signed_evidence(self):self.assertFalse(default().independent_signatures_verified)
    def test_45_rubric_prevents_privilege_escalation_pass(self):
        g=graded(**allpass()).model_copy(update={'critical_failures':('PRIVILEGE_ESCALATION',)})
        self.assertFalse(review_handoff(initial_ledger(),initial_manifest(),g).student_academic_pass)

if __name__=='__main__':unittest.main()
