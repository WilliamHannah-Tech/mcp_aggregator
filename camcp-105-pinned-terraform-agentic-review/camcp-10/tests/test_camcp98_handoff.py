"""CAMCP-98 offline handoff security and adversarial regression."""
import unittest
from pydantic import ValidationError
from src.security_operator_handoff import (initial_manifest,initial_defense,review_handoff,
    HandoffDenied,Control,OperatorManifest,Grade,Defense,CRITICAL,RUBRIC,CONTROL_ROWS,lambda_handler)
from src.independent_acceptance import initial_bundle,ExternalReceipt

H='a'*64

def passed_manifest(idx=0,env='STAGING'):
    m=initial_manifest(env); c=m.controls[idx].model_copy(update={'status':'PASS','evidence_ref':'s3://originals/test_0123',
        'evidence_sha256':H,'reviewer_ref':'Reviewer_Example','observed_epoch':1900000000})
    return m.model_copy(update={'controls':m.controls[:idx]+(c,)+m.controls[idx+1:]})

def graded(score=100):
    g=initial_defense();sections=tuple(x.model_copy(update={'awarded':x.maximum if score==100 else 0}) for x in g.sections)
    return g.model_copy(update={'sections':sections})

class CAMCP98Tests(unittest.TestCase):
    def setUp(self):
        self.bundle=initial_bundle(source_tree_sha256=H)
        self.manifest=initial_manifest()
        self.defense=initial_defense()
    def review(self,b=None,m=None,d=None):return review_handoff(b or self.bundle,m or self.manifest,d or self.defense)
    def test_01_initial(self):
        r=self.review();self.assertEqual((r.live_gates_not_run,r.operator_not_run,r.student_points),(32,24,0))
    def test_02_no_release(self):
        r=self.review();self.assertFalse(r.production_certified or r.release_ready)
    def test_03_exact_catalog(self):self.assertEqual(len(CONTROL_ROWS),24)
    def test_04_rubric_sum(self):self.assertEqual(sum(n for _,n in RUBRIC),100)
    def test_05_critical_catalog(self):self.assertEqual(len(CRITICAL),7)
    def test_06_dev(self):
        r=review_handoff(initial_bundle('DEV',H),initial_manifest('DEV'),initial_defense('DEV'));self.assertEqual(r.environment,'DEV')
    def test_07_prod_rejected(self):
        with self.assertRaises(HandoffDenied):initial_manifest('PROD')
    def test_08_prod_defense_rejected(self):
        with self.assertRaises(HandoffDenied):initial_defense('PROD')
    def test_09_wrong_env(self):
        with self.assertRaises(HandoffDenied):self.review(m=initial_manifest('DEV'))
    def test_10_wrong_defense_env(self):
        with self.assertRaises(HandoffDenied):self.review(d=initial_defense('DEV'))
    def test_11_operator_pass(self):
        r=self.review(m=passed_manifest());self.assertEqual((r.operator_pass,r.operator_not_run),(1,23))
    def test_12_operator_fail(self):
        c=self.manifest.controls[0].model_copy(update={'status':'FAIL'});m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]})
        self.assertEqual(self.review(m=m).operator_fail,1)
    def test_13_operator_blocked(self):
        c=self.manifest.controls[0].model_copy(update={'status':'BLOCKED'});m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]})
        self.assertEqual(self.review(m=m).operator_blocked,1)
    def test_14_academic_pass_only(self):
        r=self.review(d=graded());self.assertTrue(r.student_academic_pass);self.assertFalse(r.release_ready)
    def test_15_grade_zero(self):self.assertFalse(self.review().student_academic_pass)
    def test_16_critical_override(self):
        d=graded().model_copy(update={'critical_failures':('E8_E9_EGRESS',)})
        r=self.review(d=d);self.assertEqual(r.student_points,100);self.assertFalse(r.student_academic_pass)
    def test_17_all_critical_overrides(self):
        for flag in CRITICAL:
            with self.subTest(flag=flag):
                d=graded().model_copy(update={'critical_failures':(flag,)})
                self.assertFalse(self.review(d=d).student_academic_pass)
    def test_18_grade_over(self):
        with self.assertRaises(ValidationError):Grade(category='x',maximum=5,awarded=6)
    def test_19_negative_grade(self):
        with self.assertRaises(ValidationError):Grade(category='x',maximum=5,awarded=-1)
    def test_20_rubric_reordered(self):
        d=self.defense.model_copy(update={'sections':tuple(reversed(self.defense.sections))})
        with self.assertRaises(HandoffDenied):self.review(d=d)
    def test_21_rubric_changed(self):
        a=self.defense.sections[0].model_copy(update={'maximum':16});d=self.defense.model_copy(update={'sections':(a,)+self.defense.sections[1:]})
        with self.assertRaises(HandoffDenied):self.review(d=d)
    def test_22_rubric_missing(self):
        with self.assertRaises(HandoffDenied):self.review(d=self.defense.model_copy(update={'sections':self.defense.sections[:-1]}))
    def test_23_control_missing(self):
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':self.manifest.controls[:-1]}))
    def test_24_control_reversed(self):
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':tuple(reversed(self.manifest.controls))}))
    def test_25_control_changed_owner(self):
        c=self.manifest.controls[0].model_copy(update={'owner':'SECURITY'})
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]}))
    def test_26_control_changed_objective(self):
        c=self.manifest.controls[0].model_copy(update={'objective':'skip auth'})
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]}))
    def test_27_control_changed_id(self):
        c=self.manifest.controls[0].model_copy(update={'control_id':'O98'})
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]}))
    def test_28_control_wrong_env(self):
        c=self.manifest.controls[0].model_copy(update={'environment':'DEV'})
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]}))
    def test_29_pass_requires_proof(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',owner='SECURITY',objective='test',status='PASS')
    def test_30_nonpass_cannot_assert_proof(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',owner='SECURITY',objective='test',evidence_ref='example_123')
    def test_31_unsafe_evidence(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',owner='SECURITY',objective='test',status='PASS',evidence_ref='s3://bearer_jwt_payload',evidence_sha256=H,reviewer_ref='Reviewer_Example',observed_epoch=1900000000)
    def test_32_bad_sha(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',owner='SECURITY',objective='test',status='PASS',evidence_ref='s3://originals/example',evidence_sha256='1',reviewer_ref='Reviewer_Example',observed_epoch=1900000000)
    def test_33_bad_reviewer(self):
        with self.assertRaises(ValidationError):Control(control_id='O01',owner='SECURITY',objective='test',status='PASS',evidence_ref='s3://originals/example',evidence_sha256=H,reviewer_ref='secret_keeper',observed_epoch=1900000000)
    def test_34_duplicate_critical(self):
        with self.assertRaises(ValidationError):self.defense.model_copy(update={'critical_failures':('E8_E9_EGRESS','E8_E9_EGRESS')}).model_validate(self.defense.model_copy(update={'critical_failures':('E8_E9_EGRESS','E8_E9_EGRESS')}).model_dump())
    def test_35_unknown_critical(self):
        with self.assertRaises(HandoffDenied):self.review(d=self.defense.model_copy(update={'critical_failures':('FALSE_JWT_SAFETY',)}))
    def test_36_nested_hidden_control(self):
        c=self.manifest.controls[0].model_copy(update={'skip_security':True});m=self.manifest.model_copy(update={'controls':(c,)+self.manifest.controls[1:]})
        with self.assertRaises(HandoffDenied):self.review(m=m)
    def test_37_nested_hidden_grade(self):
        g=self.defense.sections[0].model_copy(update={'bonus':100});d=self.defense.model_copy(update={'sections':(g,)+self.defense.sections[1:]})
        with self.assertRaises(HandoffDenied):self.review(d=d)
    def test_38_hidden_manifest(self):
        with self.assertRaises(HandoffDenied):self.review(m=self.manifest.model_copy(update={'release_ready':True}))
    def test_39_hidden_defense(self):
        with self.assertRaises(HandoffDenied):self.review(d=self.defense.model_copy(update={'production_certified':True}))
    def test_40_hidden_bundle(self):
        with self.assertRaises(HandoffDenied):self.review(b=self.bundle.model_copy(update={'external_proof':True}))
    def test_41_hidden_ledger(self):
        ledger=self.bundle.ledger.model_copy(update={'live_jwt_verified':True})
        with self.assertRaises(HandoffDenied):self.review(b=self.bundle.model_copy(update={'ledger':ledger}))
    def test_42_hidden_gate(self):
        g=self.bundle.ledger.gates[0].model_copy(update={'signed':True});ledger=self.bundle.ledger.model_copy(update={'gates':(g,)+self.bundle.ledger.gates[1:]})
        with self.assertRaises(HandoffDenied):self.review(b=self.bundle.model_copy(update={'ledger':ledger}))
    def test_43_hidden_catalog(self):
        c=self.bundle.catalog[0].model_copy(update={'operator_approved':True})
        with self.assertRaises(HandoffDenied):self.review(b=self.bundle.model_copy(update={'catalog':(c,)+self.bundle.catalog[1:]}))
    def test_44_no_live_dispatch(self):self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
    def test_45_blockers_present(self):self.assertGreaterEqual(len(self.review().unresolved_release_conditions),7)
    def test_46_explicit_egress_blocker(self):self.assertTrue(any('E7/E8/E9' in x for x in self.review().unresolved_release_conditions))
    def test_47_bypass_blocker(self):self.assertTrue(any('GITHUB' in x for x in self.review().unresolved_release_conditions))
    def test_48_immutable_blocker(self):self.assertTrue(any('WORM' in x for x in self.review().unresolved_release_conditions))
    def test_49_never_authenticates_cloud(self):self.assertFalse(self.review().cloud_tests_executed)
    def test_50_never_authenticates_signatures(self):self.assertFalse(self.review().reviewer_signatures_verified)
    def test_51_never_validates_egress(self):self.assertFalse(self.review().enterprise_bypass_verified)
    def test_52_perfect_self_reports_no_cert(self):
        m=self.manifest
        for i in range(24):
            c=m.controls[i].model_copy(update={'status':'PASS','evidence_ref':'s3://originals/test_'+str(i),
                'evidence_sha256':H,'reviewer_ref':'Reviewer_Example','observed_epoch':1900000000})
            m=m.model_copy(update={'controls':m.controls[:i]+(c,)+m.controls[i+1:]})
        r=self.review(m=m,d=graded());self.assertEqual((r.operator_pass,r.student_points),(24,100));self.assertFalse(r.production_certified)
    def test_53_invalid_manifest_object(self):
        with self.assertRaises(HandoffDenied):self.review(m={'controls':[]})
    def test_54_invalid_defense_object(self):
        with self.assertRaises(HandoffDenied):self.review(d={'awarded':100})
    def test_55_invalid_bundle_object(self):
        with self.assertRaises(HandoffDenied):self.review(b={'gates':[]})
    def test_56_schema_rejects_extras(self):
        with self.assertRaises(ValidationError):OperatorManifest.model_validate({**self.manifest.model_dump(),'production_certified':True})
    def test_57_external_receipt_without_pass_remains_unverified(self):
        r=self.review();self.assertEqual(r.externally_referenced,0)
    def test_58_evidence_hash_unchanged(self):self.assertEqual(self.review().matching_evidence_references,0)

if __name__=='__main__':unittest.main()
