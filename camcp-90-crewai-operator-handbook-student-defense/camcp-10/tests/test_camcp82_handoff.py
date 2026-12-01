import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.operator_handoff import (EVIDENCE_GATES, OPERATOR_CONTROLS,RUBRIC, LiveGate,OperatorControl,Grade,
 AcceptanceLedger,HandoffManifest,template_live,template_operator,assess,strict_check,read_safe,write_safe)
E='evidence/camcp82/test_0001';R='reviewer/security_001';ENV='environment/dev_001'
def full_live():
 return AcceptanceLedger(gates=tuple(LiveGate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=14,evidence_ref=E,reviewer_ref=R,environment_ref=ENV) for i,n,e in EVIDENCE_GATES),security_reviewer_ref=R,signed_review_ref=E)
def full_operator():
 return HandoffManifest(controls=tuple(OperatorControl(control_id=i,name=n,state='PASS',evidence_ref=E,reviewer_ref=R,environment_ref=ENV) for i,n in OPERATOR_CONTROLS), grades=tuple(Grade(section=n,max_points=p,earned=p,examiner_ref=R,defense_ref=E) for n,p in RUBRIC),security_reviewer_ref=R,signed_review_ref=E)

class CAMCP82Tests(unittest.TestCase):
 def test_32_gates(self):self.assertEqual(len(EVIDENCE_GATES),32)
 def test_24_controls(self):self.assertEqual(len(OPERATOR_CONTROLS),24)
 def test_100_points(self):self.assertEqual(sum(x[1] for x in RUBRIC),100)
 def test_eight_sections(self):self.assertEqual(len(RUBRIC),8)
 def test_unique_gates(self):self.assertEqual(len(set(x[0] for x in EVIDENCE_GATES)),32)
 def test_unique_controls(self):self.assertEqual(len(set(x[0] for x in OPERATOR_CONTROLS)),24)
 def test_all_not_run(self):self.assertTrue(all(g.state=='NOT_RUN' for g in template_live().gates))
 def test_all_operator_not_run(self):self.assertTrue(all(g.state=='NOT_RUN' for g in template_operator().controls))
 def test_initial_incomplete(self):self.assertFalse(assess(template_live(),template_operator())['structurally_complete'])
 def test_initial_not_production(self):self.assertFalse(assess(template_live(),template_operator())['production_certified'])
 def test_all_pass_not_certified(self):self.assertFalse(assess(full_live(),full_operator())['production_certified'])
 def test_structural_complete_not_authentic(self):
  v=assess(full_live(),full_operator());self.assertTrue(v['structurally_complete']);self.assertFalse(v['evidence_authenticity_verified']);self.assertFalse(v['reviewer_signature_verified'])
 def test_missing_security_review(self):
  o=full_operator().model_copy(update={'signed_review_ref':None});self.assertFalse(assess(full_live(),o)['structurally_complete'])
 def test_student_grade_under_80(self):
  o=full_operator(); grades=tuple(g.model_copy(update={'earned':0}) for g in o.grades)
  self.assertFalse(assess(full_live(),o.model_copy(update={'grades':grades}))['academic_threshold_met'])
 def test_student_grade_80_meets_threshold(self):
  o=full_operator();grades=list(o.grades);grades[0]=grades[0].model_copy(update={'earned':0});grades[1]=grades[1].model_copy(update={'earned':10})
  self.assertTrue(assess(full_live(),o.model_copy(update={'grades':tuple(grades)}))['academic_threshold_met'])
 def test_gate_changed_expected(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected='ALLOW')
 def test_gate_changed_name(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name='other',expected=e)
 def test_unrun_cannot_pass_with_evidence(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,evidence_ref=E)
 def test_pass_requires_measured_evidence(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,state='PASS')
 def test_pass_wrong_result(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,state='PASS',observed='ALLOW',duration_ms=1,evidence_ref=E,reviewer_ref=R,environment_ref=ENV)
 def test_fail_requires_observation(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,state='FAIL')
 def test_blocked_no_fake_evidence(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,state='BLOCKED',evidence_ref=E)
 def test_missing_gate(self):
  l=template_live()
  with self.assertRaises(ValidationError):AcceptanceLedger(gates=l.gates[:-1])
 def test_reordered_gate(self):
  l=template_live()
  with self.assertRaises(ValidationError):AcceptanceLedger(gates=l.gates[::-1])
 def test_missing_control(self):
  m=template_operator()
  with self.assertRaises(ValidationError):HandoffManifest(controls=m.controls[:-1],grades=m.grades)
 def test_changed_control_name(self):
  i,n=OPERATOR_CONTROLS[0]
  with self.assertRaises(ValidationError):OperatorControl(control_id=i,name='other')
 def test_pass_control_requires_refs(self):
  i,n=OPERATOR_CONTROLS[0]
  with self.assertRaises(ValidationError):OperatorControl(control_id=i,name=n,state='PASS')
 def test_grade_over_max(self):
  i,n=RUBRIC[0]
  with self.assertRaises(ValidationError):Grade(section=i,max_points=n,earned=n+1)
 def test_grade_requires_examiner(self):
  i,n=RUBRIC[0]
  with self.assertRaises(ValidationError):Grade(section=i,max_points=n,earned=5)
 def test_grade_reordered(self):
  m=template_operator()
  with self.assertRaises(ValidationError):HandoffManifest(controls=m.controls,grades=m.grades[::-1])
 def test_env_mismatch(self):
  with self.assertRaises(ValueError):assess(template_live('DEV'),template_operator('STAGING'))
 def test_prod_not_allowed(self):
  with self.assertRaises(ValidationError):template_live('PROD')
 def test_fake_security_signature_ref(self):
  m=template_operator()
  with self.assertRaises(ValidationError):HandoffManifest(controls=m.controls,grades=m.grades,signed_review_ref='Bearer aaaa')
 def test_fake_token_in_evidence(self):
  i,n,e=EVIDENCE_GATES[0]
  with self.assertRaises(ValidationError):LiveGate(gate_id=i,name=n,expected=e,state='PASS',observed=e,duration_ms=10,evidence_ref='access_token:xxxx',reviewer_ref=R,environment_ref=ENV)
 def test_hidden_extra_ledger_field(self):
  with self.assertRaises(ValueError):assess(template_live().model_copy(update={'certified':True}),template_operator())
 def test_hidden_extra_operator_field(self):
  with self.assertRaises(ValueError):assess(template_live(),template_operator().model_copy(update={'approved':True}))
 def test_hidden_nested_gate_field(self):
  l=template_live();gs=(l.gates[0].model_copy(update={'bypass':True}),)+l.gates[1:]
  with self.assertRaises(ValueError):assess(l.model_copy(update={'gates':gs}),template_operator())
 def test_hidden_nested_operator_field(self):
  o=template_operator();cs=(o.controls[0].model_copy(update={'bypass':True}),)+o.controls[1:]
  with self.assertRaises(ValueError):assess(template_live(),o.model_copy(update={'controls':cs}))
 def test_hidden_nested_grade_field(self):
  o=template_operator();gs=(o.grades[0].model_copy(update={'bypass':True}),)+o.grades[1:]
  with self.assertRaises(ValueError):assess(template_live(),o.model_copy(update={'grades':gs}))
 def test_json_roundtrip(self):
  with tempfile.TemporaryDirectory() as d:
   l=Path(d)/'live.json';o=Path(d)/'operator.json';write_safe(l,template_live().model_dump(mode='json'));write_safe(o,template_operator().model_dump(mode='json'))
   self.assertEqual(read_safe(l,AcceptanceLedger),template_live());self.assertEqual(read_safe(o,HandoffManifest),template_operator())
 def test_large_manifest_denied(self):
  with tempfile.TemporaryDirectory() as d:
   f=Path(d)/'bad.json';f.write_bytes(b'a'*250001)
   with self.assertRaises(ValueError):read_safe(f,AcceptanceLedger)
 def test_raw_token_manifest_denied(self):
  with self.assertRaises(ValueError):write_safe('/tmp/should_not_write.json',{'api_key':'fake'})
 def test_bad_schema_version(self):
  l=template_live()
  with self.assertRaises(ValidationError):AcceptanceLedger(gates=l.gates,schema_version='camcp81.fake')
 def test_review_is_not_actual_invocation(self):
  r=assess(template_live(),template_operator())
  for k in ('live_cloud_tests_executed','langgraph_runtime_executed','models_invoked','tools_dispatched'):
   self.assertFalse(r[k])

if __name__=='__main__':unittest.main()
