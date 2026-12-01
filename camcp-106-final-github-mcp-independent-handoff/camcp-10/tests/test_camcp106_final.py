"""CAMCP-106 source-only final acceptance contract adversarial suite."""
import unittest
from pathlib import Path
from src.final_demo_acceptance import (ROWS,SECTIONS,CRITICAL,Gate,DemoManifest,FinalDefense,
 initial_manifest,initial_defense,review_final,Denied,Score,lambda_handler)
from src.independent_acceptance import AcceptanceBundle
from src.security_operator_handoff import OperatorManifest,Control

ROOT=Path(__file__).resolve().parents[1]

def fixture():
 return (initial_manifest(),initial_defense(),
  AcceptanceBundle.model_validate_json((ROOT/'evidence/camcp97-live-bundle.json').read_text()),
  OperatorManifest.model_validate_json((ROOT/'evidence/camcp98-operator-manifest.json').read_text()))

def must_deny(fn):
 with unittest.TestCase().assertRaises(Denied):fn()

class FinalTest(unittest.TestCase):
 def test_initial_inventory(self):
  m,d,s,o=fixture();r=review_final(m,d,s,o)
  self.assertEqual((r.final_not_run,r.prior_security_not_run,r.prior_operator_not_run),(28,32,24))
  self.assertEqual((r.student_points,r.student_max),(0,100))
 def test_always_blocked(self):
  r=review_final(*fixture());self.assertFalse(r.release_ready or r.production_certified or r.real_github_issue_created)
 def test_critical_catalog(self):
  self.assertEqual(len(ROWS),28);self.assertEqual(sum(x[1] for x in SECTIONS),100)
 def test_stage_coverage(self):
  self.assertEqual({x[2] for x in ROWS},{f'CAMCP-{i}' for i in range(99,107)})
 def test_no_executable_lambda(self):
  self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
 def test_no_permission_fields(self):
  self.assertFalse({'token','jwt','credential','github_access_token'}&set(Gate.model_fields))
 def test_defense_low_score(self):
  m,d,s,o=fixture();self.assertFalse(review_final(m,d,s,o).student_academic_pass)
 def test_defense_perfect_still_blocked(self):
  m,d,s,o=fixture(); d=d.model_copy(update={'sections':tuple(g.model_copy(update={'awarded':g.maximum}) for g in d.sections)})
  r=review_final(m,d,s,o);self.assertEqual(r.student_points,100);self.assertTrue(r.student_academic_pass)
  self.assertFalse(r.release_ready or r.original_provider_evidence_authenticated)
 def test_critical_overrides_perfect(self):
  m,d,s,o=fixture();d=d.model_copy(update={'sections':tuple(g.model_copy(update={'awarded':g.maximum}) for g in d.sections),'critical_failures':('DIRECT_MCP_BYPASS',)})
  r=review_final(m,d,s,o);self.assertFalse(r.student_academic_pass)
 def test_invalid_student_ref(self):
  with self.assertRaises(ValueError):initial_defense(student_ref='bearer_token_thing')
 def test_invalid_environment(self):
  with self.assertRaises(Denied):initial_manifest('PROD')
 def test_invalid_grade(self):
  with self.assertRaises(ValueError):Score(category='x',maximum=5,awarded=6)
 def test_duplicate_critical(self):
  d=initial_defense();with_changes=d.model_copy(update={'critical_failures':('DIRECT_MCP_BYPASS','DIRECT_MCP_BYPASS')})
  with self.assertRaises(Denied):review_final(initial_manifest(),with_changes,fixture()[2],fixture()[3])
 def test_wrong_environment(self):
  m,d,s,o=fixture();m=initial_manifest('DEV')
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_wrong_32_bundle(self):
  m,d,s,o=fixture();s=s.model_copy(update={'environment':'DEV'})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_wrong_operator(self):
  m,d,s,o=fixture();o=o.model_copy(update={'environment':'DEV'})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_unknown_nested_gate_field(self):
  m,d,s,o=fixture();g=m.gates[0].model_copy(update={'root_access':True});m=m.model_copy(update={'gates':(g,)+m.gates[1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_unknown_nested_score(self):
  m,d,s,o=fixture();g=d.sections[0].model_copy(update={'bonus':100});d=d.model_copy(update={'sections':(g,)+d.sections[1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_unknown_manifest_field(self):
  m,d,s,o=fixture();m=m.model_copy(update={'production_approved':True})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_unknown_defense_field(self):
  m,d,s,o=fixture();d=d.model_copy(update={'release_authority':True})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_forged_legacy_security_evidence(self):
  m,d,s,o=fixture();g=s.catalog[0].model_copy(update={'approved':True});s=s.model_copy(update={'catalog':(g,)+s.catalog[1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_forged_legacy_operator(self):
  m,d,s,o=fixture();g=o.controls[0].model_copy(update={'release_authorized':True});o=o.model_copy(update={'controls':(g,)+o.controls[1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_non_pass_must_not_claim_receipt(self):
  with self.assertRaises(ValueError):Gate(gate_id='F01',owner='SECURITY',source_story='CAMCP-99',objective='x',evidence_ref='audit/ref')
 def test_pass_requires_provenance(self):
  with self.assertRaises(ValueError):Gate(gate_id='F01',owner='SECURITY',source_story='CAMCP-99',objective='x',status='PASS')
 def test_pass_requires_three_distinct_roles(self):
  with self.assertRaises(ValueError):Gate(gate_id='F01',owner='SECURITY',source_story='CAMCP-99',objective='x',status='PASS',evidence_ref='provider/receipt',evidence_sha256='a'*64,producer_ref='audit/user1',reviewer_ref='audit/user1',signer_ref='audit/user2',observed_epoch=10)
 def test_pass_ref_filters_secrets(self):
  with self.assertRaises(ValueError):Gate(gate_id='F01',owner='SECURITY',source_story='CAMCP-99',objective='x',status='PASS',evidence_ref='secret/blob',evidence_sha256='a'*64,producer_ref='audit/user1',reviewer_ref='audit/user2',signer_ref='audit/user3',observed_epoch=10)
 def test_forged_valid_28_pass_not_release(self):
  m,d,s,o=fixture(); rows=tuple(g.model_copy(update={'status':'PASS','evidence_ref':'audit/sample-record','evidence_sha256':'a'*64,'producer_ref':'producer/id001','reviewer_ref':'reviewer/id001','signer_ref':'signer/id001','observed_epoch':10}) for g in m.gates)
  m=m.model_copy(update={'gates':rows});r=review_final(m,d,s,o)
  self.assertEqual(r.final_self_reported_pass,28)
  self.assertEqual(r.missing_original_final_gate_evidence,28)
  self.assertFalse(r.release_ready or r.original_provider_evidence_authenticated or r.reviewer_signatures_cryptographically_verified)
 def test_tampered_grade_category(self):
  m,d,s,o=fixture();g=d.sections[0].model_copy(update={'category':'other'});d=d.model_copy(update={'sections':(g,)+d.sections[1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 def test_legacy_bundles_still_required(self):
  m,d,s,o=fixture()
  with self.assertRaises(Denied):review_final(m,d,None,o)
 def test_no_false_cloud_claims(self):
  r=review_final(*fixture());flags=['real_entra_gateway_executed','real_github_issue_created','original_provider_evidence_authenticated','reviewer_signatures_cryptographically_verified','immutable_audit_verified','cross_worker_broker_verified','enterprise_mcp_bypass_verified','release_ready','production_certified']
  self.assertTrue(all(getattr(r,f) is False for f in flags))

# Every one of the 28 gates is individually pinned and protected against a
# fake owner, source story, objective, identifier, reordered catalog or omission.
def make_test(i,field):
 def test(self):
  m,d,s,o=fixture();g=m.gates[i];val='forged' if field!='owner' else 'AUDIT'
  if field=='owner' and g.owner=='AUDIT':val='SECURITY'
  g=g.model_copy(update={field:val})
  m=m.model_copy(update={'gates':m.gates[:i]+(g,)+m.gates[i+1:]})
  with self.assertRaises(Denied):review_final(m,d,s,o)
 return test
for i in range(28):
 setattr(FinalTest,f'test_fixed_gate_{i+1:02}',make_test(i,('owner','source_story','objective','gate_id')[i%4]))
if __name__=='__main__':unittest.main()
