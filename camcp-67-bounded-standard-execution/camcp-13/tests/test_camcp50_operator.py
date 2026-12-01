"""CAMCP-50 operator handoff structural acceptance checks (no AWS/network)."""
import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.mcp_trust.operator_readiness import (
    REQUIRED_CONTROLS, Control, OperatorManifest, template, review, load_manifest,
)
from src.mcp_trust.resilience import template as live_template, safe_write, LiveLedger, GateState

EV='review/evidence-0001'
RV='review/examiner-001'


def accepted_manifest():
    return OperatorManifest(controls=tuple(Control(id=i,state='PASS',evidence_ref=EV,reviewer_ref=RV)
                                          for i in REQUIRED_CONTROLS),
                            independent_security_reviewer='review/examiner-001',
                            signed_operator_evidence_ref='evidence/signature-0001')


def accepted_live():
    src=live_template()
    data=src.model_dump(mode='json')
    for item in data['cases']:
        item.update(state='PASS',observed=item['expected'],duration_ms=10,
                    evidence_ref=EV,reviewer_ref=RV)
    data.update(independent_security_reviewer='review/examiner-001',
                signed_evidence_ref='evidence/signature-0002')
    return LiveLedger.model_validate(data,strict=False)


class CAMCP50Tests(unittest.TestCase):
    def test_template_count(self): self.assertEqual(len(template().controls),14)
    def test_template_all_not_run(self): self.assertTrue(all(c.state=='NOT_RUN' for c in template().controls))
    def test_template_version(self): self.assertEqual(template().schema_version,'camcp50.operator.v1')
    def test_default_review_incomplete(self): self.assertFalse(review(template(),live_template())['handoff_structurally_complete'])
    def test_default_count(self): self.assertEqual(review(template(),live_template())['control_not_run'],14)
    def test_live_gates_count(self): self.assertEqual(review(template(),live_template())['camcp49_live_gates'],18)
    def test_default_never_certifies(self): self.assertFalse(review(template(),live_template())['production_certified'])
    def test_default_no_cloud_run(self): self.assertFalse(review(template(),live_template())['live_cloud_tested_by_tool'])
    def test_no_signature_verification(self): self.assertFalse(review(accepted_manifest(),accepted_live())['signature_verified_by_tool'])
    def test_no_authenticity_verification(self): self.assertFalse(review(accepted_manifest(),accepted_live())['evidence_authenticity_verified_by_tool'])
    def test_complete_but_not_certified(self):
        result=review(accepted_manifest(),accepted_live())
        self.assertTrue(result['handoff_structurally_complete'])
        self.assertFalse(result['production_certified'])
    def test_complete_operator_with_incomplete_live(self):
        self.assertFalse(review(accepted_manifest(),live_template())['handoff_structurally_complete'])
    def test_incomplete_operator_with_complete_live(self):
        self.assertFalse(review(template(),accepted_live())['handoff_structurally_complete'])
    def test_pass_needs_refs(self):
        with self.assertRaises(ValidationError): Control(id=REQUIRED_CONTROLS[0],state='PASS')
    def test_missing_reviewer_ref_denies(self):
        with self.assertRaises(ValidationError): Control(id=REQUIRED_CONTROLS[0],state='PASS',evidence_ref=EV)
    def test_not_run_no_fake_evidence(self):
        with self.assertRaises(ValidationError): Control(id=REQUIRED_CONTROLS[0],evidence_ref=EV)
    def test_unknown_control(self):
        with self.assertRaises(ValidationError): Control(id='invented',state='NOT_RUN')
    def test_reordered_controls(self):
        data=template().model_dump(mode='json')
        data['controls'].reverse()
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_missing_control(self):
        data=template().model_dump(mode='json');data['controls'].pop()
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_duplicate_control(self):
        data=template().model_dump(mode='json');data['controls'][2]=data['controls'][1]
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_extra_fields(self):
        data=template().model_dump(mode='json');data['authorization']='ALLOW'
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_bad_environment(self):
        data=template().model_dump(mode='json');data['environment']='PRODUCTION'
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_bad_schema(self):
        data=template().model_dump(mode='json');data['schema_version']='camcp50.operator.v2'
        with self.assertRaises(ValidationError): OperatorManifest.model_validate(data,strict=False)
    def test_bad_evidence_ref(self):
        with self.assertRaises(ValidationError): Control(id=REQUIRED_CONTROLS[0],state='PASS',evidence_ref='x',reviewer_ref=RV)
    def test_token_in_ref(self):
        with self.assertRaises(ValidationError): Control(id=REQUIRED_CONTROLS[0],state='PASS',evidence_ref='access_token:foo-01234',reviewer_ref=RV)
    def test_model_immutable(self):
        with self.assertRaises(ValidationError): template().controls[0].state='PASS'
    def test_failed_control_blocks_handoff(self):
        data=accepted_manifest().model_dump(mode='json');data['controls'][1].update(state='FAIL')
        self.assertFalse(review(OperatorManifest.model_validate(data,strict=False),accepted_live())['handoff_structurally_complete'])
    def test_blocked_control_blocks_handoff(self):
        data=accepted_manifest().model_dump(mode='json');data['controls'][2].update(state='BLOCKED')
        self.assertFalse(review(OperatorManifest.model_validate(data,strict=False),accepted_live())['handoff_structurally_complete'])
    def test_missing_manifest_signature_blocks(self):
        data=accepted_manifest().model_dump(mode='json');data['signed_operator_evidence_ref']=None
        self.assertFalse(review(OperatorManifest.model_validate(data,strict=False),accepted_live())['handoff_structurally_complete'])
    def test_missing_independent_reviewer_blocks(self):
        data=accepted_manifest().model_dump(mode='json');data['independent_security_reviewer']=None
        self.assertFalse(review(OperatorManifest.model_validate(data,strict=False),accepted_live())['handoff_structurally_complete'])
    def test_safe_read_valid_manifest(self):
        with tempfile.TemporaryDirectory() as p:
            fp=Path(p)/'manifest.json';safe_write(fp,template().model_dump(mode='json'))
            self.assertEqual(load_manifest(fp).schema_version,'camcp50.operator.v1')
    def test_safe_read_rejects_secret(self):
        with tempfile.TemporaryDirectory() as p:
            fp=Path(p)/'manifest.json';fp.write_text('{"access_token":"SENSITIVE"}')
            with self.assertRaises(ValueError):load_manifest(fp)
    def test_safe_read_rejects_oversize(self):
        with tempfile.TemporaryDirectory() as p:
            fp=Path(p)/'manifest.json';fp.write_bytes(b'x'*100001)
            with self.assertRaises(ValueError):load_manifest(fp)
    def test_review_counts_explicit_failed(self):
        d=template().model_dump(mode='json');d['controls'][0]['state']='FAIL'
        self.assertEqual(review(OperatorManifest.model_validate(d,strict=False),live_template())['control_failed'],1)
    def test_review_counts_explicit_blocked(self):
        d=template().model_dump(mode='json');d['controls'][0]['state']='BLOCKED'
        self.assertEqual(review(OperatorManifest.model_validate(d,strict=False),live_template())['control_blocked'],1)
    def test_sensitive_review_ref_rejected(self):
        d=template().model_dump(mode='json');d['independent_security_reviewer']='Bearer ABCDEFG12345'
        with self.assertRaises(ValidationError):OperatorManifest.model_validate(d,strict=False)

if __name__=='__main__':unittest.main()
