"""CAMCP-58 structural handoff tests: offline only, no GitHub/AWS calls."""
import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.mcp_trust.github_operator import (
    CONTROLS, OperatorControl, GitHubOperatorManifest, template, review, load_manifest,
)
from src.mcp_trust.github_live_acceptance import (
    template as live_template, GitHubLiveLedger, safe_write,
)

EV='evidence/github-case-001'
RV='reviewer/independent-001'

def complete_ops(**kwargs):
    values=dict(controls=tuple(OperatorControl(id=x,status='PASS',evidence_ref=EV,reviewer_ref=RV)
                               for x in CONTROLS),
                independent_security_reviewer=RV,
                signed_operator_evidence_ref='signature/operator-001',
                defense_examiner_ref='examiner/student-001')
    values.update(kwargs)
    return GitHubOperatorManifest(**values)

def complete_live(**kwargs):
    d=live_template().model_dump(mode='json')
    for case in d['cases']:
        case.update(state='PASS',observed=case['expected'],duration_ms=20,
                    evidence_ref=EV,reviewer_ref=RV,environment_ref='environment/staging-001')
    d.update(independent_security_reviewer=RV,signed_evidence_ref='signature/github-live-001')
    d.update(kwargs)
    return GitHubLiveLedger.model_validate_json(json.dumps(d))

class CAMCP58Tests(unittest.TestCase):
    def test_controls_count(self): self.assertEqual(len(CONTROLS),16)
    def test_live_count(self): self.assertEqual(len(live_template().cases),22)
    def test_default_story(self): self.assertEqual(template().story,'CAMCP-58')
    def test_default_epic(self): self.assertEqual(template().epic,'CAMCP-6')
    def test_version(self): self.assertEqual(template().schema_version,'camcp58.github-operator.v1')
    def test_default_unrun(self): self.assertTrue(all(x.status=='NOT_RUN' for x in template().controls))
    def test_default_review_not_complete(self): self.assertFalse(review(template(),live_template())['handoff_structurally_complete'])
    def test_default_live_unrun(self): self.assertEqual(review(template(),live_template())['github_live_counts']['NOT_RUN'],22)
    def test_default_ops_unrun(self): self.assertEqual(review(template(),live_template())['operator_counts']['NOT_RUN'],16)
    def test_no_cloud(self):
        report=review(template(),live_template())
        self.assertFalse(report['actual_aws_calls'])
        self.assertFalse(report['actual_github_calls'])
        self.assertFalse(report['actual_entra_calls'])
    def test_never_certified(self): self.assertFalse(review(complete_ops(),complete_live())['production_certified'])
    def test_signature_not_verified(self): self.assertFalse(review(complete_ops(),complete_live())['signature_cryptographically_verified'])
    def test_evidence_not_verified(self): self.assertFalse(review(complete_ops(),complete_live())['evidence_authenticity_verified'])
    def test_identity_not_verified(self): self.assertFalse(review(complete_ops(),complete_live())['operator_identity_verified'])
    def test_paper_complete_not_certified(self):
        result=review(complete_ops(),complete_live())
        self.assertTrue(result['handoff_structurally_complete'])
        self.assertFalse(result['production_certified'])
    def test_ops_complete_live_unrun(self): self.assertFalse(review(complete_ops(),live_template())['handoff_structurally_complete'])
    def test_live_complete_ops_unrun(self): self.assertFalse(review(template(),complete_live())['handoff_structurally_complete'])
    def test_different_environment_denies(self):
        result=review(complete_ops(environment='STAGING'),complete_live())
        self.assertFalse(result['handoff_structurally_complete'])
        self.assertFalse(result['environment_matches_live_ledger'])
    def test_matching_staging(self):
        result=review(complete_ops(environment='STAGING'),complete_live(environment='STAGING'))
        self.assertTrue(result['handoff_structurally_complete'])
    def test_missing_signoff(self):
        self.assertFalse(review(complete_ops(defense_examiner_ref=None),complete_live())['handoff_structurally_complete'])
    def test_missing_operator_security_review(self):
        self.assertFalse(review(complete_ops(independent_security_reviewer=None),complete_live())['handoff_structurally_complete'])
    def test_missing_operator_signature(self):
        self.assertFalse(review(complete_ops(signed_operator_evidence_ref=None),complete_live())['handoff_structurally_complete'])
    def test_missing_live_security_review(self):
        self.assertFalse(review(complete_ops(),complete_live(independent_security_reviewer=None))['handoff_structurally_complete'])
    def test_status_pass_requires_evidence(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],status='PASS')
    def test_status_pass_requires_reviewer(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],status='PASS',evidence_ref=EV)
    def test_no_fake_evidence_not_run(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],evidence_ref=EV)
    def test_unknown_control(self):
        with self.assertRaises(ValidationError):OperatorControl(id='grant_unrestricted_access')
    def test_missing_control(self):
        with self.assertRaises(ValidationError):GitHubOperatorManifest(controls=template().controls[:-1])
    def test_reordered_controls(self):
        vals=list(template().controls); vals[0],vals[1]=vals[1],vals[0]
        with self.assertRaises(ValidationError):GitHubOperatorManifest(controls=tuple(vals))
    def test_duplicate_controls(self):
        vals=list(template().controls); vals[1]=vals[0]
        with self.assertRaises(ValidationError):GitHubOperatorManifest(controls=tuple(vals))
    def test_bad_schema(self):
        with self.assertRaises(ValidationError):GitHubOperatorManifest(schema_version='camcp58.github-operator.v2',controls=template().controls)
    def test_bad_epic(self):
        with self.assertRaises(ValidationError):GitHubOperatorManifest(epic='CAMCP-5',controls=template().controls)
    def test_unknown_field(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],admin=True)
    def test_sensitive_ref(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],status='PASS',evidence_ref='ghp_ABCDEF123456789',reviewer_ref=RV)
    def test_bad_ref(self):
        with self.assertRaises(ValidationError):OperatorControl(id=CONTROLS[0],status='PASS',evidence_ref='not safe',reviewer_ref=RV)
    def test_model_copy_forgery_revalidated(self):
        obj=template().model_copy(update={'controls':tuple()})
        with self.assertRaises(ValidationError):review(obj,live_template())
    def test_fail_control_blocks_complete(self):
        ops=complete_ops()
        d=ops.model_dump(mode='json');d['controls'][0]['status']='FAIL'
        self.assertFalse(review(GitHubOperatorManifest.model_validate_json(json.dumps(d)),complete_live())['handoff_structurally_complete'])
    def test_blocked_control_blocks_complete(self):
        ops=complete_ops();d=ops.model_dump(mode='json');d['controls'][0]['status']='BLOCKED'
        self.assertFalse(review(GitHubOperatorManifest.model_validate_json(json.dumps(d)),complete_live())['handoff_structurally_complete'])
    def test_fail_live_blocks_complete(self):
        l=complete_live();d=l.model_dump(mode='json');d['cases'][0]['state']='FAIL'
        self.assertFalse(review(complete_ops(),GitHubLiveLedger.model_validate_json(json.dumps(d)))['handoff_structurally_complete'])
    def test_safe_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'manifest.json';safe_write(p,template().model_dump(mode='json'))
            self.assertEqual(load_manifest(p),template())
    def test_sensitive_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'manifest.json';p.write_text('{"access_token":"unsafe"}')
            with self.assertRaises(ValueError):load_manifest(p)
    def test_oversized_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'manifest.json';p.write_bytes(b'x'*120001)
            with self.assertRaises(ValueError):load_manifest(p)
    def test_template_has_no_credentials(self):
        raw=template().model_dump_json()
        self.assertNotIn('Bearer ',raw)
        self.assertNotIn('github_pat_',raw)

if __name__=='__main__':unittest.main()
