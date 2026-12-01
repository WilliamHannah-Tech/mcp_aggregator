"""CAMCP-57 ledger and offline GitHub security acceptance regression."""
import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.mcp_trust.github_live_acceptance import (
    CASES,LiveCase,GitHubLiveLedger,Outcome,template,review,safe_read,safe_write,run_offline,
)

class GitHubAcceptanceTests(unittest.TestCase):
    def test_template_has_22_gates(self):self.assertEqual(len(template().cases),22)
    def test_template_is_unrun(self):self.assertTrue(all(c.state is Outcome.NOT_RUN for c in template().cases))
    def test_expected_positive_gate(self):self.assertEqual(CASES[0][2],'ALLOW')
    def test_two_sided_authority(self):self.assertEqual([x[1] for x in CASES[1:3]],['enterprise_denies_github_allows','github_denies_enterprise_allows'])
    def test_no_live_pass(self):self.assertEqual(review(template())['counts']['PASS'],0)
    def test_not_production_cert(self):self.assertFalse(review(template())['production_certified'])
    def test_no_aws_attestation(self):self.assertFalse(review(template())['live_tests_executed_by_this_tool'])
    def test_no_signature_attestation(self):self.assertFalse(review(template())['signature_cryptographically_verified'])
    def test_no_evidence_attestation(self):self.assertFalse(review(template())['evidence_authenticity_verified'])
    def test_default_environment(self):self.assertEqual(template().environment,'DEV')
    def test_exact_schema(self):self.assertEqual(template().schema_version,'camcp57.github-live.v1')
    def test_tampered_case_name(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='wrong',expected='ALLOW')
    def test_unknown_case(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH99',name='invented',expected='DENY')
    def test_expected_cannot_flip(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH02',name='enterprise_denies_github_allows',expected='ALLOW')
    def test_fake_pass_rejected(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH02',name='enterprise_denies_github_allows',expected='DENY',state=Outcome.PASS)
    def test_wrong_pass_observation(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH02',name='enterprise_denies_github_allows',expected='DENY',state=Outcome.PASS,observed='ALLOW',duration_ms=4,evidence_ref='audit/gh02pass',reviewer_ref='review/gh02pass',environment_ref='dev/gh02pass')
    def test_valid_denial_pass_structural_only(self):
        c=LiveCase(case_id='GH02',name='enterprise_denies_github_allows',expected='DENY',state=Outcome.PASS,observed='DENY',duration_ms=4,evidence_ref='audit/gh02pass',reviewer_ref='review/gh02pass',environment_ref='dev/gh02pass')
        self.assertEqual(c.state,Outcome.PASS)
    def test_no_reviewer_for_pass(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.PASS,observed='ALLOW',duration_ms=4,evidence_ref='audit/gh01pass',environment_ref='dev/gh01pass')
    def test_no_environment_for_pass(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.PASS,observed='ALLOW',duration_ms=4,evidence_ref='audit/gh01pass',reviewer_ref='review/gh01pass')
    def test_unrun_cannot_have_observation(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',observed='ALLOW',duration_ms=5)
    def test_blocked_cannot_claim_observation(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.BLOCKED,observed='ALLOW',duration_ms=5)
    def test_fail_needs_evidence(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.FAIL,observed='DENY',duration_ms=5)
    def test_valid_fail_is_not_complete(self):
        bad=LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.FAIL,observed='DENY',duration_ms=5,evidence_ref='audit/gh01failed')
        l=template();items=(bad,)+l.cases[1:]
        self.assertEqual(review(l.model_copy(update={'cases':items}))['counts']['FAIL'],1)
    def test_reordered_gates_rejected(self):
        l=template()
        with self.assertRaises(ValidationError):GitHubLiveLedger.model_validate(l.model_dump()|{'cases':[l.cases[1].model_dump(),l.cases[0].model_dump()]+[c.model_dump() for c in l.cases[2:]]})
    def test_removed_gate_rejected(self):
        l=template()
        with self.assertRaises(ValidationError):GitHubLiveLedger.model_validate(l.model_dump()|{'cases':[c.model_dump() for c in l.cases[:-1]]})
    def test_duplicate_gate_rejected(self):
        l=template();d=[c.model_dump() for c in l.cases];d[2]=d[1]
        with self.assertRaises(ValidationError):GitHubLiveLedger.model_validate(l.model_dump()|{'cases':d})
    def test_extra_field_rejected(self):
        with self.assertRaises(ValidationError):GitHubLiveLedger.model_validate(template().model_dump()|{'provider_secret':'foo'})
    def test_tampered_copied_ledger_revalidated(self):
        l=template().model_copy(update={'cases':tuple()})
        with self.assertRaises(ValidationError):review(l)
    def test_safe_file_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'ledger.json';safe_write(p,template().model_dump(mode='json'))
            self.assertEqual(len(safe_read(p).cases),22)
    def test_token_content_rejected_on_write(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):safe_write(Path(d)/'x.json',{'access_token':'secret'})
    def test_token_content_rejected_on_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.json';p.write_text(json.dumps({'authorization':'Bearer something'}))
            with self.assertRaises(ValueError):safe_read(p)
    def test_oversize_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):safe_write(Path(d)/'x.json',{'large':'a'*160001})
    def test_credential_ref_invalid(self):
        with self.assertRaises(ValidationError):LiveCase(case_id='GH01',name='authorized_readonly_repository_file',expected='ALLOW',state=Outcome.PASS,observed='ALLOW',duration_ms=5,evidence_ref='Bearer aaaaaaaaaaaaa',reviewer_ref='review/gh01pass',environment_ref='dev/gh01pass')
    def test_offline_count(self):self.assertEqual(run_offline()['count'],20)
    def test_offline_pass(self):
        o=run_offline();self.assertEqual(o['passed'],o['count'])
    def test_offline_not_live(self):
        o=run_offline();self.assertFalse(o['actual_github_calls']);self.assertFalse(o['actual_aws_calls'])
    def test_offline_no_github_permission_proof(self):self.assertFalse(run_offline()['independent_github_permission_verified'])
    def test_offline_no_live_completion(self):self.assertFalse(run_offline()['live_acceptance_complete'])
    def test_expected_denials_maintained(self):self.assertEqual(sum(x[2]=='DENY' for x in CASES),19)

if __name__=='__main__':unittest.main()
