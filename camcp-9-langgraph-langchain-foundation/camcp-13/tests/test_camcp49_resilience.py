"""CAMCP-49 adversarial reference regression and evidence integrity tests."""
import json
import tempfile
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.mcp_trust.adversarial import INJECTED,run_offline
from src.mcp_trust.resilience import (LIVE_CASES,LiveCase,LiveLedger,GateState,
    template,review,safe_read,safe_write)

class OfflineMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.report=run_offline()
    def test_all_injections_pass(self):self.assertEqual(self.report['passed'],20)
    def test_all_cases_accounted(self):self.assertEqual(len(INJECTED),20)
    def test_order_stable(self):self.assertEqual([x['case'] for x in self.report['cases']],list(INJECTED))
    def test_one_positive_only(self):self.assertEqual(sum(c['observed']=='ELIGIBLE_NONEXECUTABLE_PLAN' for c in self.report['cases']),1)
    def test_no_unsafe_execution(self):self.assertNotIn('UNSAFE_EXECUTION',str(self.report))
    def test_no_live_claims(self):
        for key in ['live_aws_tested','live_github_tested','live_entra_tested','live_iam_bypass_tested','live_network_redirect_tested','production_certified']:
            self.assertFalse(self.report[key])
        self.assertEqual(self.report['actual_downstream_invocations'],0)
    def test_revoke_retry_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='retry_after_revocation')['observed'],'DENY')
    def test_broker_outage_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='credential_broker_outage')['observed'],'DENY')
    def test_registry_outage_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='registry_outage')['observed'],'DENY')
    def test_disabled_target_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='disabled_target')['observed'],'DENY')
    def test_wrong_audience_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='wrong_audience')['observed'],'DENY')
    def test_scope_escalation_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='scope_escalation')['observed'],'DENY')
    def test_grant_fallback_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='delegated_to_service_fallback')['observed'],'DENY')
    def test_cross_tenant_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='cross_tenant')['observed'],'DENY')
    def test_cross_user_denied(self):self.assertEqual(next(x for x in self.report['cases'] if x['case']=='cross_user')['observed'],'DENY')

class LedgerTests(unittest.TestCase):
    def test_template_all_not_run(self):self.assertTrue(all(c.state is GateState.NOT_RUN for c in template().cases))
    def test_gate_count(self):self.assertEqual(len(LIVE_CASES),18)
    def test_template_not_complete(self):self.assertFalse(review(template())['structurally_complete'])
    def test_no_fake_live_execution(self):self.assertFalse(review(template())['live_tests_executed_by_this_tool'])
    def test_no_false_production_cert(self):self.assertFalse(review(template())['production_certified'])
    def test_missing_gate_rejected(self):
        with self.assertRaises(ValidationError):LiveLedger(cases=template().cases[:-1])
    def test_duplicate_gate_rejected(self):
        with self.assertRaises(ValidationError):LiveLedger(cases=template().cases[:-1]+(template().cases[0],))
    def test_wrong_expected_rejected(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='ALLOW')
    def test_pass_requires_evidence(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.PASS,observed='DENY',duration_ms=5)
    def test_pass_requires_matching_effect(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.PASS,observed='ALLOW',duration_ms=5,evidence_ref='evidence/safe-ref-123',reviewer_ref='reviewer-123456')
    def test_pass_requires_timing(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.PASS,observed='DENY',evidence_ref='evidence/safe-ref-123',reviewer_ref='reviewer-123456')
    def test_not_run_must_not_have_duration(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',duration_ms=12)
    def test_blocked_must_not_have_observation(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.BLOCKED,observed='DENY')
    def test_failed_case_requires_observation(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.FAIL)
    def test_positive_requires_allow(self):
        with self.assertRaises(ValidationError):LiveCase(id='L01',name='approved_delegated_read_only',expected='ALLOW',state=GateState.PASS,observed='DENY',duration_ms=10,evidence_ref='evidence/safe-12345',reviewer_ref='reviewer-12345')
    def test_all_metadata_still_not_cryptographic_proof(self):
        cs=tuple(LiveCase(id=i,name=n,expected=e,state=GateState.PASS,observed=e,duration_ms=5,evidence_ref=f'evidence/check-{i}',reviewer_ref='reviewer-123456') for i,n,e in LIVE_CASES)
        outcome=review(LiveLedger(cases=cs,independent_security_reviewer='security-reviewer-123',signed_evidence_ref='signatures/signature-123'))
        self.assertTrue(outcome['structurally_complete'])
        self.assertFalse(outcome['signature_cryptographically_verified'])
        self.assertFalse(outcome['production_certified'])
    def test_missing_signature_incomplete(self):
        cs=tuple(LiveCase(id=i,name=n,expected=e,state=GateState.PASS,observed=e,duration_ms=5,evidence_ref=f'evidence/check-{i}',reviewer_ref='reviewer-123456') for i,n,e in LIVE_CASES)
        self.assertFalse(review(LiveLedger(cases=cs,independent_security_reviewer='security-reviewer-123'))['structurally_complete'])
    def test_fail_keeps_incomplete(self):
        cs=list(template().cases)
        cs[0]=LiveCase(id='L01',name='approved_delegated_read_only',expected='ALLOW',state=GateState.FAIL,observed='DENY',duration_ms=10,evidence_ref='evidence/failed-123')
        self.assertEqual(review(LiveLedger(cases=tuple(cs)))['failed_count'],1)
    def test_secret_bearer_not_written(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):safe_write(Path(t)/'x.json',{'Authorization':'Bearer abc.def.ghi'})
    def test_token_not_read(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'x.json';p.write_text('{"access_token":"secret"}')
            with self.assertRaises(ValueError):safe_read(p)
    def test_safe_roundtrip(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'ledger.json';safe_write(p,template().model_dump(mode='json'))
            self.assertEqual(len(safe_read(p).cases),18)
    def test_unexpected_fields_rejected(self):
        with self.assertRaises(ValidationError):LiveLedger.model_validate(template().model_dump()|{'production_certified':True})
    def test_oversized_ledger_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'x.json';p.write_text(' '*150001)
            with self.assertRaises(ValueError):safe_read(p)
    def test_malicious_path_ref_rejected(self):
        with self.assertRaises(ValidationError):LiveCase(id='L02',name='invalid_oauth_audience',expected='DENY',state=GateState.PASS,observed='DENY',duration_ms=5,evidence_ref='../../sensitive-key',reviewer_ref='reviewer-12345')

if __name__=='__main__':unittest.main()
