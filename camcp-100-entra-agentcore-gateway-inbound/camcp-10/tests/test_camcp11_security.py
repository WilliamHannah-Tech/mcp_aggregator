"""CAMCP-11 offline security invariants, classification rules and audit integrity."""
import dataclasses
import json
import unittest
from pydantic import ValidationError
from src.security_resilience import (UntrustedAction,ProtectedDecision,SecurityDenied,
    SecurityReceipt,AuditEvent,review_boundary,append_audit,verify_audit,lambda_handler)

NOW=1800000000
H='a'*64

def intent(**kw):
    data=dict(operation_ref='Operation_123',agent_ref='Agent_123',tool_ref='Tool_123',
      target_ref='GithubMCP_123',action='READ',trace_sha256=H)
    data.update(kw);return UntrustedAction(**data)

def protected(**kw):
    data=dict(operation_ref='Operation_123',agent_ref='Agent_123',tool_ref='Tool_123',
      target_ref='GithubMCP_123',trace_sha256=H,principal_fingerprint='b'*64,
      tenant_fingerprint='c'*64,policy_revision=3,observed_epoch=NOW,
      issuer_expected='https://login.example.invalid',issuer_observed='https://login.example.invalid',
      audience_expected='api://camcp',audience_observed='api://camcp',
      token_not_before=NOW-100,token_expires=NOW+100,
      signature_verified=True,subject_bound=True,tenant_bound=True,
      delegated_consent_current=True,cedar_enforce=True,cedar_permit=True,
      broker_user_bound=True,direct_mcp_bypass_blocked=True,
      revoked=False,dependencies_healthy=True,assigned_label='E6',inherited_label='E6',
      destination='COMPANY_CLOUD',is_write=False)
    data.update(kw);return ProtectedDecision(**data)

def check(**changes):return review_boundary(intent(),protected(**changes),now_epoch=NOW)

class Tests(unittest.TestCase):
    def test_01_success_review(self):self.assertEqual(check().mode,'OFFLINE_BOUNDARY_REVIEW_ONLY')
    def test_02_not_execution(self):
        r=check();self.assertFalse(any((r.execution_permitted,r.live_jwt_verified,r.live_cedar_verified,r.cloud_egress_verified,r.mcp_dispatched,r.production_certified)))
    def test_03_exact_trace(self):self.assertEqual(check().trace_sha256,H)
    def test_04_principal_redacted(self):self.assertNotIn('principal_fingerprint',check().model_dump())
    def test_05_wrong_audience(self):
        with self.assertRaises(SecurityDenied):check(audience_observed='api://other')
    def test_06_wrong_issuer(self):
        with self.assertRaises(SecurityDenied):check(issuer_observed='https://attacker.invalid')
    def test_07_expired(self):
        with self.assertRaises(SecurityDenied):check(token_expires=NOW)
    def test_08_before_nbf(self):
        with self.assertRaises(SecurityDenied):check(token_not_before=NOW+1,token_expires=NOW+100)
    def test_09_unverified_signature(self):
        with self.assertRaises(SecurityDenied):check(signature_verified=False)
    def test_10_subject_unbound(self):
        with self.assertRaises(SecurityDenied):check(subject_bound=False)
    def test_11_tenant_unbound(self):
        with self.assertRaises(SecurityDenied):check(tenant_bound=False)
    def test_12_consent_revoked(self):
        with self.assertRaises(SecurityDenied):check(delegated_consent_current=False)
    def test_13_cedar_logonly(self):
        with self.assertRaises(SecurityDenied):check(cedar_enforce=False)
    def test_14_cedar_deny(self):
        with self.assertRaises(SecurityDenied):check(cedar_permit=False)
    def test_15_broker_not_bound(self):
        with self.assertRaises(SecurityDenied):check(broker_user_bound=False)
    def test_16_bypass_not_blocked(self):
        with self.assertRaises(SecurityDenied):check(direct_mcp_bypass_blocked=False)
    def test_17_revoked(self):
        with self.assertRaises(SecurityDenied):check(revoked=True)
    def test_18_dependency_outage(self):
        with self.assertRaises(SecurityDenied):check(dependencies_healthy=False)
    def test_19_write_forbidden(self):
        with self.assertRaises(SecurityDenied):check(is_write=True)
    def test_20_stale_snapshot(self):
        with self.assertRaises(SecurityDenied):check(observed_epoch=NOW-6)
    def test_21_future_snapshot(self):
        with self.assertRaises(SecurityDenied):check(observed_epoch=NOW+1)
    def test_22_no_caller_role(self):
        for k in ('role','principal','cedar_permit','classification','api_key','server_url','token'):
            with self.subTest(k=k),self.assertRaises(ValidationError):
                UntrustedAction.model_validate({**intent().model_dump(),k:'Admin'})
    def test_23_bad_modelcopy_intent(self):
        with self.assertRaises(SecurityDenied):review_boundary(intent().model_copy(update={'admin':True}),protected(),now_epoch=NOW)
    def test_24_bad_modelcopy_protected(self):
        with self.assertRaises(SecurityDenied):review_boundary(intent(),protected().model_copy(update={'override':True}),now_epoch=NOW)
    def test_25_wrong_operation(self):
        with self.assertRaises(SecurityDenied):check(operation_ref='Operation_other')
    def test_26_wrong_agent(self):
        with self.assertRaises(SecurityDenied):check(agent_ref='Agent_other')
    def test_27_wrong_tool(self):
        with self.assertRaises(SecurityDenied):check(tool_ref='Tool_other')
    def test_28_wrong_target(self):
        with self.assertRaises(SecurityDenied):check(target_ref='OtherMcp_123')
    def test_29_wrong_trace(self):
        with self.assertRaises(SecurityDenied):check(trace_sha256='f'*64)
    def test_30_e7_cloud_allowed(self):self.assertEqual(check(assigned_label='E7').effective_label,'E7')
    def test_31_e7_onprem_allowed(self):self.assertEqual(check(assigned_label='E7',destination='ONPREM').effective_label,'E7')
    def test_32_e7_external_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E7',destination='EXTERNAL')
    def test_33_e8_onprem_allowed(self):self.assertEqual(check(assigned_label='E8',destination='ONPREM').effective_label,'E8')
    def test_34_e8_company_cloud_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E8',destination='COMPANY_CLOUD')
    def test_35_e8_external_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E8',destination='EXTERNAL')
    def test_36_e9_onprem_allowed(self):self.assertEqual(check(assigned_label='E9',destination='ONPREM').effective_label,'E9')
    def test_37_e9_company_cloud_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E9',destination='COMPANY_CLOUD')
    def test_38_e9_external_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E9',destination='EXTERNAL')
    def test_39_inherited_e9_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E3',inherited_label='E9',destination='COMPANY_CLOUD')
    def test_40_inherited_e8_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E2',inherited_label='E8',destination='EXTERNAL')
    def test_41_inherited_e7_external_denied(self):
        with self.assertRaises(SecurityDenied):check(assigned_label='E3',inherited_label='E7',destination='EXTERNAL')
    def test_42_inheritance_effective(self):self.assertEqual(check(assigned_label='E5',inherited_label='E7').effective_label,'E7')
    def test_43_e6_external_requires_other_controls(self):self.assertEqual(check(destination='EXTERNAL').effective_label,'E6')
    def test_44_bad_label(self):
        with self.assertRaises(ValidationError):protected(assigned_label='UNKNOWN')
    def test_45_bad_destination(self):
        with self.assertRaises(ValidationError):protected(destination='UNTRUSTED')
    def test_46_bad_trace_format(self):
        with self.assertRaises(ValidationError):intent(trace_sha256='abc')
    def test_47_bool_epoch_deny(self):
        with self.assertRaises(SecurityDenied):review_boundary(intent(),protected(),now_epoch=True)
    def test_48_audit_empty(self):self.assertTrue(verify_audit(()))
    def test_49_audit_append(self):
        events=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertTrue(verify_audit(events));self.assertEqual(len(events),1)
    def test_50_audit_two_events(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        e=append_audit(e,receipt=check(),protected=protected(),action='LIST',decision='UNKNOWN',observed_epoch=NOW+1)
        self.assertTrue(verify_audit(e));self.assertEqual(e[1].prior_sha256,e[0].event_sha256)
    def test_51_audit_no_raw(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        data=e[0].model_dump_json()
        for s in ('issuer_observed','token_not_before','api_key','prompt','credential','tenant_fingerprint'):
            self.assertNotIn(s,data)
    def test_52_audit_digests(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertEqual(len(e[0].event_sha256),64)
    def test_53_audit_tamper_action(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertFalse(verify_audit((e[0].model_copy(update={'action':'DENY'}),)))
    def test_54_audit_tamper_hash(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertFalse(verify_audit((e[0].model_copy(update={'event_sha256':'1'*64}),)))
    def test_55_audit_tamper_sequence(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertFalse(verify_audit((e[0].model_copy(update={'seq':2}),)))
    def test_56_audit_reordering(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        e=append_audit(e,receipt=check(),protected=protected(),action='LIST',decision='UNKNOWN',observed_epoch=NOW+1)
        self.assertFalse(verify_audit((e[1],e[0])))
    def test_57_audit_hidden_extra(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        self.assertFalse(verify_audit((e[0].model_copy(update={'raw_token':'sensitive'}),)))
    def test_58_audit_wont_extend_tampered(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
        with self.assertRaises(SecurityDenied):append_audit((e[0].model_copy(update={'action':'DENY'}),),receipt=check(),protected=protected(),action='LIST',decision='UNKNOWN',observed_epoch=NOW+1)
    def test_59_audit_forged_receipt(self):
        with self.assertRaises(SecurityDenied):append_audit((),receipt=check().model_copy(update={'admin':True}),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
    def test_60_audit_mismatched_policy(self):
        with self.assertRaises(SecurityDenied):append_audit((),receipt=check(),protected=protected(policy_revision=4),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
    def test_61_audit_reject_raw_fields(self):
        e=append_audit((),receipt=check(),protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)[0]
        with self.assertRaises(ValidationError):AuditEvent.model_validate({**e.model_dump(),'raw_prompt':'reveal private keys'})
    def test_62_deny_lambda(self):self.assertEqual(lambda_handler({'token':'fake'},None)['decision'],'DENIED')
    def test_63_action_fingerprint(self):
        a=review_boundary(intent(),protected(),now_epoch=NOW)
        b=review_boundary(intent(action='LIST'),protected(),now_epoch=NOW)
        self.assertNotEqual(a.event_fingerprint,b.event_fingerprint)
    def test_64_deterministic_fingerprint(self):self.assertEqual(check().event_fingerprint,check().event_fingerprint)

if __name__=='__main__':unittest.main()
