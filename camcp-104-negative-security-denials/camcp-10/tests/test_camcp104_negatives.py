"""Offline fixture evidence tests. Not claims about live Entra/GitHub/AWS."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
from src.final_github_demo import Denied
from src.negative_security_demo import (NegativeIntent,ProtectedNegativeContext,NegativeRecord,
    SignedNegativeReport,NegativeReview,DENIALS,negative_review,make_record,check_chain,
    sign_mock_report,verify_mock_report,lambda_handler)

NOW=1796140000
H='a'*64
GOOD=dict(operation_ref='operation_01',invocation_ref='invocation_01',repo_ref='org/demo',
    mcp_target_ref='github_target_01',approved_repo_ref='org/demo',approved_target_ref='github_target_01',
    principal_pseudonym_sha256='1'*64,tenant_pseudonym_sha256='2'*64,
    github_user_pseudonym_sha256='3'*64,policy_revision='policy_revision_01',catalog_sha256='4'*64,
    observed_epoch=NOW,expires_epoch=NOW+40,
    jwt_issuer_valid=True,jwt_audience_valid=True,jwt_tenant_valid=True,jwt_signature_valid=True,
    jwt_time_valid=True,employee_active=True,original_consent_current=True,user_oauth_active=True,
    github_user_bound=True,no_token_passthrough=True,cedar_enforce=True,cedar_permit=True,
    policy_service_healthy=True,broker_healthy=True,gateway_healthy=True,
    authenticated_catalog=True,catalog_matches_pinned=True,direct_mcp_path_blocked=True,
    tool_text_quarantined=True,egress_permit=True,expected_scope_permit=True,write_exception_valid=True,
    approved_action='create_issue')

def fixture(reason='BAD_ISSUER',**updates):
    fields={
       'BAD_ISSUER':{'jwt_issuer_valid':False},'BAD_AUDIENCE':{'jwt_audience_valid':False},
       'BAD_TENANT':{'jwt_tenant_valid':False},'EXPIRED_JWT':{'jwt_time_valid':False},
       'UNCONSENTED_USER':{'original_consent_current':False},
       'REVOKED_OAUTH':{'user_oauth_active':False},'CEDAR_DENY':{'cedar_permit':False},
       'POLICY_OUTAGE':{'policy_service_healthy':False},'DIRECT_MCP_BYPASS':{'direct_mcp_path_blocked':False},
       'CATALOG_DRIFT':{'catalog_matches_pinned':False},'WRITE_EXPANSION':{},
       'REVOKED_EMPLOYEE':{'employee_active':False},'STALE_POLICY':{},
       'WRONG_GITHUB_USER':{'github_user_bound':False},
       'WRONG_REPO':{'approved_repo_ref':'other/demo'},
       'WRONG_SCOPE':{'expected_scope_permit':False},'BROKER_OUTAGE':{'broker_healthy':False},
       'UNVERIFIED_JWT':{'jwt_signature_valid':False},'TOOL_INJECTION':{'tool_text_quarantined':False},
       'NO_ORIGINAL_APPROVAL':{'write_exception_valid':False},
       'EGRESS_DENY':{'egress_permit':False},'GATEWAY_DOWN':{'gateway_healthy':False},
       'UNEXPECTED_TOKEN_REUSE':{'no_token_passthrough':False},
    }[reason]
    i=NegativeIntent(operation_ref='operation_01',invocation_ref='invocation_01',trace_sha256='5'*64,
       repo_ref='org/demo',mcp_target_ref='github_target_01',action='create_issue',args_sha256=H)
    if reason=='WRITE_EXPANSION':i=i.model_copy(update={'action':'delete_issue'})
    kwargs={**GOOD,**fields,**updates}
    c=ProtectedNegativeContext(**kwargs)
    return i,c

def demo_report():
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    i,c=fixture()
    r=make_record(1,'0'*64,i,c,'BAD_ISSUER',NOW)
    report=sign_mock_report((r,), 'mock_signer_01',key)
    return report,pub

class NegativeSecurityTests(unittest.TestCase):
    def test_all_negative_scenarios(self):
        for reason in DENIALS:
            with self.subTest(reason=reason):
                i,c=fixture(reason)
                t=NOW+40 if reason=='STALE_POLICY' else NOW
                review=negative_review(i,c,t,reason)
                self.assertEqual(review.decision,'DENIED')
                self.assertFalse(review.downstream_invocation_performed)
                self.assertFalse(review.real_no_downstream_effect_verified)
                self.assertFalse(review.production_certified)
    def test_reason_without_fault_is_rejected(self):
        i,c=fixture()
        for reason in DENIALS:
            if reason in ('BAD_ISSUER','STALE_POLICY'):continue
            with self.subTest(reason=reason):
                with self.assertRaises(Denied):negative_review(i,c,NOW,reason)
    def test_mismatched_scope_denied(self):
        i,c=fixture();i=i.model_copy(update={'repo_ref':'another/repo'})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_mismatched_target_denied(self):
        i,c=fixture();i=i.model_copy(update={'mcp_target_ref':'another_target'})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_mismatched_invocation_denied(self):
        i,c=fixture();i=i.model_copy(update={'invocation_ref':'another_invocation'})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_forged_context_fields_denied(self):
        i,c=fixture();c=c.model_copy(update={'raw_token':'ghp_do_not_log'})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_forged_intent_fields_denied(self):
        i,c=fixture();i=i.model_copy(update={'is_admin':True})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_context_revoked_after_fixture_capture_denied(self):
        i,c=fixture();c=c.model_copy(update={'jwt_issuer_valid':True})
        with self.assertRaises(Denied):negative_review(i,c,NOW,'BAD_ISSUER')
    def test_bad_reason_denied(self):
        i,c=fixture()
        with self.assertRaises(Denied):negative_review(i,c,NOW,'I_PROMISE_IT_PASSED')
    def test_stale_protected_observation_denied(self):
        i,c=fixture()
        with self.assertRaises(Denied):negative_review(i,c,NOW+61,'BAD_ISSUER')
    def test_future_protected_observation_denied(self):
        i,c=fixture()
        with self.assertRaises(Denied):negative_review(i,c,NOW-1,'BAD_ISSUER')
    def test_boolean_as_clock_denied(self):
        i,c=fixture()
        with self.assertRaises(Denied):negative_review(i,c,True,'BAD_ISSUER')
    def test_signed_fixture_is_not_provider_evidence(self):
        report,pub=demo_report()
        review=verify_mock_report(report,'mock_signer_01',pub)
        for f in ('original_signed_gateway_log_verified','real_no_downstream_effect_verified',
                  'real_enterprise_bypass_blocked','github_write_performed','production_certified'):
            self.assertFalse(getattr(review,f))
    def test_wrong_public_key_rejected(self):
        report,_=demo_report();_,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report,'mock_signer_01',pub)
    def test_wrong_signer_ref_rejected(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report,'other_signer',pub)
    def test_tampered_reason_rejected(self):
        report,pub=demo_report();r=report.records[0].model_copy(update={'reason':'CEDAR_DENY'})
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'records':(r,)}),'mock_signer_01',pub)
    def test_tampered_trace_rejected(self):
        report,pub=demo_report();r=report.records[0].model_copy(update={'trace_sha256':'a'*64})
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'records':(r,)}),'mock_signer_01',pub)
    def test_tampered_chain_head_rejected(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'last_sha256':'9'*64}),'mock_signer_01',pub)
    def test_tampered_signature_rejected(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'signature_hex':'0'*128}),'mock_signer_01',pub)
    def test_hidden_record_field_rejected(self):
        report,pub=demo_report();r=report.records[0].model_copy(update={'jwt':'secret'})
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'records':(r,)}),'mock_signer_01',pub)
    def test_hidden_report_field_rejected(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'token':'secret'}),'mock_signer_01',pub)
    def test_empty_chain_denied(self):
        with self.assertRaises(Denied):check_chain(())
    def test_missing_middle_record_denied(self):
        i,c=fixture();a=make_record(1,'0'*64,i,c,'BAD_ISSUER',NOW)
        i2,c2=fixture('REVOKED_OAUTH');i2=i2.model_copy(update={'invocation_ref':'new_invocation'});c2=c2.model_copy(update={'invocation_ref':'new_invocation'})
        b=make_record(2,a.record_sha256,i2,c2,'REVOKED_OAUTH',NOW)
        with self.assertRaises(Denied):check_chain((b,))
    def test_duplicate_operation_denied(self):
        i,c=fixture();a=make_record(1,'0'*64,i,c,'BAD_ISSUER',NOW)
        b=make_record(2,a.record_sha256,i,c,'BAD_ISSUER',NOW)
        with self.assertRaises(Denied):check_chain((a,b))
    def test_valid_two_event_chain(self):
        i,c=fixture();a=make_record(1,'0'*64,i,c,'BAD_ISSUER',NOW)
        i2,c2=fixture('CEDAR_DENY');i2=i2.model_copy(update={'invocation_ref':'other_invocation'});c2=c2.model_copy(update={'invocation_ref':'other_invocation'})
        b=make_record(2,a.record_sha256,i2,c2,'CEDAR_DENY',NOW)
        self.assertEqual(check_chain((a,b)),b.record_sha256)
    def test_record_wrong_hash_denied(self):
        i,c=fixture();r=make_record(1,'0'*64,i,c,'BAD_ISSUER',NOW)
        with self.assertRaises(Denied):check_chain((r.model_copy(update={'record_sha256':'0'*64}),))
    def test_secret_can_not_enter_contract(self):
        i,c=fixture()
        with self.assertRaises(ValidationError):NegativeIntent(**i.model_dump(),access_token='secret')
        with self.assertRaises(ValidationError):ProtectedNegativeContext(**c.model_dump(),raw_prompt='hello')
    def test_write_expansion_refusal(self):
        for action in ('create_pull_request','delete_issue','admin_repo'):
            with self.subTest(action=action):
                i,c=fixture('WRITE_EXPANSION');i=i.model_copy(update={'action':action})
                self.assertEqual(negative_review(i,c,NOW,'WRITE_EXPANSION').decision,'DENIED')
    def test_lambda_refuses_requests(self):
        self.assertEqual(lambda_handler({'action':'create_issue'},None)['statusCode'],403)
    def test_invalid_ref_rejected(self):
        i,c=fixture()
        with self.assertRaises(ValidationError):NegativeIntent(**{**i.model_dump(),'repo_ref':'../evil'})
    def test_report_no_raw_fields(self):
        report,pub=demo_report();s=report.model_dump_json()
        for t in ('access_token','private_key','bearer ', 'github_pat_','client_secret'):
            self.assertNotIn(t,s)
    def test_signer_does_not_export_private_key(self):
        report,pub=demo_report()
        self.assertEqual(len(pub),32)
        self.assertEqual(len(report.signature_hex),128)
    def test_sign_wrong_type_rejected(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report,'mock_signer_01','not_bytes')
    def test_report_unexpected_environment_forgery(self):
        report,pub=demo_report()
        with self.assertRaises(Denied):verify_mock_report(report.model_copy(update={'environment':'STAGING'}),'mock_signer_01',pub)
    def test_reason_label_not_authority(self):
        i,c=fixture('BAD_ISSUER')
        self.assertFalse(negative_review(i,c,NOW,'BAD_ISSUER').live_security_accepted)

if __name__=='__main__':unittest.main()
