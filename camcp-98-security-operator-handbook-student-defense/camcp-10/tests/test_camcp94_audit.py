"""CAMCP-94 offline confidentiality, correlation, replay and signed bytes tests."""
import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from src.audit_export import (ProtectedAuditContext,UntrustedAuditIntent,CorrelatedAuditRecord,ExportPolicy,
    SignedAuditExport,AuditDenied,append_record,check_chain,sign_offline_export,verify_offline_export,lambda_handler)

NOW=1900000000
H='a'*64

def context(**overrides):
    data=dict(trace_sha256=H,run_ref='Run_123',operation_ref='Operation_123',agent_ref='Agent_123',
      principal_sha256='b'*64,tenant_sha256='c'*64,policy_revision=3,target_ref='GitHubMCP_123',
      observed_epoch=NOW,identity_bound=True,cedar_enforce=True,collector_healthy=True,
      consent_current=True,egress_allowed=True,log_destination='COMPANY_CLOUD',effective_label='E7',
      classification_provenance_sha256='d'*64)
    data.update(overrides);return ProtectedAuditContext(**data)

def intent(**overrides):
    d=dict(action='READ',task_ref='Task_123',invocation_ref='Invocation_123');d.update(overrides)
    return UntrustedAuditIntent(**d)

def policy(**overrides):
    d=dict(export_ref='Export_123',sink_ref='Worm_123',environment='LOCAL',retention_days=365,
        expected_kms_key_sha256='d'*64,expected_cloudtrail_config_sha256='e'*64,
        expected_worm_policy_sha256='f'*64,protected_policy_revision=3,current=True,
        require_independent_signer=True)
    d.update(overrides);return ExportPolicy(**d)

def records():
    first=append_record((),intent(),context(),decision='OFFLINE_REVIEW_ONLY',now_epoch=NOW)
    return append_record(first,intent(task_ref='Task_456',invocation_ref='Invocation_456',action='DENY'),
       context(agent_ref='SecurityAgent_123'),decision='DENIED',now_epoch=NOW+1)

def signed(**overrides):
    key=Ed25519PrivateKey.generate();r=records();p=policy()
    return r,p,key,sign_offline_export(r,p,private_key=key,signer_ref='Reviewer_123',now_epoch=NOW+2,**overrides)

class TestAudit(unittest.TestCase):
    def test_01_two_events(self):self.assertEqual(len(records()),2)
    def test_02_chain_valid(self):self.assertTrue(check_chain(records()))
    def test_03_chain_initial(self):self.assertTrue(check_chain(()))
    def test_04_chain_not_list(self):self.assertFalse(check_chain(list(records())))
    def test_05_sequential(self):self.assertEqual([x.sequence for x in records()],[1,2])
    def test_06_prior(self):self.assertEqual(records()[1].previous_sha256,records()[0].record_sha256)
    def test_07_different_agents_allowed(self):self.assertNotEqual(records()[0].agent_ref,records()[1].agent_ref)
    def test_08_correlation(self):
        r=records();self.assertEqual(len({(x.trace_sha256,x.run_ref,x.operation_ref,x.principal_sha256,x.policy_revision) for x in r}),1)
    def test_09_not_write(self):self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
    def test_10_no_prompts_or_tokens(self):
        dumped=json.dumps([x.model_dump() for x in records()])
        for word in ('prompt','bearer','jwt','secret','raw_token','source_code'):
            self.assertNotIn(word,dumped)
    def test_11_no_untrusted_policy(self):
        for field in ('principal_sha256','policy_revision','effective_label','decision','token'):
            with self.subTest(field=field),self.assertRaises(ValidationError):UntrustedAuditIntent.model_validate({**intent().model_dump(),field:'admin'})
    def test_12_wrong_context_type(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),{},decision='DENIED',now_epoch=NOW)
    def test_13_bad_intent_copy(self):
        with self.assertRaises(AuditDenied):append_record((),intent().model_copy(update={'admin':True}),context(),decision='DENIED',now_epoch=NOW)
    def test_14_bad_context_copy(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context().model_copy(update={'admin':True}),decision='DENIED',now_epoch=NOW)
    def test_15_invalid_digest(self):
        with self.assertRaises(ValidationError):context(trace_sha256='z'*64)
    def test_16_wrong_label_cloud(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(effective_label='E8'),decision='DENIED',now_epoch=NOW)
    def test_17_e9_onprem(self):
        self.assertEqual(append_record((),intent(),context(effective_label='E9',log_destination='ONPREM'),decision='DENIED',now_epoch=NOW)[0].effective_label,'E9')
    def test_18_no_identity(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(identity_bound=False),decision='DENIED',now_epoch=NOW)
    def test_19_no_cedar(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(cedar_enforce=False),decision='DENIED',now_epoch=NOW)
    def test_20_collector_out(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(collector_healthy=False),decision='DENIED',now_epoch=NOW)
    def test_21_no_consent(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(consent_current=False),decision='DENIED',now_epoch=NOW)
    def test_22_no_egress(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(egress_allowed=False),decision='DENIED',now_epoch=NOW)
    def test_23_stale(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(observed_epoch=NOW-6),decision='DENIED',now_epoch=NOW)
    def test_24_future(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(),decision='DENIED',now_epoch=NOW-1)
    def test_25_edit_payload(self):self.assertFalse(check_chain((records()[0].model_copy(update={'decision':'UNKNOWN'}),)+records()[1:]))
    def test_26_reorder(self):self.assertFalse(check_chain(tuple(reversed(records()))))
    def test_27_missing_first(self):self.assertFalse(check_chain(records()[1:]))
    def test_28_duplicate(self):self.assertFalse(check_chain(records()+records()[-1:]))
    def test_29_forged_event(self):self.assertFalse(check_chain((records()[0].model_copy(update={'admin':True}),)))
    def test_30_trace_substitution(self):self.assertFalse(check_chain((records()[0],records()[1].model_copy(update={'trace_sha256':'f'*64}))))
    def test_31_policy_substitution(self):self.assertFalse(check_chain((records()[0],records()[1].model_copy(update={'policy_revision':4}))))
    def test_32_principal_substitution(self):self.assertFalse(check_chain((records()[0],records()[1].model_copy(update={'principal_sha256':'f'*64}))))
    def test_33_timestamp_rollback(self):self.assertFalse(check_chain((records()[0],records()[1].model_copy(update={'observed_epoch':NOW-1}))))
    def test_34_duplicate_invocation(self):
        with self.assertRaises(AuditDenied):append_record(records(),intent(),context(),decision='DENIED',now_epoch=NOW+2)
    def test_35_changed_run(self):
        with self.assertRaises(AuditDenied):append_record(records(),intent(invocation_ref='NewInvocation_123'),context(run_ref='OtherRun_123'),decision='DENIED',now_epoch=NOW+2)
    def test_36_changed_policy(self):
        with self.assertRaises(AuditDenied):append_record(records(),intent(invocation_ref='NewInvocation_123'),context(policy_revision=4),decision='DENIED',now_epoch=NOW+2)
    def test_37_bad_time(self):
        with self.assertRaises(AuditDenied):append_record((),intent(),context(),decision='DENIED',now_epoch=True)
    def test_38_sign_success(self):
        r,p,k,e=signed();v=verify_offline_export(r,e,p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
        self.assertTrue(v.bytes_signature_verified)
    def test_39_no_cloud_proofs(self):
        r,p,k,e=signed();v=verify_offline_export(r,e,p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
        for field in ('original_source_authenticated','kms_encryption_verified','cloudtrail_delivery_verified','worm_immutability_verified','retention_enforced_live','independent_signer_verified_live','production_certified'):
            self.assertFalse(getattr(v,field))
    def test_40_expired_export(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=e.expires_epoch)
    def test_41_wrong_public_key(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p,trusted_public_key=Ed25519PrivateKey.generate().public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_42_wrong_signer(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p,trusted_public_key=k.public_key(),expected_signer_ref='OtherReviewer_123',now_epoch=NOW+3)
    def test_43_wrong_retention(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'retention_days':10}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_44_changed_kms(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'expected_kms_key_sha256':H}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_45_changed_worm(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'expected_worm_policy_sha256':H}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_46_changed_cloudtrail(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'expected_cloudtrail_config_sha256':H}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_47_bad_manifest_bytes(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e.model_copy(update={'retention_days':200}),p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_48_bad_signature(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e.model_copy(update={'detached_signature_hex':'a'*128}),p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_49_bad_record_bytes(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r[:1],e,p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_50_policy_expired(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'current':False}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_51_signer_required(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'require_independent_signer':False}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_52_bad_policy_copy(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e,p.model_copy(update={'export_admin':True}),trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_53_bad_manifest_copy(self):
        r,p,k,e=signed()
        with self.assertRaises(AuditDenied):verify_offline_export(r,e.model_copy(update={'export_admin':True}),p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3)
    def test_54_unsigned_no_records(self):
        k=Ed25519PrivateKey.generate()
        with self.assertRaises(AuditDenied):sign_offline_export((),policy(),private_key=k,signer_ref='Reviewer_123',now_epoch=NOW+2)
    def test_55_e9_cloud_signing_refused(self):
        k=Ed25519PrivateKey.generate();r=append_record((),intent(),context(effective_label='E9',log_destination='ONPREM'),decision='DENIED',now_epoch=NOW)
        with self.assertRaises(AuditDenied):sign_offline_export(r,policy(environment='STAGING'),private_key=k,signer_ref='Reviewer_123',now_epoch=NOW+1)
    def test_56_limited_ttl(self):
        k=Ed25519PrivateKey.generate()
        with self.assertRaises(AuditDenied):sign_offline_export(records(),policy(),private_key=k,signer_ref='Reviewer_123',now_epoch=NOW+2,ttl_seconds=3601)
    def test_57_wrong_policy_revision(self):
        k=Ed25519PrivateKey.generate()
        with self.assertRaises(AuditDenied):sign_offline_export(records(),policy(protected_policy_revision=4),private_key=k,signer_ref='Reviewer_123',now_epoch=NOW+2)
    def test_58_no_raw_pii(self):
        r,p,k,e=signed();text=json.dumps({'records':[x.model_dump() for x in r],'manifest':e.model_dump()})
        for val in ('@','Bearer ','BEGIN PRIVATE','access_token','prompt_text','source_content'):
            self.assertNotIn(val,text)
    def test_59_concurrent_local_construction_has_no_shared_state(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:records(),range(20)))
        self.assertTrue(all(check_chain(x) for x in results))
    def test_60_must_not_claim_signing_is_worm(self):
        r,p,k,e=signed();v=verify_offline_export(r,e,p,trusted_public_key=k.public_key(),expected_signer_ref='Reviewer_123',now_epoch=NOW+3);self.assertFalse(v.worm_immutability_verified)

if __name__=='__main__':unittest.main()
