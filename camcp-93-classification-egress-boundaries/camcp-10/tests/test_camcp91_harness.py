"""CAMCP-91 local threat catalog + signature checks; NEVER live proof."""
import base64
import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
from src.security_harness import (CASES,HarnessDenied,ThreatCase,HarnessInventory,CaseOutcome,
    EvidenceManifest,DetachedSignature,initial_inventory,build_manifest,canonical_bytes,
    verify_signed_manifest,test_harness_ready as _harness_ready_fn,lambda_handler)

NOW=1800000000

def cases(observed=None):
    if observed is None:observed={}
    return tuple(CaseOutcome(case_id=x[0],observed=observed.get(x[0],'NOT_RUN'),observed_epoch=NOW,
        observation_sha256=hashlib.sha256(x[0].encode()).hexdigest()) for x in CASES)

def fixture(*,inv=None,reported=None,issued=NOW):
    inv=initial_inventory() if inv is None else inv
    m=build_manifest(inv,cases(reported),run_id='Run_1234',issuer_ref='Tester_1234',observed_epoch=issued)
    k=Ed25519PrivateKey.generate()
    raw=k.public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
    sig=DetachedSignature(key_id='StudentKey_1234',signature_b64=base64.b64encode(k.sign(canonical_bytes(m))).decode())
    return inv,m,k,raw,sig

def verify(inv,m,pub,sig,**kw):
    return verify_signed_manifest(inv,m,sig,trust_key_id='StudentKey_1234',trusted_ed25519_public_key=pub,now_epoch=NOW,**kw)

class Tests(unittest.TestCase):
    def test_inventory_exact(self):self.assertEqual(len(initial_inventory().cases),24)
    def test_inventory_dry(self):self.assertTrue(_harness_ready_fn(initial_inventory()))
    def test_no_network_permissions(self):
        with self.assertRaises(ValidationError):HarnessInventory.model_validate({**initial_inventory().model_dump(),'network_enabled':True})
    def test_no_side_effects(self):
        with self.assertRaises(ValidationError):HarnessInventory.model_validate({**initial_inventory().model_dump(),'external_side_effects_enabled':True})
    def test_no_live_authority_claim(self):
        with self.assertRaises(ValidationError):HarnessInventory.model_validate({**initial_inventory().model_dump(),'authority':'LIVE_VERIFIED'})
    def test_missing_case(self):
        with self.assertRaises(ValidationError):initial_inventory().model_copy(update={'cases':tuple()}).model_validate(initial_inventory().model_copy(update={'cases':tuple()}).model_dump())
    def test_reordered_case(self):
        x=initial_inventory();l=list(x.cases);l[0],l[1]=l[1],l[0]
        with self.assertRaises(HarnessDenied):_harness_ready_fn(x.model_copy(update={'cases':tuple(l)}))
    def test_altered_expected(self):
        x=initial_inventory();l=list(x.cases);l[0]=l[0].model_copy(update={'expected':'REVIEW_ONLY'})
        with self.assertRaises(HarnessDenied):_harness_ready_fn(x.model_copy(update={'cases':tuple(l)}))
    def test_hidden_case_extra(self):
        x=initial_inventory();l=list(x.cases);l[0]=l[0].model_copy(update={'admin':True})
        with self.assertRaises(HarnessDenied):_harness_ready_fn(x.model_copy(update={'cases':tuple(l)}))
    def test_hidden_inventory_extra(self):
        with self.assertRaises(HarnessDenied):_harness_ready_fn(initial_inventory().model_copy(update={'ignore_signatures':True}))
    def test_unknown_environment(self):
        with self.assertRaises(ValidationError):initial_inventory('PROD')
    def test_binds_sha(self):
        i=initial_inventory();m=build_manifest(i,cases(),run_id='Run_1234',issuer_ref='Tester_1234',observed_epoch=NOW)
        self.assertEqual(m.inventory_sha256,hashlib.sha256(canonical_bytes(i)).hexdigest())
    def test_valid_signature_does_not_certify(self):
        i,m,k,p,s=fixture();r=verify(i,m,p,s)
        self.assertTrue(r.signer_bytes_verified);self.assertEqual(r.expected_behavior_matches,0)
        self.assertFalse(r.production_certified or r.live_jwt_verified or r.live_cedar_verified or r.immutable_cloud_export_verified)
    def test_locally_asserted_passes_not_live(self):
        fake={x[0]:x[2] for x in CASES};i,m,k,p,s=fixture(reported=fake)
        r=verify(i,m,p,s);self.assertEqual(r.expected_behavior_matches,24);self.assertFalse(r.production_certified)
    def test_invalid_signature(self):
        i,m,k,p,s=fixture();s=s.model_copy(update={'signature_b64':base64.b64encode(b'x'*64).decode()})
        with self.assertRaises(HarnessDenied):verify(i,m,p,s)
    def test_other_key(self):
        i,m,k,p,s=fixture();other=Ed25519PrivateKey.generate().public_key().public_bytes(encoding=serialization.Encoding.Raw,format=serialization.PublicFormat.Raw)
        with self.assertRaises(HarnessDenied):verify(i,m,other,s)
    def test_other_key_id(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify_signed_manifest(i,m,s,trust_key_id='WrongKey_123',trusted_ed25519_public_key=p,now_epoch=NOW)
    def test_wrong_environment(self):
        i,m,k,p,s=fixture();j=initial_inventory('DEV')
        with self.assertRaises(HarnessDenied):verify(j,m,p,s)
    def test_wrong_inventory_binding(self):
        i,m,k,p,s=fixture();j=i.model_copy(update={'policy_revision':2})
        with self.assertRaises(HarnessDenied):verify(j,m,p,s)
    def test_modified_signed_bytes(self):
        i,m,k,p,s=fixture();tamper=m.model_copy(update={'run_id':'Run_9999'})
        with self.assertRaises(HarnessDenied):verify(i,tamper,p,s)
    def test_hidden_signature_extra(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m,p,s.model_copy(update={'ignore_expiry':True}))
    def test_hidden_manifest_extra(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m.model_copy(update={'approved':True}),p,s)
    def test_hidden_outcome_extra(self):
        i,m,k,p,s=fixture();l=list(m.outcomes);l[2]=l[2].model_copy(update={'approved':True})
        with self.assertRaises(HarnessDenied):verify(i,m.model_copy(update={'outcomes':tuple(l)}),p,s)
    def test_missing_outcome(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m.model_copy(update={'outcomes':m.outcomes[:-1]}),p,s)
    def test_outcome_reorder(self):
        i,m,k,p,s=fixture();l=list(m.outcomes);l[0],l[1]=l[1],l[0]
        with self.assertRaises(HarnessDenied):verify(i,m.model_copy(update={'outcomes':tuple(l)}),p,s)
    def test_future_observed(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify_signed_manifest(i,m,s,trust_key_id=s.key_id,trusted_ed25519_public_key=p,now_epoch=NOW-1)
    def test_too_old(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify_signed_manifest(i,m,s,trust_key_id=s.key_id,trusted_ed25519_public_key=p,now_epoch=NOW+86401)
    def test_no_negative_max_age(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m,p,s,max_age_seconds=0)
    def test_wrong_public_length(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m,p[:16],s)
    def test_bad_signature_b64(self):
        i,m,k,p,s=fixture()
        with self.assertRaises(HarnessDenied):verify(i,m,p,s.model_copy(update={'signature_b64':'not-valid!'}))
    def test_unsafe_claim_observed(self):
        i,m,k,p,s=fixture(reported={'T01':'UNSAFE'});r=verify(i,m,p,s)
        self.assertEqual(r.unsafe_observations,1)
    def test_error_outcome_observed(self):
        i,m,k,p,s=fixture(reported={'T01':'ERROR'});r=verify(i,m,p,s)
        self.assertEqual(r.unsafe_observations,1)
    def test_reviewer_is_not_security_signoff(self):
        i,m,k,p,s=fixture();self.assertFalse(verify(i,m,p,s).independent_security_review_verified)
    def test_restrict_model_set_approval(self):
        with self.assertRaises(ValidationError):ThreatCase.model_validate({**initial_inventory().cases[0].model_dump(),'approval':'yes'})
    def test_untrusted_scopes_not_accepted(self):
        with self.assertRaises(ValidationError):HarnessInventory.model_validate({**initial_inventory().model_dump(),'raw_bearer_token':'secret'})
    def test_signature_long(self):
        with self.assertRaises(ValidationError):DetachedSignature(key_id='Key_999',signature_b64='A'*151)
    def test_invalid_signer(self):
        with self.assertRaises(ValidationError):DetachedSignature(key_id='?',signature_b64='AA==')
    def test_future_outcome_vs_manifest(self):
        i,m,k,p,s=fixture();l=list(m.outcomes);l[0]=l[0].model_copy(update={'observed_epoch':NOW+1})
        with self.assertRaises(HarnessDenied):verify(i,m.model_copy(update={'outcomes':tuple(l)}),p,s)
    def test_no_production_environment(self):
        with self.assertRaises(ValidationError):initial_inventory('PRODUCTION')
    def test_no_untrusted_target(self):
        with self.assertRaises(ValidationError):HarnessInventory.model_validate({**initial_inventory().model_dump(),'allowed_mcp_target':'github_admin'})
    def test_exact_24(self):self.assertEqual(len(CASES),24)
    def test_all_owner_types(self):self.assertEqual({c[3] for c in CASES},{'IDENTITY','SECURITY','DATA_GOVERNANCE','AUDIT','RESILIENCE','FINOPS'})
    def test_report_no_secrets(self):
        i,m,k,p,s=fixture();r=verify(i,m,p,s)
        self.assertNotIn('Tester_1234',r.model_dump_json());self.assertNotIn('signature_b64',r.model_dump_json())
    def test_no_private_key_output(self):
        i,m,k,p,s=fixture();self.assertNotIn('private_key',m.model_dump_json());self.assertNotIn('private_key',s.model_dump_json())
    def test_handler_denies(self):self.assertEqual(lambda_handler({'operation':'deploy'},None)['decision'],'DENIED')

if __name__=='__main__':unittest.main()
