"""CAMCP-97 acceptance structural and adversarial negative tests."""
import unittest
from pydantic import ValidationError
from src.independent_acceptance import (initial_bundle,review_bundle,AcceptanceBundle,
    EvidenceRequirements,ExternalReceipt,AcceptanceDenied,lambda_handler,STAGE,GATES)
from src.security_acceptance import SecurityLedger,SecurityGate

H='a'*64

def passing(bundle,idx=0):
    g=bundle.ledger.gates[idx].model_copy(update={'status':'PASS','evidence_ref':'s3://originals/test_'+str(idx),
        'evidence_sha256':H,'reviewer_ref':'Reviewer_Valid','observed_epoch':1900000000})
    ledger=bundle.ledger.model_copy(update={'gates':bundle.ledger.gates[:idx]+(g,)+bundle.ledger.gates[idx+1:]})
    return bundle.model_copy(update={'ledger':ledger})

def receipt(bundle,idx=0,**kw):
    g=bundle.ledger.gates[idx]
    d=dict(gate_id=g.gate_id,environment=bundle.environment,source_story=bundle.catalog[idx].source_story,
      run_ref='TestRun_012345',trace_sha256=H,original_evidence_ref=g.evidence_ref,
      original_evidence_sha256=g.evidence_sha256,producer_ref='CloudProducer_123',
      reviewer_ref=g.reviewer_ref,independent_signer_ref='IndependentSigner_123',observed_epoch=g.observed_epoch)
    d.update(kw)
    return ExternalReceipt(**d)

class Tests(unittest.TestCase):
    def test_initial(self):
        s=review_bundle(initial_bundle());self.assertEqual((s.total_gates,s.not_run,s.passing_self_reports),(32,32,0))
    def test_stage_mapping(self):self.assertEqual(len(STAGE),len(GATES))
    def test_dev(self):self.assertEqual(initial_bundle('DEV').ledger.environment,'DEV')
    def test_unknown_env(self):
        with self.assertRaises(AcceptanceDenied):initial_bundle('PROD')
    def test_all_catalog_ids(self):self.assertEqual(tuple(x.gate_id for x in initial_bundle().catalog),tuple(g[0] for g in GATES))
    def test_non_release(self):
        x=review_bundle(initial_bundle());self.assertFalse(any((x.production_certified,x.release_ready,x.cloud_tests_executed,x.original_evidence_authenticated,x.independent_signatures_verified)))
    def test_pass_without_receipt(self):
        s=review_bundle(passing(initial_bundle()));self.assertEqual((s.passing_self_reports,s.missing_original_evidence),(1,32))
    def test_one_matched_reference(self):
        b=passing(initial_bundle());b=b.model_copy(update={'receipts':(receipt(b),)});r=review_bundle(b)
        self.assertEqual((r.externally_referenced,r.evidence_references_matching_pass,r.missing_original_evidence),(1,1,31));self.assertFalse(r.release_ready)
    def test_fake_all_pass_cannot_certify(self):
        b=initial_bundle()
        for i in range(32):b=passing(b,i)
        b=b.model_copy(update={'receipts':tuple(receipt(b,i) for i in range(32))});r=review_bundle(b)
        self.assertEqual(r.passing_self_reports,32);self.assertEqual(r.evidence_references_matching_pass,32)
        self.assertFalse(r.production_certified);self.assertFalse(r.original_evidence_authenticated)
    def test_wrong_digest_reference_does_not_match(self):
        b=passing(initial_bundle());r=receipt(b,original_evidence_sha256='b'*64)
        result=review_bundle(b.model_copy(update={'receipts':(r,)}))
        self.assertEqual(result.unsupported_pass_refs,1)
    def test_wrong_reviewer_reference_does_not_match(self):
        b=passing(initial_bundle());r=receipt(b,reviewer_ref='Other_Reviewer')
        self.assertEqual(review_bundle(b.model_copy(update={'receipts':(r,)})).unsupported_pass_refs,1)
    def test_wrong_epoch_does_not_match(self):
        b=passing(initial_bundle());r=receipt(b,observed_epoch=1900000001)
        self.assertEqual(review_bundle(b.model_copy(update={'receipts':(r,)})).unsupported_pass_refs,1)
    def test_wrong_source_story(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):b.model_copy(update={'receipts':(receipt(b,source_story='CAMCP-93'),)}).model_validate(b.model_copy(update={'receipts':(receipt(b,source_story='CAMCP-93'),)}).model_dump())
    def test_duplicate_evidence(self):
        b=passing(initial_bundle());r=receipt(b)
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'receipts':(r,r)}))
    def test_bad_catalog_order(self):
        b=initial_bundle();x=b.catalog
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':(x[1],x[0])+x[2:]}))
    def test_bad_catalog_owner(self):
        b=initial_bundle();x=b.catalog
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':(x[0].model_copy(update={'owner':'SECURITY'}),)+x[1:]}))
    def test_bad_catalog_stage(self):
        b=initial_bundle();x=b.catalog
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':(x[0].model_copy(update={'source_story':'CAMCP-96'}),)+x[1:]}))
    def test_missing_gate(self):
        b=initial_bundle()
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':b.catalog[:-1]}))
    def test_nested_hidden_catalog_field(self):
        b=initial_bundle();c=b.catalog[0].model_copy(update={'all_access':True})
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':(c,)+b.catalog[1:]}))
    def test_nested_hidden_gate_field(self):
        b=initial_bundle();g=b.ledger.gates[0].model_copy(update={'original_evidence_authenticated':True})
        l=b.ledger.model_copy(update={'gates':(g,)+b.ledger.gates[1:]})
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'ledger':l}))
    def test_outer_hidden_field(self):
        with self.assertRaises(AcceptanceDenied):review_bundle(initial_bundle().model_copy(update={'production_certified':True}))
    def test_hidden_receipt_field(self):
        b=passing(initial_bundle());r=receipt(b).model_copy(update={'real_cloud_verified':True})
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'receipts':(r,)}))
    def test_ledger_environment_drift(self):
        b=initial_bundle('DEV');l=b.ledger.model_copy(update={'environment':'STAGING'})
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'ledger':l}))
    def test_receipt_environment_drift(self):
        b=passing(initial_bundle());r=receipt(b,environment='DEV')
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'receipts':(r,)}))
    def test_receipt_unapproved_gate(self):
        b=passing(initial_bundle());r=receipt(b,gate_id='A99')
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'receipts':(r,)}))
    def test_receipt_no_producer_review_independence(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):receipt(b,producer_ref='Reviewer_Valid')
    def test_receipt_no_producer_signer_independence(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):receipt(b,producer_ref='IndependentSigner_123')
    def test_invalid_hash(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):receipt(b,trace_sha256='oops')
    def test_unsafe_evidence_ref(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):receipt(b,original_evidence_ref='s3://private_key/abc123')
    def test_unsafe_reviewer_ref(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):receipt(b,reviewer_ref='bearer_thing')
    def test_mutated_objective(self):
        b=initial_bundle();a=b.catalog
        with self.assertRaises(AcceptanceDenied):review_bundle(b.model_copy(update={'catalog':(a[0].model_copy(update={'objective':'wrong'}),)+a[1:]}))
    def test_source_tree_hash_must_be_hex(self):
        with self.assertRaises(ValidationError):initial_bundle(source_tree_sha256='abc')
    def test_no_live_calls(self):self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
    def test_no_production_field_on_receipt(self):
        b=passing(initial_bundle())
        with self.assertRaises(ValidationError):ExternalReceipt.model_validate({**receipt(b).model_dump(),'production_certified':True})
    def test_no_production_field_on_bundle(self):
        with self.assertRaises(ValidationError):AcceptanceBundle.model_validate({**initial_bundle().model_dump(),'production_certified':True})
    def test_unexpected_ref_after_nonpass_does_not_certify(self):
        b=initial_bundle();g=b.ledger.gates[0]
        r=ExternalReceipt(gate_id='A01',environment='STAGING',source_story='CAMCP-92',run_ref='TestRun_012345',trace_sha256=H,
        original_evidence_ref='s3://originals/abc12',original_evidence_sha256=H,producer_ref='CloudProducer_123',reviewer_ref='Reviewer_Valid',independent_signer_ref='IndependentSigner_123',observed_epoch=1900000000)
        x=review_bundle(b.model_copy(update={'receipts':(r,)}));self.assertEqual(x.evidence_references_matching_pass,0)
if __name__=='__main__':unittest.main()
