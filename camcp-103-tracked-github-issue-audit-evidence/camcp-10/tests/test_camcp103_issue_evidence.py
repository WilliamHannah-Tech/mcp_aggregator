"""CAMCP-103 deliberately synthetic evidence; never GitHub production evidence."""
import unittest
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from pydantic import ValidationError
from src.final_github_demo import Denied
from src.tracked_issue_evidence import (ProviderIssueReceipt,OriginalAuditBinding,DetachedEvidenceSignature,
    TrackedIssueEvidence,review_evidence,canonical,digest,EvidenceReview,lambda_handler)
from tests.test_camcp102_broker import req,boundary,make,NOW,H,K

SIGNER='audit_signer_01'
REVISION='c'*64

def fixture(**changes):
    key=Ed25519PrivateKey.generate()
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    request=req();b=boundary();reservation=make()
    provider=ProviderIssueReceipt(issue_node_ref='github_node_demo01',repository='org/demo',issue_number=42,
         issue_url='https://github.com/org/demo/issues/42',arguments_sha256=H,provider_request_ref='inv_01',
         provider_observed_epoch=NOW,title_sha256='1'*64,body_sha256='2'*64)
    audit=OriginalAuditBinding(trace_sha256='3'*64,principal_pseudonym_sha256='4'*64,
        tenant_pseudonym_sha256='5'*64,operation_ref=request.operation_ref,invocation_ref=request.invocation_ref,
        policy_revision=b.policy_revision,gateway_ref='agentcore_gateway_01',agent_ref='agent_ii_01',
        mcp_target_ref=request.target_ref,broker_claim_sha256=reservation.claim_sha256,
        approval_sha256=reservation.approval_sha256,provider_receipt_sha256=digest(provider.model_dump(mode='json')),
        audit_chain_head_sha256='6'*64,original_source_evidence_sha256='7'*64)
    data=dict(schema_version='camcp103.tracked.issue.v1',environment='DEV',source_revision_sha256=REVISION,
       provider_receipt=provider.model_dump(mode='json'),audit=audit.model_dump(mode='json'),
       independent_reviewer_ref='reviewer_01',original_provider_evidence_ref='provider_original_01',
       original_gateway_evidence_ref='gateway_original_01',original_broker_evidence_ref='broker_original_01')
    data.update(changes)
    payload=canonical(data)
    sig=DetachedEvidenceSignature(evidence_sha256=hashlib.sha256(payload).hexdigest(),
        signer_ref=SIGNER,signature_hex=key.sign(payload).hex(),observed_epoch=NOW)
    bundle=TrackedIssueEvidence(**data,signature=sig)
    return bundle,request,b,reservation,pub

def check(bundle,request,b,reservation,pub,**kw):
    return review_evidence(bundle,request,b,reservation,kw.get('signer',SIGNER),pub,
                           kw.get('revision',REVISION),kw.get('now',NOW))

class TrackedIssueEvidenceTests(unittest.TestCase):
    def test_valid_local_fixture_not_real_issue(self):
        x=check(*fixture());self.assertTrue(x.local_signature_matched)
        for field in ('original_github_event_verified','live_gateway_verified','live_cedar_verified',
            'independent_reviewer_authenticated','github_issue_created_by_this_code',
            'real_provider_receipt_authenticated','original_audit_authenticated','production_certified'):
            self.assertFalse(getattr(x,field))
    def test_signature_wrong_key(self):
        f=list(fixture());f[-1]=fixture()[-1]
        with self.assertRaises(Denied):check(*f)
    def test_wrong_signer(self):
        with self.assertRaises(Denied):check(*fixture(),signer='other_signer_01')
    def test_wrong_source_revision(self):
        with self.assertRaises(Denied):check(*fixture(),revision='d'*64)
    def test_future_signature(self):
        with self.assertRaises(Denied):check(*fixture(),now=NOW-1)
    def test_expired_signature(self):
        with self.assertRaises(Denied):check(*fixture(),now=NOW+121)
    def test_future_provider_event(self):
        with self.assertRaises(Denied):check(*fixture(),now=NOW-1)
    def test_old_provider_event(self):
        with self.assertRaises(Denied):check(*fixture(),now=NOW+121)
    def test_invalid_request_action(self):
        f=list(fixture());f[1]=req(action='repo_file_read')
        with self.assertRaises(Denied):check(*f)
    def test_non_reserved_claim(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'status':'DUPLICATE_NO_DISPATCH'})
        with self.assertRaises(Denied):check(*f)
    def test_request_repo_changed(self):
        f=list(fixture());f[1]=req(repo_ref='other/demo')
        with self.assertRaises(Denied):check(*f)
    def test_request_arg_changed(self):
        f=list(fixture());f[1]=req(arguments_sha256='b'*64)
        with self.assertRaises(Denied):check(*f)
    def test_provider_tamper_number(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'provider_receipt':f[0].provider_receipt.model_copy(update={'issue_number':43})})
        with self.assertRaises((Denied,ValidationError)):check(*f)
    def test_provider_url_substitution(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'provider_receipt':f[0].provider_receipt.model_copy(update={'issue_url':'https://github.com/other/demo/issues/42'})})
        with self.assertRaises((Denied,ValidationError)):check(*f)
    def test_provider_receipt_hash_change(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={'provider_receipt_sha256':'a'*64})})
        with self.assertRaises(Denied):check(*f)
    def test_changed_trace(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={'trace_sha256':'a'*64})})
        with self.assertRaises(Denied):check(*f)
    def test_changed_broker_claim(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={'broker_claim_sha256':'a'*64})})
        with self.assertRaises(Denied):check(*f)
    def test_changed_policy_revision(self):
        f=list(fixture());f[2]=boundary(policy_revision='other_policy')
        with self.assertRaises(Denied):check(*f)
    def test_changed_approval(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'approval_sha256':'a'*64})
        with self.assertRaises(Denied):check(*f)
    def test_changed_invocation(self):
        f=list(fixture());f[1]=req(invocation_ref='inv_other')
        with self.assertRaises(Denied):check(*f)
    def test_wrong_target(self):
        f=list(fixture());f[2]=boundary(target_ref='another_target')
        with self.assertRaises(Denied):check(*f)
    def test_changed_evidence_ref(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'original_provider_evidence_ref':'forged_original_01'})
        with self.assertRaises(Denied):check(*f)
    def test_forged_hidden_top_level(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'credential':'secrets'})
        with self.assertRaises(Denied):check(*f)
    def test_forged_hidden_nested_provider(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'provider_receipt':f[0].provider_receipt.model_copy(update={'bearer_token':'secret'})})
        with self.assertRaises(Denied):check(*f)
    def test_forged_hidden_nested_audit(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={'raw_user':'someone'})})
        with self.assertRaises(Denied):check(*f)
    def test_forged_hidden_nested_signature(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'signature':f[0].signature.model_copy(update={'private_key':'secret'})})
        with self.assertRaises(Denied):check(*f)
    def test_fake_audit_source(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={'original_source_evidence_sha256':'a'*64})})
        with self.assertRaises(Denied):check(*f)
    def test_bad_provider_urls(self):
        urls=['http://github.com/org/demo/issues/42','https://github.com.evil.test/org/demo/issues/42',
            'https://github.com/org/demo/issues/42?x=1','https://github.com/org/demo/issues/42#x',
            'https://github.com@evil.test/org/demo/issues/42','https://github.com:443/org/demo/issues/42',
            'https://github.com/org/demo/issues/43','https://github.com/org/demo/pull/42',
            'https://github.com/org/demo/issues/42/','https://github.com/org/demo/issues/042']
        for url in urls:
            with self.subTest(url=url),self.assertRaises(ValidationError):
                ProviderIssueReceipt(issue_node_ref='node_01',repository='org/demo',issue_number=42,
                    issue_url=url,arguments_sha256=H,provider_request_ref='inv_01',
                    provider_observed_epoch=NOW,title_sha256=H,body_sha256=H)
    def test_bad_metadata_secret_and_path(self):
        for ref in ('token=abc','../outside','x//y','/root','bearer token','user@example.com'):
            with self.subTest(ref=ref),self.assertRaises(ValidationError):
                OriginalAuditBinding(trace_sha256=H,principal_pseudonym_sha256=H,tenant_pseudonym_sha256=H,
                    operation_ref=ref,invocation_ref='inv_01',policy_revision='policy_01',
                    gateway_ref='gateway_01',agent_ref='agent_01',mcp_target_ref='target_01',
                    broker_claim_sha256=H,approval_sha256=H,provider_receipt_sha256=H,
                    audit_chain_head_sha256=H,original_source_evidence_sha256=H)
    def test_bad_repositories(self):
        for repo in ('org/../repo','org/repo/extra','/repo','org/','org repo/repo'):
            with self.subTest(repo=repo),self.assertRaises(ValidationError):
                ProviderIssueReceipt(issue_node_ref='node_01',repository=repo,issue_number=1,
                    issue_url='https://github.com/'+repo+'/issues/1',arguments_sha256=H,
                    provider_request_ref='inv_01',provider_observed_epoch=NOW,title_sha256=H,body_sha256=H)
    def test_bad_revision(self):
        with self.assertRaises(Denied):check(*fixture(),revision='bad')
    def test_bad_signer_key(self):
        with self.assertRaises(Denied):check(*fixture()[:-1],b'bad')
    def test_live_lambda_denies(self):
        with self.assertRaises(Denied):lambda_handler({},None)
    def test_no_raw_content_in_evidence(self):
        f=fixture()[0];s=canonical(f.model_dump(mode='json')).decode()
        for word in ('bearer ', 'ghp_', 'github_pat_', 'access_token','password=','private_key'):
            self.assertNotIn(word,s.lower())
    def test_read_only_rejected_even_with_fake_issue(self):
        f=list(fixture());f[3]=make(r=req(action='repo_file_read'),a=None)
        with self.assertRaises(Denied):check(*f)
    def test_approval_nonexistent(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'approval_sha256':None})
        with self.assertRaises(Denied):check(*f)
    def test_claim_missing(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'claim_sha256':None})
        with self.assertRaises(Denied):check(*f)
    def test_malformed_signature(self):
        f=list(fixture());f[0]=f[0].model_copy(update={'signature':f[0].signature.model_copy(update={'signature_hex':'0'*128})})
        with self.assertRaises(Denied):check(*f)
    def test_provider_change_with_resign_is_not_original_proof(self):
        # Even a clean self-signed fixture cannot authenticate the real provider.
        x=check(*fixture());self.assertFalse(x.real_provider_receipt_authenticated)
    def test_claim_operation_sha_mismatch(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'operation_sha256':'b'*64})
        with self.assertRaises(Denied):check(*f)
    def test_claim_policy_sha_mismatch(self):
        f=list(fixture());f[3]=f[3].model_copy(update={'policy_sha256':'b'*64})
        with self.assertRaises(Denied):check(*f)
    def test_no_production_green_path(self):
        x=check(*fixture());self.assertFalse(x.production_certified)

if __name__=='__main__':unittest.main()
