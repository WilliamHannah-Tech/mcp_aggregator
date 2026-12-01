"""CAMCP-45: GitHub OAuth contract is metadata only; no secrets or network tests."""
import unittest
from src.mcp_trust.github_delegation import (GithubProviderSpec,ProviderReceipt,DelegationPlan,
    provider_creation_metadata,plan_delegation,validate_provider_result)
from src.mcp_trust.registry import TargetRecord,TrustedActor,TrustDenied,GrantMode,TrustState
from src.mcp_trust.contract_v1 import build_contract

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/camcpGithubDev'
CB='https://bedrock-agentcore.us-east-1.amazonaws.com/identities/oauth2/callback/11111111-2222-3333-4444-555555555555'
BASE=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
          grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=3,issuer_authority='security-team',
          credential_provider_arn=ARN,scopes=('read:user','user:email','repo'),approved_subjects=('subject_123',),
          approved_at_epoch=1000,expires_at_epoch=9000)
SPEC=dict(provider_name='camcpGithubDev',github_client_id='Iv1DemoClientID12345',tenant_id='tenant_123',target_id='github_mcp',requested_scopes=('read:user',))
REC=dict(provider_name='camcpGithubDev',provider_arn=ARN,callback_url=CB,github_client_id=SPEC['github_client_id'],
         aws_account='123456789012',aws_region='us-east-1',registration_approved=True,callback_registered_exactly=True)
class Reader:
    def __init__(self, item=None): self.item=item or TargetRecord(**BASE);self.calls=[];self.fail=False
    def fetch(self,**kw):
        self.calls.append(kw)
        if self.fail:raise RuntimeError('Dynamo unavailable')
        return build_contract(self.item, approval_ticket='SEC-1045', approval_actor_ref='admin_1234')

class Tests(unittest.TestCase):
    def setUp(self):
        self.actor=TrustedActor(tenant_id='tenant_123',subject_id='subject_123',user_currently_authorized=True,revoked=False)
        self.spec=GithubProviderSpec(**SPEC);self.receipt=ProviderReceipt(**REC);self.reader=Reader()
    def plan(self,**kw):
        values={'actor':self.actor,'target_id':'github_mcp','reader':self.reader,'spec':self.spec,'receipt':self.receipt,
                'approved_hosts':frozenset({'mcp.example.com'}),'approved_authorities':frozenset({'security-team'}),
                'minimum_revision':3,'now_epoch':2000}
        return plan_delegation(**(values|kw))
    def deny(self,**kw):
        with self.assertRaises(TrustDenied):self.plan(**kw)
    def test_valid(self):
        p=self.plan();self.assertIsInstance(p,DelegationPlan)
        self.assertEqual(p.grant_type,'AUTHORIZATION_CODE');self.assertEqual(p.subject_id,'subject_123')
        self.assertFalse(p.inbound_token_passthrough);self.assertEqual(p.scopes,('read:user',))
        self.assertEqual(self.reader.calls[-1]['minimum_revision'],3)
    def test_no_secret_in_metadata(self):
        m=provider_creation_metadata(self.spec)
        self.assertNotIn('clientSecret',str(m));self.assertNotIn('client_secret',str(m))
        self.assertEqual(m['credentialProviderVendor'],'GithubOauth2')
    def test_repo_requires_review(self):
        with self.assertRaises(ValueError):GithubProviderSpec(**(SPEC|{'requested_scopes':('repo',)}))
    def test_repo_reviewed(self):
        s=GithubProviderSpec(**(SPEC|{'requested_scopes':('repo',),'broad_repo_scope_reviewed':True}))
        self.assertEqual(self.plan(spec=s).scopes,('repo',))
    def test_other_scope_denied(self):
        with self.assertRaises(ValueError):GithubProviderSpec(**(SPEC|{'requested_scopes':('admin:org',)}))
    def test_empty_scopes_denied(self):
        with self.assertRaises(ValueError):GithubProviderSpec(**(SPEC|{'requested_scopes':()}))
    def test_duplicate_scope_denied(self):
        with self.assertRaises(ValueError):GithubProviderSpec(**(SPEC|{'requested_scopes':('read:user','read:user')}))
    def test_unexpected_fields_rejected(self):
        with self.assertRaises(ValueError):GithubProviderSpec(**(SPEC|{'access_token':'secret'}))
    def test_extra_receipt_fields_rejected(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'refresh_token':'secret'}))
    def test_wrong_account_arn(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'aws_account':'111111111111'}))
    def test_wrong_region_arn(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'aws_region':'us-west-2'}))
    def test_fake_callback_host(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'callback_url':CB.replace('amazonaws.com','evil.com')}))
    def test_fake_callback_path(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'callback_url':CB.replace('/identities/oauth2/callback/','/callback/')}))
    def test_callback_query(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'callback_url':CB+'?code=secret'}))
    def test_callback_fragment(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'callback_url':CB+'#token'}))
    def test_callback_userinfo(self):
        with self.assertRaises(ValueError):ProviderReceipt(**(REC|{'callback_url':CB.replace('https://','https://alice@')}))
    def test_not_registered(self):self.deny(receipt=ProviderReceipt(**(REC|{'callback_registered_exactly':False})))
    def test_no_approval(self):self.deny(receipt=ProviderReceipt(**(REC|{'registration_approved':False})))
    def test_revoked(self):self.deny(actor=self.actor.model_copy(update={'revoked':True}))
    def test_stale_role(self):self.deny(actor=self.actor.model_copy(update={'user_currently_authorized':False}))
    def test_wrong_tenant(self):self.deny(actor=self.actor.model_copy(update={'tenant_id':'tenant_999'}))
    def test_wrong_subject(self):self.deny(actor=self.actor.model_copy(update={'subject_id':'subject_999'}))
    def test_wrong_target(self):self.deny(target_id='other_mcp')
    def test_wrong_provider(self):self.deny(receipt=ProviderReceipt(**(REC|{'provider_name':'otherProvider'})))
    def test_wrong_client_id(self):self.deny(receipt=ProviderReceipt(**(REC|{'github_client_id':'otherClient12345'})))
    def test_provider_arn_mismatch(self):
        self.reader.item=TargetRecord(**(BASE|{'credential_provider_arn':ARN.replace('camcpGithubDev','otherProvider')}))
        self.deny()
    def test_service_grant_no_fallback(self):
        self.reader.item=TargetRecord(**(BASE|{'grant':GrantMode.SERVICE_OAUTH,'approved_subjects':()}))
        self.deny()
    def test_disabled(self):
        self.reader.item=TargetRecord(**(BASE|{'state':TrustState.DISABLED}));self.deny()
    def test_expired(self):
        self.reader.item=TargetRecord(**(BASE|{'expires_at_epoch':1999}));self.deny()
    def test_revision_stale(self):
        self.reader.item=TargetRecord(**(BASE|{'revision':2}));self.deny()
    def test_unapproved_scope(self):
        self.reader.item=TargetRecord(**(BASE|{'scopes':('user:email',)}));self.deny()
    def test_reader_outage(self):self.reader.fail=True;self.deny()
    def test_wrong_issuer(self):self.deny(approved_authorities=frozenset({'different-team'}))
    def test_wrong_host(self):self.deny(approved_hosts=frozenset({'github.com'}))
    def test_raw_request_not_trusted(self):self.deny(actor={'tenant_id':'tenant_123','subject_id':'subject_123'})
    def test_receipt_untrusted_type(self):self.deny(receipt=REC)
    def test_invalid_min_revision(self):self.deny(minimum_revision=0)
    def test_credential_response_metadata(self):
        p=validate_provider_result(aws_response={'credentialProviderArn':ARN,'callbackUrl':CB},
            provider_name='camcpGithubDev',account='123456789012',region='us-east-1',github_client_id=SPEC['github_client_id'])
        self.assertFalse(p.registration_approved)
        self.assertFalse(p.callback_registered_exactly)
    def test_credential_response_missing_field(self):
        with self.assertRaises(TrustDenied):validate_provider_result(aws_response={'callbackUrl':CB},
            provider_name='camcpGithubDev',account='123456789012',region='us-east-1',github_client_id=SPEC['github_client_id'])

if __name__=='__main__':unittest.main()
