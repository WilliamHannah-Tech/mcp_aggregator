"""Offline-only CAMCP-53 security tests; no actual AWS writes."""
import unittest
from pydantic import ValidationError
from tests.test_camcp52_registration import fixtures, NOW, GATEWAY
from src.mcp_trust.github_registration import review_github_registration
from src.mcp_trust.github_deployment import (
    GatewayDeploymentApproval, prepare_github_target_deployment,
    validate_aws_request_shape, apply_reviewed_create, validate_return_url)
from src.mcp_trust.registry import TrustDenied

RETURN='https://app.balerica.ai/oauth/complete'


def setup():
    kw=fixtures()
    reg=review_github_registration(**kw)
    ap=GatewayDeploymentApproval(change_ticket='SEC-1234',approval_ref='SEC-1234',
        planned_registration_sha256=reg.plan_sha256,approved_return_url=RETURN,
        approved_at_epoch=NOW-100,expires_at_epoch=NOW+500,
        reviewed_catalog_version=reg.catalog_version, security_reviewer_ref='reviewer_1234')
    return dict(approval=ap,approved_return_hosts=frozenset({'app.balerica.ai'}),**kw)


class TestCAMCP53(unittest.TestCase):
    def plan(self):return prepare_github_target_deployment(**setup())
    def bad(self,field,**update):
        kw=setup()
        kw[field]=kw[field].model_copy(update=update)
        with self.assertRaises(TrustDenied):prepare_github_target_deployment(**kw)
    def test_compiles_review_only(self):
        p=self.plan();self.assertEqual(p.mode,'REVIEW_ONLY');self.assertEqual(p.action,'CREATE')
        self.assertFalse(p.ready_to_apply or p.target_created or p.live_aws_verified)
    def test_sdk_shape(self):validate_aws_request_shape(self.plan())
    def test_exact_gateway_id(self):self.assertEqual(self.plan().create_request['gatewayIdentifier'],'abc123456')
    def test_exact_endpoint(self):self.assertEqual(self.plan().create_request['targetConfiguration']['mcp']['mcpServer']['endpoint'],'https://api.githubcopilot.com/mcp/readonly')
    def test_default_listing(self):self.assertEqual(self.plan().create_request['targetConfiguration']['mcp']['mcpServer']['listingMode'],'DEFAULT')
    def test_one_oauth_provider(self):
        cs=self.plan().create_request['credentialProviderConfigurations'];self.assertEqual(len(cs),1)
        self.assertEqual(cs[0]['credentialProviderType'],'OAUTH')
        self.assertEqual(cs[0]['credentialProvider']['oauthCredentialProvider']['grantType'],'AUTHORIZATION_CODE')
        self.assertEqual(cs[0]['credentialProvider']['oauthCredentialProvider']['defaultReturnUrl'],RETURN)
    def test_empty_forwarded_headers(self):
        self.assertNotIn('metadataConfiguration',self.plan().create_request)
    def test_stable_token_and_request(self):
        a=self.plan();b=self.plan();self.assertEqual(a.request_sha256,b.request_sha256)
        self.assertEqual(a.create_request['clientToken'],a.request_sha256)
    def test_no_secrets(self):
        p=self.plan().model_dump_json()
        for val in ['abcdefgh12345678','client_secret','access_token','refresh_token','Bearer ', 'user_12345678']:
            self.assertNotIn(val,p)
    def test_wrong_plan_digest(self):self.bad('approval',planned_registration_sha256='0'*64)
    def test_wrong_ticket(self):self.bad('approval',change_ticket='SEC-5678')
    def test_wrong_catalog(self):self.bad('approval',reviewed_catalog_version='catalog-v2')
    def test_expired(self):self.bad('approval',expires_at_epoch=NOW)
    def test_future_approval(self):self.bad('approval',approved_at_epoch=NOW+1)
    def test_wrong_return_host(self):
        kw=setup();kw['approved_return_hosts']=frozenset({'evil.example.com'})
        with self.assertRaises(TrustDenied):prepare_github_target_deployment(**kw)
    def test_copy_forged_url(self):self.bad('approval',approved_return_url='http://app.balerica.ai/oauth/complete')
    def test_copy_forged_status(self):self.bad('discovered_catalog',status='CREATE_PENDING_AUTH')
    def test_forged_provider_receipt(self):self.bad('provider_receipt',callback_registered_exactly=False)
    def test_fake_catalog_revision(self):self.bad('approved_catalog',registry_revision=1)
    def test_wrong_tenant(self):
        kw=setup();kw['tenant_id']='tenant_other'
        with self.assertRaises(TrustDenied):prepare_github_target_deployment(**kw)
    def test_registry_outage(self):
        kw=setup()
        class Down:
            def fetch(self,**unused):raise RuntimeError('db outage')
        kw['registry']=Down()
        with self.assertRaises(TrustDenied):prepare_github_target_deployment(**kw)
    def test_bad_urls(self):
        for url in ['https://localhost/oauth/complete','https://127.0.0.1/oauth/complete',
          'http://app.balerica.ai/oauth/complete','https://app.balerica.ai:444/oauth/complete',
          'https://app.balerica.ai/oauth/complete?token=foo','https://app.balerica.ai/oauth/../secret',
          'https://github.com/oauth/complete','https://bedrock-agentcore.us-east-1.amazonaws.com/identities/oauth2/callback/1234',
          'https://app.balerica.ai/oauth/complete#foo','https://u:pwd@app.balerica.ai/oauth/complete',
          'https://app.balerica.ai/oauth/%2e%2e','https://app.balerica.ai/oauth//complete']:
            with self.subTest(url=url),self.assertRaises(ValueError):validate_return_url(url)
    def test_extra_approval_field_denied(self):
        with self.assertRaises(ValidationError):GatewayDeploymentApproval(**setup()['approval'].model_dump(),bearer_token='secret')
    def test_apply_denied_without_confirmation(self):
        class Spy:
            def create_gateway_target(self,**kw):raise AssertionError('MUTATION')
        with self.assertRaises(TrustDenied):apply_reviewed_create(plan=self.plan(),client=Spy(),sts_client=Spy(),expected_account='123456789012',expected_region='us-east-1',confirm='WRONG',protected_admission=lambda p:True)
    def test_apply_denied_without_admission(self):
        class Spy:
            def create_gateway_target(self,**kw):raise AssertionError('MUTATION')
        with self.assertRaises(TrustDenied):apply_reviewed_create(plan=self.plan(),client=Spy(),sts_client=Spy(),expected_account='123456789012',expected_region='us-east-1',confirm='CAMCP-53-CREATE-GITHUB-TARGET',protected_admission=lambda p:False)
    def test_apply_wrong_region(self):
        with self.assertRaises(TrustDenied):apply_reviewed_create(plan=self.plan(),client=object(),sts_client=object(),expected_account='123456789012',expected_region='us-west-2',confirm='CAMCP-53-CREATE-GITHUB-TARGET',protected_admission=lambda p:True)
    def test_apply_wrong_account(self):
        with self.assertRaises(TrustDenied):apply_reviewed_create(plan=self.plan(),client=object(),sts_client=object(),expected_account='999999999999',expected_region='us-east-1',confirm='CAMCP-53-CREATE-GITHUB-TARGET',protected_admission=lambda p:True)
    def test_apply_missing_callable(self):
        with self.assertRaises(TrustDenied):apply_reviewed_create(plan=self.plan(),client=object(),sts_client=object(),expected_account='123456789012',expected_region='us-east-1',confirm='CAMCP-53-CREATE-GITHUB-TARGET',protected_admission=None)
    def test_preview_never_calls_aws(self):
        p=self.plan();self.assertFalse(p.live_aws_verified);self.assertFalse(p.live_github_consent_verified)

if __name__=='__main__':unittest.main()
