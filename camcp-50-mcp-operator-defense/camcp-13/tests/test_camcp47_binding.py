"""CAMCP-47 metadata tests; no AWS/GitHub operations."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import TargetRecord, GrantMode, TrustState, TrustDenied
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding, TargetAttachmentIntent, compile_target

GATEWAY='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/camcp-gateway-1234567890'
ROLE='arn:aws:iam::123456789012:role/camcp-gateway-role'
PROVIDER='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/my-service'
REC=dict(tenant_id='tenant_123',target_id='service_mcp',endpoint='https://mcp.example.com/mcp',grant=GrantMode.SERVICE_OAUTH,
 state=TrustState.ACTIVE,revision=3,issuer_authority='security_team',credential_provider_arn=PROVIDER,
 scopes=('read:status','write:status'),approved_at_epoch=1000,expires_at_epoch=9000)
BIND=dict(tenant_id='tenant_123',target_id='service_mcp',gateway_arn=GATEWAY,gateway_role_arn=ROLE,
 gateway_target_name='CAMCPService',approved_endpoint='https://mcp.example.com/mcp',approved_grant=GrantMode.SERVICE_OAUTH,
 approved_provider_arn=PROVIDER,approved_scopes=('read:status',),registry_revision=3,change_ticket='SEC-1047',
 approved_by='security_team',expires_at_epoch=8000)
class Reader:
    def __init__(self,contract):self.contract=contract;self.reads=[]
    def fetch(self,**kw):
        self.reads.append(kw)
        if kw['minimum_revision']>self.contract.registry_version:raise TrustDenied()
        return self.contract

class BindingTests(unittest.TestCase):
    def setUp(self):
        self.rec=TargetRecord(**REC)
        self.binding=ApprovedGatewayBinding(**BIND)
        self.intent=TargetAttachmentIntent(target_id='service_mcp')
        self.reader=Reader(build_contract(self.rec,approval_ticket='SEC-1047',approval_actor_ref='admin_1234'))
    def plan(self,**kw):
        data=dict(tenant_id='tenant_123',intent=self.intent,registry=self.reader,approved=self.binding,
          expected_gateway_arn=GATEWAY,approved_hosts=frozenset({'mcp.example.com'}),
          approved_authorities=frozenset({'security_team'}),now_epoch=2000)
        return compile_target(**(data|kw))
    def deny(self,**kw):
        with self.assertRaises(TrustDenied):self.plan(**kw)
    def make_record(self,**updates):
        r=TargetRecord(**(REC|updates))
        self.reader=Reader(build_contract(r,approval_ticket='SEC-1047',approval_actor_ref='admin_1234'))
    def test_oauth_exact_target(self):
        p=self.plan();self.assertEqual(p.name,'CAMCPService')
        self.assertEqual(p.target_configuration,{'mcp':{'mcpServer':{'endpoint':REC['endpoint'],'listingMode':'DEFAULT'}}})
        self.assertEqual(p.credential_provider_configurations[0]['credentialProvider']['oauthCredentialProvider']['grantType'],'CLIENT_CREDENTIALS')
        self.assertFalse(p.target_created);self.assertFalse(p.live_authorization_verified)
    def test_exact_consistent_read(self):
        self.plan();self.assertEqual(self.reader.reads,[dict(tenant_id='tenant_123',target_id='service_mcp',minimum_revision=3)])
    def test_canonical_digest(self):self.assertEqual(self.plan().plan_sha256,self.plan().plan_sha256)
    def test_no_headers_or_tokens(self):
        p=self.plan().model_dump_json().lower()
        for word in ('authorizationheader','bearer ','clientsecret','accesstoken','refreshtoken','metadata_configuration'):
            self.assertNotIn(word,p)
    def test_intent_forbids_endpoint(self):
        with self.assertRaises(ValidationError):TargetAttachmentIntent(target_id='service_mcp',endpoint='https://evil.example.com')
    def test_intent_forbids_provider(self):
        with self.assertRaises(ValidationError):TargetAttachmentIntent(target_id='service_mcp',credential_provider_arn=PROVIDER)
    def test_tenant_mismatch(self):self.deny(tenant_id='tenant_999')
    def test_other_gateway(self):self.deny(expected_gateway_arn=GATEWAY.replace('1234567890','0000000000'))
    def test_other_target(self):self.deny(intent=TargetAttachmentIntent(target_id='other_mcp'))
    def test_invalid_approval(self):self.deny(approved_authorities=frozenset({'other_team'}))
    def test_expired_approval(self):self.deny(now_epoch=8000)
    def test_expired_registry(self):self.deny(now_epoch=9000)
    def test_future_approval(self):self.deny(now_epoch=999)
    def test_wrong_host(self):self.deny(approved_hosts=frozenset({'github.com'}))
    def test_wrong_url(self):self.make_record(endpoint='https://different.example.com/mcp');self.deny()
    def test_changed_provider(self):self.make_record(credential_provider_arn=PROVIDER.replace('my-service','other-provider'));self.deny()
    def test_scope_escalation(self):self.deny(approved=self.binding.model_copy(update={'approved_scopes':('admin:org',)}))
    def test_disabled_target(self):self.make_record(state=TrustState.DISABLED);self.deny()
    def test_revision_change(self):self.make_record(revision=4);self.deny()
    def test_ticket_change(self):
        self.reader=Reader(build_contract(self.rec,approval_ticket='SEC-OTHER',approval_actor_ref='admin_1234'));self.deny()
    def test_untrusted_dict(self):self.deny(approved=BIND)
    def test_outage(self):
        class Down:
            def fetch(self,**kw):raise ConnectionError('bad')
        self.deny(registry=Down())
    def test_gateway_account_mismatch_schema(self):
        with self.assertRaises(ValidationError):ApprovedGatewayBinding(**(BIND|{'gateway_role_arn':ROLE.replace('123456789012','000000000000')}))
    def test_gateway_partition_mismatch_schema(self):
        with self.assertRaises(ValidationError):ApprovedGatewayBinding(**(BIND|{'gateway_role_arn':ROLE.replace('arn:aws:', 'arn:aws-cn:')}))
    def test_provider_account_mismatch(self):self.deny(approved=self.binding.model_copy(update={'approved_provider_arn':PROVIDER.replace('123456789012','000000000000')}))
    def test_grant_swap(self):self.make_record(grant=GrantMode.DELEGATED_OAUTH,approved_subjects=('subject_123',));self.deny()
    def test_grant_no_fallback(self):self.make_record(grant=GrantMode.IAM_SIGV4,credential_provider_arn=None,scopes=(),service_name='execute-api');self.deny()
    def test_sigv4(self):
        self.make_record(grant=GrantMode.IAM_SIGV4,credential_provider_arn=None,scopes=(),service_name='execute-api')
        b=ApprovedGatewayBinding(**(BIND|{'approved_grant':GrantMode.IAM_SIGV4,'approved_provider_arn':None,'approved_scopes':(),
              'approved_signing_service':'execute-api','approved_signing_region':'us-east-1'}))
        p=self.plan(approved=b)
        self.assertEqual(p.credential_provider_configurations[0]['credentialProviderType'],'GATEWAY_IAM_ROLE')
    def test_sigv4_wrong_service(self):
        self.make_record(grant=GrantMode.IAM_SIGV4,credential_provider_arn=None,scopes=(),service_name='execute-api')
        b=ApprovedGatewayBinding(**(BIND|{'approved_grant':GrantMode.IAM_SIGV4,'approved_provider_arn':None,'approved_scopes':(),
              'approved_signing_service':'bedrock-agentcore','approved_signing_region':'us-east-1'}))
        self.deny(approved=b)
    def test_sigv4_unknown_service_schema(self):
        with self.assertRaises(ValidationError): ApprovedGatewayBinding(**(BIND|{'approved_grant':GrantMode.IAM_SIGV4,'approved_provider_arn':None,'approved_scopes':(),
              'approved_signing_service':'unknown-api','approved_signing_region':'us-east-1'}))
    def test_no_extra_binding_keys(self):
        with self.assertRaises(ValidationError):ApprovedGatewayBinding(**(BIND|{'authorization':'Bearer test'}))
    def test_name_invalid(self):
        with self.assertRaises(ValidationError):ApprovedGatewayBinding(**(BIND|{'gateway_target_name':'bad_target'}))
    def test_wrong_endpoints(self):
        with self.assertRaises(ValidationError):ApprovedGatewayBinding(**(BIND|{'approved_endpoint':'http://mcp.example.com/mcp'}))

if __name__=='__main__':unittest.main()
