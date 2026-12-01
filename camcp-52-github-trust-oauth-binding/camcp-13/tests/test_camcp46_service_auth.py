"""CAMCP-46 tests: synthetic authority, not AWS/IAM integration tests."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.service_auth import (ServicePrincipal, ServiceGrant, ApprovedServiceBinding,
    ServiceIntent, authorize_service)
from src.mcp_trust.registry import TargetRecord, GrantMode, TrustState, TrustDenied
from src.mcp_trust.contract_v1 import build_contract

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/camcpServiceDev'
ROLE='arn:aws:iam::123456789012:role/camcp-target-execution'
REC=dict(tenant_id='tenant_123',target_id='payments_mcp',endpoint='https://mcp.example.com/mcp',grant=GrantMode.SERVICE_OAUTH,
         state=TrustState.ACTIVE,revision=4,issuer_authority='security_team',credential_provider_arn=ARN,
         scopes=('read:status','write:status'),approved_at_epoch=1000,expires_at_epoch=9000)
BIND=dict(tenant_id='tenant_123',target_id='payments_mcp',workload_id='svc_worker_123',grant=ServiceGrant.CLIENT_CREDENTIALS,
          audience='https://mcp.example.com/mcp',scopes=('read:status',),provider_arn=ARN,approved_by_ref='security_team',
          policy_revision=3,registry_revision=4,approved_at_epoch=1500,expires_at_epoch=8500,enabled=True)

class ServiceAuthTests(unittest.TestCase):
    def setUp(self):
        self.rec=TargetRecord(**REC)
        self.binding=ApprovedServiceBinding(**BIND)
        self.principal=ServicePrincipal(tenant_id='tenant_123',workload_id='svc_worker_123',session_authority='iam-workload',currently_authorized=True,revoked=False)
        self.intent=ServiceIntent(target_id='payments_mcp',requested_grant=ServiceGrant.CLIENT_CREDENTIALS,requested_scopes=('read:status',))
    def plan(self, **kw):
        params={'principal':self.principal,'intent':self.intent,
                'registry':build_contract(self.rec,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),
                'binding':self.binding,'approved_hosts':frozenset({'mcp.example.com'}),
                'approved_authorities':frozenset({'security_team'}),
                'expected_gateway_role_arn':None,'now_epoch':2000}
        return authorize_service(**(params|kw))
    def deny(self,**kw):
        with self.assertRaises(TrustDenied): self.plan(**kw)
    def test_oauth_approved(self):
        p=self.plan();self.assertEqual(p.credential_provider_configuration['credentialProvider']['oauthCredentialProvider']['grantType'],'CLIENT_CREDENTIALS')
        self.assertFalse(p.credentials_acquired);self.assertTrue(p.requires_live_audience_verification)
    def test_oauth_scope_reduction(self):
        self.assertEqual(self.plan().scopes,('read:status',))
    def test_scope_escalation(self):self.deny(intent=self.intent.model_copy(update={'requested_scopes':('read:status','admin:org')}))
    def test_scope_not_allowed_by_binding(self):self.deny(intent=self.intent.model_copy(update={'requested_scopes':('write:status',)}))
    def test_empty_request_scope(self):self.deny(intent=self.intent.model_copy(update={'requested_scopes':()}))
    def test_duplicate_request_scope(self):self.deny(intent=self.intent.model_copy(update={'requested_scopes':('read:status','read:status')}))
    def test_revoked_workload(self):self.deny(principal=self.principal.model_copy(update={'revoked':True}))
    def test_stale_workload(self):self.deny(principal=self.principal.model_copy(update={'currently_authorized':False}))
    def test_cross_tenant(self):self.deny(principal=self.principal.model_copy(update={'tenant_id':'tenant_999'}))
    def test_cross_workload(self):self.deny(principal=self.principal.model_copy(update={'workload_id':'svc_other_123'}))
    def test_wrong_target(self):self.deny(intent=self.intent.model_copy(update={'target_id':'other_mcp'}))
    def test_wrong_grant(self):self.deny(intent=self.intent.model_copy(update={'requested_grant':ServiceGrant.SIGV4}))
    def test_disabled_record(self):self.rec=TargetRecord(**(REC|{'state':TrustState.DISABLED}));self.deny()
    def test_delegated_record_no_fallback(self):
        self.rec=TargetRecord(**(REC|{'grant':GrantMode.DELEGATED_OAUTH,'approved_subjects':('subject_123',)}));self.deny()
    def test_expired_record(self):self.deny(now_epoch=9001)
    def test_expired_binding(self):self.deny(now_epoch=8500)
    def test_disabled_binding(self):self.deny(binding=self.binding.model_copy(update={'enabled':False}))
    def test_wrong_provider(self):self.rec=TargetRecord(**(REC|{'credential_provider_arn':ARN.replace('ServiceDev','OtherDev')}));self.deny()
    def test_wrong_revision(self):self.deny(binding=self.binding.model_copy(update={'registry_revision':3}))
    def test_revision_floor(self):self.deny(minimum_registry_revision=5)
    def test_audience_mismatch(self):self.deny(binding=self.binding.model_copy(update={'audience':'https://other.example.com/mcp'}))
    def test_wrong_host(self):self.deny(approved_hosts=frozenset({'github.com'}))
    def test_wrong_authority(self):self.deny(approved_authorities=frozenset({'other_team'}))
    def test_wrong_approval(self):self.deny(binding=self.binding.model_copy(update={'approved_by_ref':'other_team'}))
    def test_untrusted_binding_dict(self):self.deny(binding=self.binding.model_dump())
    def test_untrusted_principal_dict(self):self.deny(principal=self.principal.model_dump())
    def test_service_intent_no_client_token(self):
        with self.assertRaises(ValidationError):ServiceIntent(target_id='payments_mcp',requested_grant=ServiceGrant.CLIENT_CREDENTIALS,requested_scopes=('read:status',),access_token='bad')
    def test_binding_no_secret(self):
        with self.assertRaises(ValidationError):ApprovedServiceBinding(**(BIND|{'client_secret':'bad'}))
    def test_service_audience_not_url(self):
        with self.assertRaises(ValidationError):ApprovedServiceBinding(**(BIND|{'audience':'github.com'}))
    def test_service_audience_unsafe(self):
        with self.assertRaises(ValidationError):ApprovedServiceBinding(**(BIND|{'audience':'https://evil.com@localhost/mcp'}))
    def test_service_binding_no_role_fallback(self):
        with self.assertRaises(ValidationError):ApprovedServiceBinding(**(BIND|{'gateway_role_arn':ROLE}))
    def sigv4(self):
        rec=TargetRecord(**(REC|{'grant':GrantMode.IAM_SIGV4,'credential_provider_arn':None,'scopes':(), 'service_name':'execute-api'}))
        bind=ApprovedServiceBinding(**(BIND|{'grant':ServiceGrant.SIGV4,'provider_arn':None,'scopes':(),
                                  'gateway_role_arn':ROLE,'sigv4_service':'execute-api','sigv4_region':'us-east-1'}))
        intent=ServiceIntent(target_id='payments_mcp',requested_grant=ServiceGrant.SIGV4)
        return rec,bind,intent
    def test_sigv4_approved(self):
        r,b,i=self.sigv4();p=self.plan(registry=build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i,expected_gateway_role_arn=ROLE)
        self.assertEqual(p.credential_provider_configuration['credentialProvider']['iamCredentialProvider']['service'],'execute-api')
        self.assertEqual(p.grant,ServiceGrant.SIGV4)
    def test_sigv4_wrong_gateway_role(self):
        r,b,i=self.sigv4();self.deny(registry=build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i,expected_gateway_role_arn='arn:aws:iam::123456789012:role/other-role')
    def test_sigv4_missing_gateway_role(self):
        r,b,i=self.sigv4();self.deny(registry=build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i)
    def test_sigv4_service_mismatch(self):
        r,b,i=self.sigv4();r=TargetRecord(**(r.model_dump()|{'service_name':'bedrock-agentcore'}));self.deny(registry=build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i,expected_gateway_role_arn=ROLE)
    def test_sigv4_scopes_rejected(self):
        r,b,i=self.sigv4();self.deny(registry=build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i.model_copy(update={'requested_scopes':('admin',)}),expected_gateway_role_arn=ROLE)
    def test_sigv4_mismatched_grant(self):
        r,b,i=self.sigv4();self.deny(registry=build_contract(self.rec,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),binding=b,intent=i,expected_gateway_role_arn=ROLE)
    def test_binding_rejects_mixed_auth(self):
        with self.assertRaises(ValidationError):ApprovedServiceBinding(**(BIND|{'grant':ServiceGrant.SIGV4,'provider_arn':ARN,'gateway_role_arn':ROLE,'sigv4_service':'execute-api','sigv4_region':'us-east-1'}))

if __name__=='__main__':unittest.main()
