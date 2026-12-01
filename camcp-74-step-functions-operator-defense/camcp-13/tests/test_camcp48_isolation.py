"""CAMCP-48 zero-AWS tests. Synthetic service adapters are not authenticators."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import TargetRecord,GrantMode,TrustState,TrustDenied
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding
from src.mcp_trust.principal_isolation import (
    SubjectKind,DownstreamIntent,CurrentPrincipal,CredentialAssociation,plan_isolated_call)

GW='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/camcp-gateway-1234567890'
ROLE='arn:aws:iam::123456789012:role/camcp-gateway-role'
PROVIDER='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-main'
REC=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://github.example.com/mcp',grant=GrantMode.DELEGATED_OAUTH,
    state=TrustState.ACTIVE,revision=3,issuer_authority='security_team',credential_provider_arn=PROVIDER,
    scopes=('read:user','user:email'),approved_subjects=('subject_12345',),approved_at_epoch=1000,expires_at_epoch=9000)
BIND=dict(tenant_id='tenant_123',target_id='github_mcp',gateway_arn=GW,gateway_role_arn=ROLE,
    gateway_target_name='GitHubMCP',approved_endpoint='https://github.example.com/mcp',approved_grant=GrantMode.DELEGATED_OAUTH,
    approved_provider_arn=PROVIDER,approved_scopes=('read:user','user:email'),registry_revision=3,
    change_ticket='SEC-1048',approved_by='security_team',expires_at_epoch=8000)
PRINCIPAL=dict(tenant_id='tenant_123',principal_id='subject_12345',kind=SubjectKind.USER,
    currently_authorized=True,emergency_revoked=False,authorization_revision=4,
    authorization_checked_at=1990,approved_targets=('github_mcp',))
ASSOC=dict(tenant_id='tenant_123',principal_id='subject_12345',kind=SubjectKind.USER,target_id='github_mcp',
    credential_provider_arn=PROVIDER,audience='https://github.example.com/mcp',scopes=('read:user','user:email'),
    grant=GrantMode.DELEGATED_OAUTH,registry_revision=3,issued_at=1500,expires_at=2500,
    association_ref='consent_123456',consent_current=True)
INTENT=DownstreamIntent(target_id='github_mcp',operation_ref='operation_1234567',requested_scopes=('read:user',))
class Source:
    def __init__(self):
        self.principal=CurrentPrincipal(**PRINCIPAL)
        self.contract=build_contract(TargetRecord(**REC),approval_ticket='SEC-1048',approval_actor_ref='admin_1234')
        self.binding=ApprovedGatewayBinding(**BIND)
        self.association=CredentialAssociation(**ASSOC)
        self.calls=[]
    def current_principal(self, **kw):self.calls.append('principal');return self.principal
    def current_contract(self,**kw):self.calls.append(('contract',kw));return self.contract
    def approved_binding(self,**kw):self.calls.append(('binding',kw));return self.binding
    def credential_association(self,**kw):self.calls.append(('credential',kw));return self.association
class Tests(unittest.TestCase):
    def setUp(self):self.source=Source()
    def plan(self,**kw):
        options=dict(execution_ref='execution_1234567',intent=INTENT,source=self.source,gateway_arn=GW,
             approved_hosts=frozenset({'github.example.com'}),approved_authorities=frozenset({'security_team'}),now_epoch=2000)
        return plan_isolated_call(**(options|kw))
    def deny(self,**kw):
        with self.assertRaises(TrustDenied) as cm:self.plan(**kw)
        self.assertEqual(str(cm.exception),'DOWNSTREAM_TRUST_DENIED')
    def mutate_principal(self,**kw):self.source.principal=CurrentPrincipal(**(PRINCIPAL|kw))
    def mutate_association(self,**kw):self.source.association=CredentialAssociation(**(ASSOC|kw))
    def mutate_record(self,**kw):self.source.contract=build_contract(TargetRecord(**(REC|kw)),approval_ticket='SEC-1048',approval_actor_ref='admin_1234')
    def mutate_binding(self,**kw):self.source.binding=ApprovedGatewayBinding(**(BIND|kw))
    def test_delegated_success(self):
        p=self.plan();self.assertFalse(p.execution_permitted_by_this_plan);self.assertEqual(p.scopes,('read:user',))
        self.assertEqual(self.source.calls[1][1]['tenant_id'],'tenant_123')
        self.assertEqual(self.source.calls[3][1]['principal_id'],'subject_12345')
    def test_plan_never_exposes_tokens_or_identity(self):
        text=self.plan().model_dump_json().lower()
        for term in ('subject_12345','tenant_123','bearer','authorizationheader','access_token','refresh_token','client_secret'):
            self.assertNotIn(term,text)
    def test_untrusted_input_cannot_supply_tenant(self):
        with self.assertRaises(ValidationError):DownstreamIntent(**(INTENT.model_dump()|{'tenant_id':'tenant_999'}))
    def test_untrusted_input_cannot_supply_principal(self):
        with self.assertRaises(ValidationError):DownstreamIntent(**(INTENT.model_dump()|{'principal_id':'subject_other'}))
    def test_untrusted_input_cannot_supply_provider(self):
        with self.assertRaises(ValidationError):DownstreamIntent(**(INTENT.model_dump()|{'credential_provider_arn':PROVIDER}))
    def test_untrusted_input_cannot_supply_token(self):
        with self.assertRaises(ValidationError):DownstreamIntent(**(INTENT.model_dump()|{'authorization':'Bearer bad'}))
    def test_untrusted_input_cannot_set_allow(self):
        with self.assertRaises(ValidationError):DownstreamIntent(**(INTENT.model_dump()|{'effect':'ALLOW'}))
    def test_duplicate_scopes(self):
        with self.assertRaises(ValidationError):DownstreamIntent(target_id='github_mcp',operation_ref='operation_1234567',requested_scopes=('read:user','read:user'))
    def test_empty_scopes(self):
        with self.assertRaises(ValidationError):DownstreamIntent(target_id='github_mcp',operation_ref='operation_1234567')
    def test_scope_escalation(self):self.deny(intent=INTENT.model_copy(update={'requested_scopes':('repo',)}))
    def test_scopes_outside_credential(self):self.mutate_association(scopes=('user:email',));self.deny()
    def test_scopes_outside_binding(self):self.mutate_binding(approved_scopes=('user:email',));self.deny()
    def test_wrong_user(self):self.mutate_association(principal_id='subject_other');self.deny()
    def test_wrong_tenant_association(self):self.mutate_association(tenant_id='tenant_999');self.deny()
    def test_wrong_tenant_registry(self):self.mutate_record(tenant_id='tenant_999');self.deny()
    def test_wrong_tenant_binding(self):self.mutate_binding(tenant_id='tenant_999');self.deny()
    def test_wrong_target(self):self.deny(intent=INTENT.model_copy(update={'target_id':'other_mcp'}))
    def test_wrong_audience(self):self.mutate_association(audience='https://evil.example.com/mcp');self.deny()
    def test_wrong_provider(self):self.mutate_association(credential_provider_arn=PROVIDER.replace('github-main','other'));self.deny()
    def test_wrong_grant(self):self.mutate_association(grant=GrantMode.SERVICE_OAUTH);self.deny()
    def test_bad_registry_revision(self):self.mutate_association(registry_revision=2);self.deny()
    def test_bad_binding_revision(self):self.mutate_binding(registry_revision=2);self.deny()
    def test_disabled_target(self):self.mutate_record(state=TrustState.DISABLED);self.deny()
    def test_expired_target(self):self.deny(now_epoch=9000)
    def test_expired_binding(self):self.deny(now_epoch=8000)
    def test_expired_credential(self):self.mutate_association(expires_at=1999);self.deny()
    def test_missing_consent(self):self.mutate_association(consent_current=False);self.deny()
    def test_emergency_revoke(self):self.mutate_principal(emergency_revoked=True);self.deny()
    def test_removed_entitlement(self):self.mutate_principal(currently_authorized=False);self.deny()
    def test_missing_target_access(self):self.mutate_principal(approved_targets=());self.deny()
    def test_stale_entitlement(self):self.mutate_principal(authorization_checked_at=1969);self.deny()
    def test_future_entitlement(self):self.mutate_principal(authorization_checked_at=2001);self.deny()
    def test_principal_store_outage(self):
        self.source.current_principal=lambda **kw: (_ for _ in ()).throw(ConnectionError('private details'));self.deny()
    def test_registry_store_outage(self):
        self.source.current_contract=lambda **kw: (_ for _ in ()).throw(ConnectionError('private details'));self.deny()
    def test_credential_broker_outage(self):
        self.source.credential_association=lambda **kw: (_ for _ in ()).throw(ConnectionError('private details'));self.deny()
    def test_no_implicit_service_fallback(self):self.mutate_principal(kind=SubjectKind.WORKLOAD);self.deny()
    def test_workload_service_positive(self):
        self.mutate_principal(principal_id='service_12345',kind=SubjectKind.WORKLOAD)
        self.mutate_record(grant=GrantMode.SERVICE_OAUTH,approved_subjects=())
        self.mutate_binding(approved_grant=GrantMode.SERVICE_OAUTH)
        self.mutate_association(principal_id='service_12345',kind=SubjectKind.WORKLOAD,grant=GrantMode.SERVICE_OAUTH)
        self.assertEqual(self.plan().grant,GrantMode.SERVICE_OAUTH)
    def test_service_does_not_use_delegated_record(self):
        self.mutate_principal(principal_id='service_12345',kind=SubjectKind.WORKLOAD)
        self.mutate_association(principal_id='service_12345',kind=SubjectKind.WORKLOAD,grant=GrantMode.SERVICE_OAUTH)
        self.deny()
    def test_delegated_does_not_use_service_record(self):
        self.mutate_record(grant=GrantMode.SERVICE_OAUTH,approved_subjects=())
        self.mutate_binding(approved_grant=GrantMode.SERVICE_OAUTH)
        self.mutate_association(grant=GrantMode.SERVICE_OAUTH)
        self.deny()
    def test_reader_rechecked_per_retry(self):
        self.plan();self.mutate_principal(emergency_revoked=True);self.deny()
        self.assertEqual(self.source.calls.count('principal'),2)
    def test_host_mismatch(self):self.deny(approved_hosts=frozenset({'evil.example.com'}))
    def test_authority_mismatch(self):self.deny(approved_authorities=frozenset({'other_team'}))
    def test_gateway_mismatch(self):self.deny(gateway_arn=GW.replace('1234567890','0000000000'))
    def test_untrusted_dict_principal(self):self.source.principal=PRINCIPAL;self.deny()
    def test_untrusted_dict_receipt(self):self.source.association=ASSOC;self.deny()
    def test_invalid_request_ref(self):self.deny(execution_ref='oops')
    def test_operation_digest_separate(self):
        a=self.plan();b=self.plan(intent=INTENT.model_copy(update={'operation_ref':'operation_7654321'}))
        self.assertNotEqual(a.operation_sha256,b.operation_sha256)
if __name__=='__main__':unittest.main()
