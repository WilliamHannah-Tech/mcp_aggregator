"""CAMCP-52 fixtures are synthetic; no live GitHub schemas or provider receipt."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import TargetRecord, GrantMode, TrustState, TrustDenied
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding
from src.mcp_trust.github_delegation import GithubProviderSpec, ProviderReceipt
from src.mcp_trust.github_catalog import ApprovedGitHubCatalog, DiscoveredGitHubCatalog, ToolEvidence, canonical_schema_hash
from src.mcp_trust.github_registration import GitHubRegistrationIntent, review_github_registration
from src.mcp_trust.github_remote import GITHUB_REMOTE_READONLY

NOW = 1796000000
GATEWAY = 'arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/abc123456'
ROLE = 'arn:aws:iam::123456789012:role/camcp-gateway-role'
PROVIDER = 'arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-1'
CALLBACK = 'https://bedrock-agentcore.us-east-1.amazonaws.com/identities/oauth2/callback/12345678-1234-1234-1234-123456789012'
HASH = canonical_schema_hash({'type':'object','properties':{'owner':{'type':'string'}}})
TOOL = (ToolEvidence(name='get_file_contents',schema_sha256=HASH,read_only_hint=True),)

class Registry:
    def __init__(self, contract): self.contract=contract; self.calls=[]
    def fetch(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs['tenant_id'] != self.contract.record.tenant_id or kwargs['target_id'] != self.contract.record.target_id or kwargs['minimum_revision'] > self.contract.registry_version:
            raise TrustDenied()
        return self.contract


def fixtures():
    record=TargetRecord(tenant_id='tenant_123',target_id='github_mcp',endpoint=GITHUB_REMOTE_READONLY,
        grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=3,issuer_authority='security_team',
        credential_provider_arn=PROVIDER,scopes=('read:user',),approved_subjects=('user_12345678',),
        approved_at_epoch=NOW-1000,expires_at_epoch=NOW+1000)
    binding=ApprovedGatewayBinding(tenant_id='tenant_123',target_id='github_mcp',gateway_arn=GATEWAY,
        gateway_role_arn=ROLE,gateway_target_name='CAMCPGitHub',approved_endpoint=GITHUB_REMOTE_READONLY,
        approved_grant=GrantMode.DELEGATED_OAUTH,approved_provider_arn=PROVIDER,approved_scopes=('read:user',),
        registry_revision=3,change_ticket='SEC-1234',approved_by='security_team',expires_at_epoch=NOW+1000)
    spec=GithubProviderSpec(provider_name='GithubProvider',github_client_id='abcdefgh12345678',
        tenant_id='tenant_123',target_id='github_mcp',requested_scopes=('read:user',))
    receipt=ProviderReceipt(provider_name='GithubProvider',provider_arn=PROVIDER,callback_url=CALLBACK,
        github_client_id='abcdefgh12345678',aws_account='123456789012',aws_region='us-east-1',
        registration_approved=True,callback_registered_exactly=True)
    catalog=ApprovedGitHubCatalog(tenant_id='tenant_123',target_id='github_mcp',endpoint=GITHUB_REMOTE_READONLY,
        gateway_arn=GATEWAY,registry_revision=3,approval_ref='SEC-1234',version='catalog-v1',
        expires_epoch=NOW+1000,tools=TOOL)
    discovered=DiscoveredGitHubCatalog(endpoint=GITHUB_REMOTE_READONLY,target_id='github_mcp',
        status='READY',listing_mode='DEFAULT',tools=TOOL)
    return dict(tenant_id='tenant_123',intent=GitHubRegistrationIntent(target_id='github_mcp'),
        registry=Registry(build_contract(record,approval_ticket='SEC-1234',approval_actor_ref='admin_1234')),
        provider_spec=spec,provider_receipt=receipt,binding=binding,approved_catalog=catalog,
        discovered_catalog=discovered,expected_gateway_arn=GATEWAY,
        approved_hosts=frozenset({'api.githubcopilot.com'}),approved_authorities=frozenset({'security_team'}),now_epoch=NOW)

class RegistrationTests(unittest.TestCase):
    def check(self, **changes):
        kw=fixtures();kw.update(changes);return review_github_registration(**kw)
    def mutate(self, name, **changes):
        kw=fixtures();kw[name]=kw[name].model_copy(update=changes)
        with self.assertRaises(TrustDenied):review_github_registration(**kw)
    def test_happy_review_only(self):
        result=self.check()
        self.assertEqual(result.mode,'REVIEW_ONLY')
        for flag in ('github_consent_verified','live_schema_verified','gateway_target_created','credentials_retrieved','permitted_to_execute'):
            self.assertFalse(getattr(result,flag))
    def test_deterministic_fingerprint(self): self.assertEqual(self.check().plan_sha256,self.check().plan_sha256)
    def test_no_secrets_in_plan(self):
        s=self.check().model_dump_json()
        for token in ('abcdefgh12345678','user_12345678','read:user','client_secret','authorization','access_token','tenant_123','https://bedrock-agentcore'):
            self.assertNotIn(token,s)
    def test_exact_registry_read(self):
        f=fixtures();review_github_registration(**f)
        self.assertEqual(f['registry'].calls,[{'tenant_id':'tenant_123','target_id':'github_mcp','minimum_revision':3}])
    def test_wrong_tenant(self):
        with self.assertRaises(TrustDenied): self.check(tenant_id='tenant_456')
    def test_wrong_gateway(self):
        with self.assertRaises(TrustDenied): self.check(expected_gateway_arn=GATEWAY.replace('abc123456','abc987654'))
    def test_wrong_target(self):
        with self.assertRaises(TrustDenied): self.check(intent=GitHubRegistrationIntent(target_id='another_mcp'))
    def test_wrong_catalog_tenant(self):self.mutate('approved_catalog',tenant_id='tenant_456')
    def test_wrong_catalog_gateway(self):self.mutate('approved_catalog',gateway_arn=GATEWAY.replace('abc123456','abc987654'))
    def test_wrong_catalog_revision(self):self.mutate('approved_catalog',registry_revision=2)
    def test_wrong_catalog_ticket(self):self.mutate('approved_catalog',approval_ref='SEC-9999')
    def test_wrong_binding_tenant(self):self.mutate('binding',tenant_id='tenant_456')
    def test_wrong_binding_provider(self):self.mutate('binding',approved_provider_arn=PROVIDER.replace('github-1','github-2'))
    def test_wrong_binding_endpoint(self):self.mutate('binding',approved_endpoint='https://api.githubcopilot.com/mcp/')
    def test_wrong_binding_revision(self):self.mutate('binding',registry_revision=2)
    def test_wrong_binding_grant(self):self.mutate('binding',approved_grant=GrantMode.SERVICE_OAUTH)
    def test_wrong_binding_scopes(self):self.mutate('binding',approved_scopes=('repo',))
    def test_wrong_provider_client(self):self.mutate('provider_receipt',github_client_id='abcdefgh87654321')
    def test_wrong_provider_arn(self):self.mutate('provider_receipt',provider_arn=PROVIDER.replace('github-1','github-2'))
    def test_callback_not_registered(self):self.mutate('provider_receipt',callback_registered_exactly=False)
    def test_provider_not_approved(self):self.mutate('provider_receipt',registration_approved=False)
    def test_provider_wrong_account(self):self.mutate('provider_receipt',aws_account='999999999999')
    def test_provider_wrong_region(self):self.mutate('provider_receipt',aws_region='us-west-2')
    def test_catalog_expired(self):self.mutate('approved_catalog',expires_epoch=NOW)
    def test_binding_expired(self):self.mutate('binding',expires_at_epoch=NOW)
    def test_catalog_drift(self):self.mutate('discovered_catalog',tools=(ToolEvidence(name='get_file_contents',schema_sha256='0'*64,read_only_hint=True),))
    def test_added_tool(self):self.mutate('discovered_catalog',tools=TOOL+(ToolEvidence(name='search_repositories',schema_sha256=HASH,read_only_hint=True),))
    def test_unready(self):self.mutate('discovered_catalog',status='CREATE_PENDING_AUTH')
    def test_unapproved_host(self):
        with self.assertRaises(TrustDenied):self.check(approved_hosts=frozenset({'other.example'}))
    def test_no_authority(self):
        with self.assertRaises(TrustDenied):self.check(approved_authorities=frozenset({'other_team'}))
    def test_unknown_registry(self):
        with self.assertRaises(TrustDenied):self.check(registry=Registry(build_contract(TargetRecord(**{
            **fixtures()['registry'].contract.record.model_dump(), 'state':TrustState.DISABLED}),approval_ticket='SEC-1234',approval_actor_ref='admin_1234')))
    def test_reader_outage(self):
        class Down:
            def fetch(self,**kw):raise RuntimeError('outage')
        with self.assertRaises(TrustDenied):self.check(registry=Down())
    def test_unknown_input_field(self):
        with self.assertRaises(ValidationError):GitHubRegistrationIntent(target_id='github_mcp',access_token='oops')
    def test_injected_client_identity(self):
        with self.assertRaises(ValidationError):GitHubRegistrationIntent(target_id='github_mcp',tenant_id='tenant_123')
    def test_not_a_receipt(self):
        with self.assertRaises(TrustDenied):self.check(provider_receipt={'provider_arn':PROVIDER})
    def test_off_registry(self):
        class Missing:
            def fetch(self,**kw):raise TrustDenied()
        with self.assertRaises(TrustDenied):self.check(registry=Missing())

if __name__=='__main__':unittest.main()
