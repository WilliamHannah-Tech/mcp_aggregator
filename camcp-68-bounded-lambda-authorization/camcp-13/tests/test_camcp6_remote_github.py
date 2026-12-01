"""CAMCP-6 never uses a live token or external network."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.github_remote import (
    GitHubReadIntent, TrustedGitHubSnapshot, TargetSyncState,
    GITHUB_REMOTE_READONLY, prepare_readonly_plan)
from src.mcp_trust.registry import TrustDenied

NOW=1796000000

def fixture(**kw):
    base=dict(tenant_id='tenant_123',principal_id='person_123',target_id='github_mcp',
      registry_revision=3,gateway_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/abcd1234',
      endpoint=GITHUB_REMOTE_READONLY,grant_type='AUTHORIZATION_CODE',
      credential_provider_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github',
      credential_owner_id='person_123',consent_current=True,current_entitlement=True,emergency_revoked=False,
      approved_scopes=('read:user',),approved_repositories=('BalericaAI/SEIR-Foundations',),
      discovered_tools=('get_file_contents','search_repositories'),approved_tools=('get_file_contents',),
      sync_state=TargetSyncState.READY,catalog_version='catalog-v3',approved_catalog_version='catalog-v3',
      checked_at_epoch=NOW-5,approval_expires_epoch=NOW+500)
    base.update(kw)
    return TrustedGitHubSnapshot(**base)

def intent(**kw):
    data=dict(tool='get_file_contents',repository='BalericaAI/SEIR-Foundations',operation_ref='operation_123')
    data.update(kw)
    return GitHubReadIntent(**data)

class RemoteGitHubTests(unittest.TestCase):
    def test_positive(self):
        p=prepare_readonly_plan(intent(),fixture(),now_epoch=NOW)
        self.assertEqual(p.endpoint,GITHUB_REMOTE_READONLY)
        self.assertFalse(p.invocation_authorized_by_plan)
        self.assertFalse(p.live_github_access_verified)
    def test_determinism(self):
        a=prepare_readonly_plan(intent(),fixture(),now_epoch=NOW)
        b=prepare_readonly_plan(intent(),fixture(),now_epoch=NOW)
        self.assertEqual(a.plan_sha256,b.plan_sha256)
    def test_no_tokens_or_identity_serialized(self):
        p=prepare_readonly_plan(intent(),fixture(),now_epoch=NOW).model_dump_json()
        for secret in ('person_123','read:user','authorization','access_token','client_secret'):
            self.assertNotIn(secret,p)
    def test_no_client_identity(self):
        with self.assertRaises(ValidationError):
            intent(principal_id='person_123')
    def test_no_client_token(self):
        with self.assertRaises(ValidationError):
            intent(authorization='Bearer xyz')
    def test_no_write(self):
        with self.assertRaises(ValidationError):
            intent(tool='create_issue')
    def test_invalid_repo(self):
        for name in ('evil','../../etc/passwd','BalericaAI//broken','BalericaAI/a?b'):
            with self.subTest(name=name),self.assertRaises(ValidationError):
                intent(repository=name)
    def test_invalid_endpoint(self):
        with self.assertRaises(ValidationError): fixture(endpoint='https://api.githubcopilot.com/mcp/')
    def test_invalid_grant(self):
        with self.assertRaises(ValidationError): fixture(grant_type='CLIENT_CREDENTIALS')
    def test_denials(self):
        variants=[
            dict(consent_current=False),dict(current_entitlement=False),dict(emergency_revoked=True),
            dict(credential_owner_id='person_456'),dict(sync_state=TargetSyncState.PENDING_AUTH),
            dict(sync_state=TargetSyncState.SYNCHRONIZING),dict(sync_state=TargetSyncState.FAILED),
            dict(sync_state=TargetSyncState.UNKNOWN),dict(catalog_version='unknown-v4'),
            dict(approval_expires_epoch=NOW),dict(checked_at_epoch=NOW-31),
            dict(checked_at_epoch=NOW+1),dict(approved_scopes=()),
            dict(approved_repositories=('otherorg/otherrepo',)),
            dict(approved_tools=('search_repositories',)),
            dict(discovered_tools=('search_repositories',)),
        ]
        for case in variants:
            with self.subTest(case=case),self.assertRaises(TrustDenied):
                prepare_readonly_plan(intent(),fixture(**case),now_epoch=NOW)
    def test_unknown_tool_catalog_rejected(self):
        with self.assertRaises(TrustDenied):
            prepare_readonly_plan(intent(),fixture(approved_tools=('write_file',)),now_epoch=NOW)
    def test_wrong_snapshot_type(self):
        with self.assertRaises(TrustDenied):prepare_readonly_plan(intent(),{'approved':True},now_epoch=NOW)
    def test_wrong_intent_type(self):
        with self.assertRaises(TrustDenied):prepare_readonly_plan({'tool':'get_file_contents'},fixture(),now_epoch=NOW)
    def test_no_duplicate_catalog(self):
        with self.assertRaises(ValidationError): fixture(discovered_tools=('get_file_contents','get_file_contents'))
    def test_no_duplicate_repositories(self):
        with self.assertRaises(ValidationError):fixture(approved_repositories=('BalericaAI/SEIR-Foundations',)*2)
    def test_expired_consent_lifecycle_not_implicit(self):
        with self.assertRaises(TrustDenied):
            prepare_readonly_plan(intent(),fixture(consent_current=False),now_epoch=NOW)
    def test_nonapproved_repo_no_search_escape(self):
        with self.assertRaises(TrustDenied):
            prepare_readonly_plan(intent(repository='otherorg/otherrepo'),fixture(),now_epoch=NOW)

if __name__=='__main__':unittest.main()
