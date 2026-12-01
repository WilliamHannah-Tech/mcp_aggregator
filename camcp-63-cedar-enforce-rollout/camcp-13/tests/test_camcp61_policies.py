"""CAMCP-61: local static checks, NOT Cedar parser or AWS schema validation."""
import unittest
from pydantic import ValidationError
from src.agent_ii.cedar_policy_pack import *
from src.agent_ii.cedar_rbac import Role,PolicyDenied

GW='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/test123'
SHA='a'*64

def grant(**kwargs):
    d=dict(principal_subject='user_123',role=Role.READER,owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',ref='refs/heads/main',active=True,revision=2)
    d.update(kwargs);return CedarRepoPermit(**d)
def manifest(**kwargs):
    d=dict(gateway_arn=GW,target_name='GitHubRemote',approved_tool_input_fields=('owner','repo','path','ref'),catalog_sha256=SHA,catalog_revision=3,grant_revision=2,approval_ticket='CAMCP_61_reviewed',grants=(grant(),),active=True)
    d.update(kwargs);return CedarPolicyManifest(**d)

class TestPolicyPack(unittest.TestCase):
    def good(self,m=None):return compile_cedar_pack(m or manifest())
    def deny(self,m):
        with self.assertRaises(PolicyDenied):self.good(m)
    def test_compiles_read_permit(self):self.assertIn('permit(',self.good().policies[0])
    def test_user_exact(self):self.assertIn('AgentCore::OAuthUser::"user_123"',self.good().policies[0])
    def test_gateway_exact(self):self.assertIn('AgentCore::Gateway::"'+GW+'"',self.good().policies[0])
    def test_action_exact(self):self.assertIn('GitHubRemote___get_file_contents',self.good().policies[0])
    def test_context_only_input(self):self.assertIn('context.input.owner',self.good().policies[0])
    def test_repo_exact(self):self.assertIn('"SEIR-Foundations"',self.good().policies[0])
    def test_path_exact(self):self.assertIn('"module3/README.md"',self.good().policies[0])
    def test_ref_exact(self):self.assertIn('"refs/heads/main"',self.good().policies[0])
    def test_forbid_writes(self):
        p=self.good();self.assertEqual(p.forbid_count,4)
        for x in ('create_branch','push_files','delete_file','search_repositories'):
            self.assertTrue(any('forbid(' in s and 'GitHubRemote___'+x in s for s in p.policies))
    def test_never_executable(self):
        p=self.good();self.assertFalse(p.execution_permitted);self.assertFalse(p.gateway_enforced)
        self.assertFalse(p.aws_schema_validated);self.assertFalse(p.approved_for_deployment)
    def test_no_wildcard(self):self.assertNotIn('Action::"*"',' '.join(self.good().policies))
    def test_determinism(self):self.assertEqual(self.good().source_sha256,self.good().source_sha256)
    def test_export(self):self.assertEqual(len(export_review_files(self.good())),5)
    def test_multi_users(self):
        m=manifest(grants=(grant(),grant(principal_subject='user_456')))
        self.assertEqual(self.good(m).permit_count,2)
    def test_inactive_manifest(self):self.deny(manifest(active=False))
    def test_missing_grants(self):
        with self.assertRaises(ValidationError):manifest(grants=())
    def test_inactive_grant(self):
        with self.assertRaises(ValidationError):manifest(grants=(grant(active=False),))
    def test_stale_grant(self):
        with self.assertRaises(ValidationError):manifest(grants=(grant(revision=1),))
    def test_duplicate_grants(self):
        with self.assertRaises(ValidationError):manifest(grants=(grant(),grant()))
    def test_unapproved_fields(self):
        with self.assertRaises(ValidationError):manifest(approved_tool_input_fields=('owner','repo','path'))
    def test_unapproved_field_extra(self):
        with self.assertRaises(ValidationError):manifest(approved_tool_input_fields=('owner','repo','path','ref','approval'))
    def test_wrong_gateway(self):
        with self.assertRaises(ValidationError):manifest(gateway_arn='arn:aws:other')
    def test_wrong_target(self):
        with self.assertRaises(ValidationError):manifest(target_name='Other*')
    def test_bad_hash(self):
        with self.assertRaises(ValidationError):manifest(catalog_sha256='abc')
    def test_bad_owner(self):
        with self.assertRaises(ValidationError):grant(owner='../bad')
    def test_bad_repo(self):
        with self.assertRaises(ValidationError):grant(repo='bad/repo')
    def test_bad_path(self):
        with self.assertRaises(ValidationError):grant(path='../private')
    def test_bad_ref(self):
        with self.assertRaises(ValidationError):grant(ref='refs/heads/../admin')
    def test_bad_principal(self):
        with self.assertRaises(ValidationError):grant(principal_subject='";forbid(principal,action,resource);')
    def test_forged_manifest_extra(self):self.deny(manifest().model_copy(update={'caller_admin':True}))
    def test_forged_grant_extra(self):self.deny(manifest(grants=(grant().model_copy(update={'caller_admin':True}),)))
    def test_forged_manifest_disabled(self):self.deny(manifest().model_copy(update={'active':False}))
    def test_forged_write_role(self):self.deny(manifest().model_copy(update={'grants':(grant().model_copy(update={'role':'root'}),)}))
    def test_export_forged_evidence(self):
        with self.assertRaises(PolicyDenied):export_review_files(self.good().model_copy(update={'aws_schema_validated':True}))
    def test_no_secrets(self):
        p=self.good();x=' '.join(p.policies)
        self.assertNotIn('Bearer ',x);self.assertNotIn('client_secret',x)
    def test_grant_role_developer_read(self):self.assertEqual(self.good(manifest(grants=(grant(role=Role.DEVELOPER),))).permit_count,1)
    def test_grant_role_admin_read(self):self.assertEqual(self.good(manifest(grants=(grant(role=Role.ADMIN),))).permit_count,1)
    def test_read_only_even_admin(self):
        p=self.good(manifest(grants=(grant(role=Role.ADMIN),)))
        self.assertFalse(any('permit(' in x and 'push_files' in x for x in p.policies))

if __name__=='__main__':unittest.main()
