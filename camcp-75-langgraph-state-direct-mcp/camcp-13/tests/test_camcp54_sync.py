"""CAMCP-54 offline security tests; no AWS/GitHub calls."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.github_sync import SyncTargetObservation,reconcile_github_catalog,validate_sync_request_shape
from tests.test_camcp51_catalog import approved,tools,NOW

GW='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/abc123456'
PROVIDER='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github123'

def obs(**kw):
    d=dict(gateway_arn=GW,target_id='github_mcp',status='READY',listing_mode='DEFAULT',
        endpoint='https://api.githubcopilot.com/mcp/readonly',has_static_mcp_tool_schema=False,
        credential_provider_arn=PROVIDER,approved_provider_arn=PROVIDER,
        current_registry_revision=3,current_catalog_version='catalog-v1',
        consent_admin_complete=True,observed_tool_schemas=tools())
    d.update(kw)
    return SyncTargetObservation(**d)

def result(changes=None,**a):
    return reconcile_github_catalog(approved=approved(**(changes or {})),observed=obs(**a),now_epoch=NOW)

class GitHubSyncTests(unittest.TestCase):
    def test_approved_catalog_requires_review(self):
        x=result();self.assertEqual(x.decision,'REVIEW_REQUIRED')
        self.assertFalse(x.production_ready);self.assertFalse(x.github_tool_invocation_authorized)
        self.assertFalse(x.actual_synchronization_performed);self.assertFalse(x.admin_authorized)
        self.assertEqual(x.synchronize_request,{'gatewayIdentifier':'abc123456','targetIdList':['github_mcp']})
    def test_aws_shape(self):validate_sync_request_shape(result().synchronize_request)
    def test_invalid_aws_shape(self):
        with self.assertRaises(ValueError):validate_sync_request_shape({'gatewayIdentifier':123,'targetIdList':[]})
    def test_pending_states(self):
        for s in ('CREATE_PENDING_AUTH','UPDATE_PENDING_AUTH','SYNCHRONIZE_PENDING_AUTH'):
            with self.subTest(s=s): self.assertEqual(result(status=s).reason,'OAUTH_AUTHORIZATION_PENDING')
    def test_nonready_states(self):
        for s in ('CREATING','UPDATING','UPDATE_UNSUCCESSFUL','DELETING','FAILED','SYNCHRONIZING','SYNCHRONIZE_UNSUCCESSFUL'):
            with self.subTest(s=s):self.assertEqual(result(status=s).reason,'TARGET_NOT_READY')
    def test_dynamic(self):self.assertEqual(result(listing_mode='DYNAMIC').reason,'DYNAMIC_NOT_SUPPORTED_FOR_3LO')
    def test_static(self):self.assertEqual(result(has_static_mcp_tool_schema=True).reason,'STATIC_SCHEMA_NOT_SYNCHRONIZABLE')
    def test_unfinished_consent(self):self.assertEqual(result(consent_admin_complete=False).reason,'AUTHORIZATION_NOT_COMPLETE')
    def test_unfinished_authorization_data(self):self.assertEqual(result(has_authorization_data=True).reason,'AUTHORIZATION_NOT_COMPLETE')
    def test_missing_discovery(self):self.assertEqual(result(observed_tool_schemas=()).reason,'NO_VERIFIED_DISCOVERY')
    def test_added_tool(self):self.assertEqual(result(observed_tool_schemas=tools()+tools('search_repositories')).reason,'CATALOG_DRIFT_QUARANTINED')
    def test_removed_tool(self):self.assertEqual(result({'tools':tools()+tools('search_repositories')}).reason,'CATALOG_DRIFT_QUARANTINED')
    def test_changed_schema(self):self.assertEqual(result(observed_tool_schemas=tools(schema_hash='a'*64)).reason,'CATALOG_DRIFT_QUARANTINED')
    def test_changed_annotation(self):self.assertEqual(result(observed_tool_schemas=tools(readonly=False)).reason,'CATALOG_DRIFT_QUARANTINED')
    def test_stale_registry_revision(self):self.assertEqual(result(current_registry_revision=2).reason,'TRUST_CONTEXT_MISMATCH')
    def test_wrong_catalog_version(self):self.assertEqual(result(current_catalog_version='changed').reason,'TRUST_CONTEXT_MISMATCH')
    def test_wrong_provider(self):self.assertEqual(result(approved_provider_arn=PROVIDER+'extra').reason,'TRUST_CONTEXT_MISMATCH')
    def test_wrong_gateway(self):self.assertEqual(result(gateway_arn=GW.replace('abc123456','abc123457')).reason,'TRUST_CONTEXT_MISMATCH')
    def test_wrong_target(self):self.assertEqual(result(target_id='other_mcp').reason,'TRUST_CONTEXT_MISMATCH')
    def test_expired_approval(self):self.assertEqual(result({'expires_epoch':NOW}).reason,'TRUST_CONTEXT_MISMATCH')
    def test_wrong_endpoint(self):
        with self.assertRaises(ValidationError):obs(endpoint='https://api.githubcopilot.com/mcp/')
    def test_forwarded_headers_denied(self):
        with self.assertRaises(ValidationError):obs(observed_headers=(('Authorization','Bearer secret'),))
    def test_invalid_target_status_denied(self):
        with self.assertRaises(ValidationError):obs(status='ACTIVE')
    def test_no_secret_in_output(self):
        s=result().model_dump_json()
        for v in ('token-vault','SEC-1234','tenant_123','authorizationUrl','client_secret','Bearer'):
            self.assertNotIn(v,s)
    def test_forged_model_copy(self):
        x=obs().model_copy(update={'endpoint':'https://evil.example/path'})
        self.assertEqual(reconcile_github_catalog(approved=approved(),observed=x,now_epoch=NOW).decision,'DENY')
    def test_bad_approval_type(self):
        self.assertEqual(reconcile_github_catalog(approved={'ok':True},observed=obs(),now_epoch=NOW).decision,'DENY')
    def test_bad_observation_type(self):
        self.assertEqual(reconcile_github_catalog(approved=approved(),observed={'ok':True},now_epoch=NOW).decision,'DENY')
    def test_bad_time(self):
        self.assertEqual(reconcile_github_catalog(approved=approved(),observed=obs(),now_epoch=True).decision,'DENY')
    def test_deterministic_digest(self):self.assertEqual(result().catalog_fingerprint,result().catalog_fingerprint)
    def test_operator_flag_never_applies(self):
        x=reconcile_github_catalog(approved=approved(),observed=obs(),now_epoch=NOW,operator_reviewed_change=True)
        self.assertEqual(x.decision,'REVIEW_REQUIRED');self.assertFalse(x.actual_synchronization_performed)
    def test_no_executable_request_on_deny(self):
        self.assertIsNone(result(status='CREATE_PENDING_AUTH').synchronize_request)

if __name__=='__main__':unittest.main()
