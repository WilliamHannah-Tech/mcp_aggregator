"""CAMCP-51 negative tests: all fixtures are offline, not actual GitHub tools/list."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.github_remote import GITHUB_REMOTE_READONLY
from src.mcp_trust.github_catalog import (
    ApprovedGitHubCatalog, DiscoveredGitHubCatalog, ToolEvidence, CatalogReview,
    canonical_schema_hash, parse_remote_tools, compare_catalog)
from src.mcp_trust.registry import TrustDenied

NOW=1796000000
SCHEMA={'type':'object','properties':{'owner':{'type':'string'},'repo':{'type':'string'}},'required':['owner','repo']}
HASH=canonical_schema_hash(SCHEMA)

def tools(name='get_file_contents',schema_hash=HASH,readonly=True):
    return (ToolEvidence(name=name,schema_sha256=schema_hash,read_only_hint=readonly),)

def approved(**changes):
    d=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint=GITHUB_REMOTE_READONLY,
      gateway_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/abc123456',
      registry_revision=3,approval_ref='SEC-1234',version='catalog-v1',expires_epoch=NOW+1000,tools=tools())
    d.update(changes);return ApprovedGitHubCatalog(**d)

def discovered(**changes):
    d=dict(endpoint=GITHUB_REMOTE_READONLY,target_id='github_mcp',status='READY',listing_mode='DEFAULT',headers=(),tools=tools())
    d.update(changes);return DiscoveredGitHubCatalog(**d)

class GitHubCatalogTests(unittest.TestCase):
    def test_positive_review_only(self):
        x=compare_catalog(approved(),discovered(),now_epoch=NOW)
        self.assertEqual(x.state,'REVIEW_ONLY')
        self.assertFalse(x.live_schema_verified)
        self.assertFalse(x.invocation_authorized)
        self.assertFalse(x.deployed)
    def test_canonical_hash_key_order(self):
        self.assertEqual(canonical_schema_hash({'b':1,'a':2}),canonical_schema_hash({'a':2,'b':1}))
    def test_hash_invalid_data(self):
        for s in ({},[],{'x':float('nan')},{'x':set([1])}):
            with self.subTest(s=str(s)),self.assertRaises((ValueError,TypeError)): canonical_schema_hash(s)
    def test_parse_list_success(self):
        t=parse_remote_tools([{'name':'get_file_contents','inputSchema':SCHEMA,'annotations':{'readOnlyHint':True}}])
        self.assertEqual(t,tools())
    def test_parse_missing_annotation(self):
        t=parse_remote_tools([{'name':'get_file_contents','inputSchema':SCHEMA}])
        with self.assertRaises(TrustDenied):compare_catalog(approved(),discovered(tools=t),now_epoch=NOW)
    def test_parse_bad_inputs(self):
        for v in ([],{},[{}],[{'name':'get_file_contents'}],
                  [{'name':'get_file_contents','inputSchema':SCHEMA}]*2,
                  [{'name':'get_file_contents','inputSchema':SCHEMA,'annotations':[]}],
                  [{'name':'write_file','inputSchema':SCHEMA}]*257):
            with self.subTest(v=str(v)[:70]),self.assertRaises(TrustDenied): parse_remote_tools(v)
    def test_reject_added_tool(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(),discovered(tools=tools()+tools('search_repositories')),now_epoch=NOW)
    def test_reject_missing_tool(self):
        a=approved(tools=tools()+tools('search_repositories'))
        with self.assertRaises(TrustDenied):compare_catalog(a,discovered(),now_epoch=NOW)
    def test_reject_schema_drift(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(),discovered(tools=tools(schema_hash='1'*64)),now_epoch=NOW)
    def test_reject_missing_readonly(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(),discovered(tools=tools(readonly=False)),now_epoch=NOW)
    def test_approved_write_tool_forbidden(self):
        with self.assertRaises(ValidationError):approved(tools=tools('create_issue'))
    def test_approved_unknown_tool_forbidden(self):
        with self.assertRaises(ValidationError):approved(tools=tools('newly_released_tool'))
    def test_approved_not_readonly_forbidden(self):
        with self.assertRaises(ValidationError):approved(tools=tools(readonly=False))
    def test_approved_duplicate_tools_forbidden(self):
        with self.assertRaises(ValidationError):approved(tools=tools()+tools())
    def test_discovery_duplicate_tools_forbidden(self):
        with self.assertRaises(ValidationError):discovered(tools=tools()+tools())
    def test_header_deny_all(self):
        for header in ('X-MCP-Tools','X-MCP-Toolsets','X-MCP-Readonly','X-MCP-Insiders','Authorization','Mcp-Session-Id'):
            with self.subTest(header=header),self.assertRaises(ValidationError): discovered(headers=((header,'test'),))
    def test_disallow_broader_endpoints(self):
        for endpoint in ('https://api.githubcopilot.com/mcp/','https://api.githubcopilot.com/mcp/x/all',
          'https://api.githubcopilot.com/mcp/x/all/readonly', 'http://api.githubcopilot.com/mcp/readonly',
          'https://api.githubcopilot.com/mcp/readonly?x=1', 'https://evil.example/mcp/readonly'):
            with self.subTest(endpoint=endpoint),self.assertRaises(ValidationError):approved(endpoint=endpoint)
    def test_discovery_endpoint_substitution(self):
        with self.assertRaises(ValidationError):discovered(endpoint='https://api.githubcopilot.com/mcp/')
    def test_not_ready_status(self):
        for s in ('CREATE_PENDING_AUTH','FAILED','UNKNOWN','SYNCHRONIZING'):
            with self.subTest(s=s),self.assertRaises(ValidationError):discovered(status=s)
    def test_dynamic_listing_disallowed(self):
        with self.assertRaises(ValidationError):discovered(listing_mode='DYNAMIC')
    def test_expired(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(expires_epoch=NOW),discovered(),now_epoch=NOW)
    def test_wrong_target(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(),discovered(target_id='wrong_target'),now_epoch=NOW)
    def test_missing_tenant_in_approved(self):
        with self.assertRaises(ValidationError):approved(tenant_id='')
    def test_reject_untyped_approval(self):
        with self.assertRaises(TrustDenied):compare_catalog({'approved':True},discovered(),now_epoch=NOW)
    def test_reject_untyped_discovery(self):
        with self.assertRaises(TrustDenied):compare_catalog(approved(),{'tools':[]},now_epoch=NOW)
    def test_no_secrets_in_review(self):
        value=compare_catalog(approved(),discovered(),now_epoch=NOW).model_dump_json()
        for s in ('tenant_123','SEC-1234','token','authorization','client_secret'):
            self.assertNotIn(s,value)
    def test_bad_evidence_hash(self):
        with self.assertRaises(ValidationError):tools(schema_hash='not-a-hash')
    def test_bad_evidence_name(self):
        with self.assertRaises(ValidationError):tools(name='tools/list')
    def test_immutable(self):
        x=approved()
        with self.assertRaises(ValidationError):x.version='modified'
    def test_unknown_field_rejected(self):
        with self.assertRaises(ValidationError):approved(access_token='secret')
    def test_deterministic_digest(self):
        self.assertEqual(compare_catalog(approved(),discovered(),now_epoch=NOW).catalog_digest,
          compare_catalog(approved(),discovered(),now_epoch=NOW).catalog_digest)

if __name__=='__main__':unittest.main()
