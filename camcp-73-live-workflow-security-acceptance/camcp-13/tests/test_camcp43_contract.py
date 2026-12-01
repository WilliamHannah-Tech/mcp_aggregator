"""CAMCP-43 versioned trust contract negative tests."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.contract_v1 import (build_contract, digest_record, read_contract, safe_endpoint)
from src.mcp_trust.registry import GrantMode, TargetRecord, TrustDenied, TrustState

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo'
BASE=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
          grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=4,issuer_authority='security-team',
          credential_provider_arn=ARN,scopes=('repo:read','user:read'),approved_subjects=('subject_123','subject_456'),
          approved_at_epoch=1000,expires_at_epoch=9000)

def record(**change):return TargetRecord(**(BASE|change))
def envelope(**change):return build_contract(record(**change), approval_ticket='SEC-1043', approval_actor_ref='admin_1234')
def read(data=None, **kwargs):
    return read_contract(envelope().model_dump(mode='json') if data is None else data,tenant_id=kwargs.pop('tenant_id','tenant_123'),
                         target_id=kwargs.pop('target_id','github_mcp'),now_epoch=kwargs.pop('now_epoch',2000),
                         minimum_revision=kwargs.pop('minimum_revision',4),
                         approved_authorities=kwargs.pop('approved_authorities',frozenset({'security-team'})),
                         approved_hosts=kwargs.pop('approved_hosts',frozenset({'mcp.example.com'})),**kwargs)
class Tests(unittest.TestCase):
    def test_active(self):self.assertEqual(read().registry_version,4)
    def test_canonical_sets(self):
        self.assertEqual(digest_record(record()),digest_record(record(scopes=('user:read','repo:read'),approved_subjects=('subject_456','subject_123'))))
    def test_revised_digest(self):self.assertNotEqual(digest_record(record()),digest_record(record(revision=5)))
    def test_wrong_tenant(self):
        with self.assertRaises(TrustDenied):read(tenant_id='tenant_999')
    def test_wrong_target(self):
        with self.assertRaises(TrustDenied):read(target_id='other_target')
    def test_stale_revision(self):
        with self.assertRaises(TrustDenied):read(minimum_revision=5)
    def test_future_approval(self):
        with self.assertRaises(TrustDenied):read(now_epoch=999)
    def test_expired_approval(self):
        with self.assertRaises(TrustDenied):read(now_epoch=9000)
    def test_disabled(self):
        with self.assertRaises(TrustDenied):read(envelope(state=TrustState.DISABLED).model_dump(mode='json'))
    def test_unknown_authority(self):
        with self.assertRaises(TrustDenied):read(approved_authorities=frozenset({'nope'}))
    def test_unapproved_host(self):
        with self.assertRaises(TrustDenied):read(approved_hosts=frozenset({'other.example.com'}))
    def test_unknown_schema(self):
        x=envelope().model_dump(mode='json');x['schema_version']='camcp.mcp-trust.v2'
        with self.assertRaises(TrustDenied):read(x)
    def test_extra_envelope_field(self):
        x=envelope().model_dump(mode='json');x['access_token']='secret'
        with self.assertRaises(TrustDenied):read(x)
    def test_extra_nested_field(self):
        x=envelope().model_dump(mode='json');x['record']['refresh_token']='secret'
        with self.assertRaises(TrustDenied):read(x)
    def test_modified_digest(self):
        x=envelope().model_dump(mode='json');x['record']['issuer_authority']='intruder'
        with self.assertRaises(TrustDenied):read(x)
    def test_revision_mismatch(self):
        x=envelope().model_dump(mode='json');x['previous_revision']=0
        with self.assertRaises(TrustDenied):read(x)
    def test_key_mismatch(self):
        x=envelope().model_dump(mode='json');x['pk']='TENANT#tenant_999'
        with self.assertRaises(TrustDenied):read(x)
    def test_invalid_approval_ticket(self):
        with self.assertRaises(ValidationError):build_contract(record(),approval_ticket='x',approval_actor_ref='admin_1234')
    def test_duplicate_subjects(self):
        with self.assertRaises(ValidationError):envelope(approved_subjects=('subject_123','subject_123'))
    def test_not_dict(self):
        with self.assertRaises(TrustDenied):read([])
    def test_no_ip(self):
        with self.assertRaises(ValueError):safe_endpoint('https://127.0.0.1/mcp')
    def test_no_local(self):
        with self.assertRaises(ValueError):safe_endpoint('https://machine.internal/mcp')
    def test_no_credential(self):
        with self.assertRaises(ValueError):safe_endpoint('https://token@host.example.com/mcp')
    def test_no_query(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com/mcp?token=x')
    def test_no_percent_escape(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com/%2e%2e/')
    def test_no_path_traversal(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com/../mcp')
    def test_no_port_change(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com:8443/mcp')
    def test_no_trailing_dot(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com./mcp')
    def test_no_case_variation(self):
        with self.assertRaises(ValueError):safe_endpoint('https://HOST.example.com/mcp')
    def test_no_fragment(self):
        with self.assertRaises(ValueError):safe_endpoint('https://host.example.com/mcp#x')
    def test_good_endpoint(self):self.assertEqual(safe_endpoint('https://mcp.example.com/mcp'),'https://mcp.example.com/mcp')
if __name__=='__main__':unittest.main()
