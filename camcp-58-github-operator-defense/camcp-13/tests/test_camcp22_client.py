import unittest
import uuid
from unittest.mock import Mock, patch
from scripts.register_test_client import payload, verify, resource_scope, run, NAME

API = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
SCOPE = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
TENANT = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'

class Camcp22Tests(unittest.TestCase):
    def test_payload_is_single_tenant_public_with_exact_redirect(self):
        p = payload(API, SCOPE)
        self.assertEqual(p['signInAudience'], 'AzureADMyOrg')
        self.assertEqual(p['publicClient']['redirectUris'], ['http://localhost'])
        self.assertEqual(p['requiredResourceAccess'][0]['resourceAccess'][0]['type'], 'Scope')
        self.assertNotIn('passwordCredentials', p)

    def test_verifier_accepts_exact_configuration(self):
        c = payload(API, SCOPE)
        self.assertTrue(all(verify(c, API, SCOPE).values()))

    def test_verifier_rejects_wrong_scope(self):
        c = payload(API, SCOPE)
        self.assertFalse(verify(c, API, str(uuid.uuid4()))['mcp_api_permission_declared'])

    def test_verifier_rejects_unexpected_redirect(self):
        c = payload(API, SCOPE)
        c['publicClient']['redirectUris'] = ['https://example.com/callback']
        self.assertFalse(verify(c, API, SCOPE)['loopback_redirect_present'])

    def test_resource_scope_resolves_from_authoritative_api(self):
        api = {'appId': API, 'signInAudience': 'AzureADMyOrg',
               'identifierUris': ['api://' + API],
               'api': {'oauth2PermissionScopes': [{'id': SCOPE, 'value': 'MCP.Access', 'isEnabled': True}]}}
        self.assertEqual(resource_scope(api), SCOPE)

    def test_resource_scope_rejects_missing(self):
        with self.assertRaises(ValueError):
            resource_scope({'appId': API, 'signInAudience': 'AzureADMyOrg', 'identifierUris': ['api://' + API]})

    def test_offline_plan_does_not_call_graph(self):
        with patch('scripts.register_test_client.get_graph_token', side_effect=AssertionError('Graph access forbidden')):
            self.assertEqual(run(['--tenant', TENANT, '--gateway-api-id', API, '--scope-id', SCOPE]), 0)

    def test_apply_requires_exact_confirmation(self):
        with self.assertRaises(SystemExit):
            run(['--tenant', TENANT, '--gateway-api-id', API, '--apply'])

if __name__ == '__main__':
    unittest.main()
