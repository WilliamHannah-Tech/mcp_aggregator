import unittest
import uuid
from scripts.register_gateway_api import app_payload, validate_tenant, verify_app, NAME, SCOPE

class RegistrationContractTests(unittest.TestCase):
    def setUp(self):
        self.scope_id = str(uuid.uuid4())
        self.app_id = str(uuid.uuid4())

    def test_tenant_rejects_multitenant_alias(self):
        with self.assertRaises(ValueError):
            validate_tenant('organizations')

    def test_scope_contract(self):
        p = app_payload(self.scope_id)
        self.assertEqual(p['signInAudience'], 'AzureADMyOrg')
        self.assertEqual(p['api']['requestedAccessTokenVersion'], 2)
        self.assertEqual(p['api']['oauth2PermissionScopes'][0]['value'], SCOPE)
        self.assertEqual(p['api']['oauth2PermissionScopes'][0]['type'], 'Admin')
        self.assertEqual(p['displayName'], NAME)
        self.assertNotIn('passwordCredentials', p)
        self.assertNotIn('keyCredentials', p)

    def test_verifier_detects_missing_uri(self):
        p = app_payload(self.scope_id)
        p['appId'] = self.app_id
        self.assertFalse(verify_app(p)['identifier_uri'])

    def test_verifier_happy_path(self):
        p = app_payload(self.scope_id)
        p['appId'] = self.app_id
        p['identifierUris'] = ['api://' + self.app_id]
        self.assertTrue(all(verify_app(p).values()))

    def test_disabling_scope_fails(self):
        p = app_payload(self.scope_id)
        p['appId'] = self.app_id
        p['identifierUris'] = ['api://' + self.app_id]
        p['api']['oauth2PermissionScopes'][0]['isEnabled'] = False
        self.assertFalse(verify_app(p)['mcp_scope_enabled'])

if __name__ == '__main__':
    unittest.main()
