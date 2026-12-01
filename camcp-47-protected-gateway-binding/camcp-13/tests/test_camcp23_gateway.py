import unittest
from pathlib import Path
from src.identity.gateway_contract import GatewayIdentitySettings

T = 'f0aa3da6-f5a5-4e16-a26b-d9116d99a0d0'
A = 'e1a0d080-42c1-46a2-bb1c-023b7eb9d872'
ROOT = Path(__file__).resolve().parents[1]

class GatewayAuthTests(unittest.TestCase):
    def test_issuer_bound_to_tenant(self):
        self.assertIn(T, GatewayIdentitySettings(T,A).discovery_url)
    def test_requires_audience(self):
        self.assertEqual(GatewayIdentitySettings(T,A).configuration()['authorizerConfiguration']['customJWTAuthorizer']['allowedAudience'], [A])
    def test_scope_required(self):
        self.assertEqual(GatewayIdentitySettings(T,A).configuration()['authorizerConfiguration']['customJWTAuthorizer']['allowedScopes'], ['MCP.Access'])
    def test_no_azp_client_id_assumption(self):
        self.assertNotIn('allowedClients', GatewayIdentitySettings(T,A).configuration()['authorizerConfiguration']['customJWTAuthorizer'])
    def test_bad_guid_fails(self):
        with self.assertRaises(ValueError): GatewayIdentitySettings('organizations', A)
    def test_no_zero_guid(self):
        with self.assertRaises(ValueError): GatewayIdentitySettings('00000000-0000-0000-0000-000000000000', A)
    def test_bad_scope_fails(self):
        with self.assertRaises(ValueError): GatewayIdentitySettings(T,A,'MCP.Access other')
    def test_cfn_uses_custom_jwt(self):
        source=(ROOT/'infrastructure/stacks/gateway_auth.py').read_text()
        self.assertIn('authorizer_type="CUSTOM_JWT"',source)
        self.assertIn('allowed_audience=[settings.api_client_id]',source)
        self.assertIn('allowed_scopes=[settings.scope]',source)
    def test_no_target_permissions(self):
        source=(ROOT/'infrastructure/stacks/gateway_auth.py').read_text()
        # CAMCP-29 adds only a scoped interceptor Lambda invoke permission.
        # No MCP target invocations are authorized.
        self.assertIn('resources=[fn.function_arn]',source)
        self.assertNotIn('CfnGatewayTarget(',source)
    def test_stack_is_opt_in(self):
        source=(ROOT/'infrastructure/app.py').read_text()
        self.assertIn('if target == "gateway-auth":',source)
