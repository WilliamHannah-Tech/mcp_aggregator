import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from src.gateway.identity_interceptor import inspect_request
from src.identity.verified_principal import AuthenticationDenied

ROOT = Path(__file__).resolve().parents[1]


def event(method='tools/list', token='valid', headers=None):
    return {'interceptorInputVersion': '1.0', 'mcp': {'gatewayRequest': {
        'path': '/mcp', 'httpMethod': 'POST',
        'headers': {'Authorization': f'Bearer {token}'} if headers is None else headers,
        'body': {'jsonrpc': '2.0', 'id': 1, 'method': method}
    }}}


class Camcp29Tests(unittest.TestCase):
    def setUp(self):
        self.verifier = Mock()
        self.verifier.authenticate.return_value = Mock(identity_kind='delegated_user', roles={'MCP_Reader'})

    def check_denied(self, e):
        result = inspect_request(e, self.verifier)
        self.assertEqual(result['mcp']['transformedGatewayResponse']['statusCode'], 403)
        self.assertNotIn('valid', str(result))
        self.assertNotIn('Authorization', str(result))

    def test_allow_discovery_verified(self):
        ret = inspect_request(event(), self.verifier)
        self.assertEqual(ret['mcp']['transformedGatewayRequest']['body']['method'], 'tools/list')
        self.assertNotIn('headers', ret['mcp']['transformedGatewayRequest'])
        self.assertNotIn('transformedGatewayResponse', ret['mcp'])
    def test_allow_initialize(self):
        self.assertIn('transformedGatewayRequest', inspect_request(event('initialize'), self.verifier)['mcp'])
    def test_deny_tools_call_even_valid(self):
        self.check_denied(event('tools/call'))
    def test_deny_missing_header(self):
        self.check_denied(event(headers={}))
    def test_deny_duplicate_authorization(self):
        self.check_denied(event(headers={'Authorization':'Bearer valid','authorization':'Bearer other'}))
    def test_deny_bearer_case(self):
        self.check_denied(event(headers={'Authorization':'bearer valid'}))
    def test_deny_raw_claims(self):
        e=event();e['mcp']['gatewayRequest']['headers']={};e['mcp']['gatewayRequest']['identity']={'roles':['MCP_Admin']};self.check_denied(e)
    def test_wrong_client_denied_by_verifier(self):
        self.verifier.authenticate.side_effect=AuthenticationDenied('Access denied');self.check_denied(event())
    def test_revocation_not_yet_integrated(self):
        self.assertIn('CAMCP-30', (ROOT/'docs/CAMCP-29.md').read_text())
    def test_missing_role(self):
        self.verifier.authenticate.return_value=Mock(identity_kind='delegated_user', roles=set());self.check_denied(event())
    def test_app_only(self):
        self.verifier.authenticate.return_value=Mock(identity_kind='app', roles={'MCP_Admin'});self.check_denied(event())
    def test_wrong_path(self):
        e=event();e['mcp']['gatewayRequest']['path']='/other';self.check_denied(e)
    def test_wrong_version(self):
        e=event();e['interceptorInputVersion']='2.0';self.check_denied(e)
    def test_bad_method(self):
        self.check_denied(event('resources/read'))
    def test_verifier_exception(self):
        self.verifier.authenticate.side_effect=RuntimeError('JWKS unavailable');self.check_denied(event())
    def test_no_token_in_source_log(self):
        s=(ROOT/'lambdas/gateway_interceptor/handler.py').read_text()
        self.assertNotIn('print(event)',s)
        self.assertNotIn('print(access_token)',s)
    def test_cdk_no_gateway_target(self):
        s=(ROOT/'infrastructure/stacks/gateway_auth.py').read_text()
        self.assertNotIn('CfnGatewayTarget(',s)
        self.assertIn('pass_request_headers=True',s)
        self.assertIn('interception_points=["REQUEST"]',s)
    def test_cdk_mandatory_approved_client(self):
        self.assertIn('CAMCP-29 requires -c approved_clients', (ROOT/'infrastructure/app.py').read_text())


if __name__=='__main__': unittest.main()
