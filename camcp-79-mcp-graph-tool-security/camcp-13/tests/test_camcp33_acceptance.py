"""CAMCP-33 harness behavior: do not confuse offline evidence with live verification."""
import json
import unittest
from unittest.mock import Mock
from scripts.camcp33_acceptance import (
    offline, validate_live_gateway, inspect, request_mcp, probe,
    require_account_region, main, DEMO,
)

from src.identity.gateway_contract import GatewayIdentitySettings
TENANT = '11111111-1111-4111-8111-111111111111'
APP = '22222222-2222-4222-8222-222222222222'
SETTINGS = GatewayIdentitySettings(TENANT, APP)
REGION = 'us-east-1'
URL = 'https://demo.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp'


def gateway():
    return {'status': 'READY', 'protocolType': 'MCP', 'authorizerType': 'CUSTOM_JWT',
            'authorizerConfiguration': {'customJWTAuthorizer': {
                'discoveryUrl': SETTINGS.discovery_url,
                'allowedAudience': [SETTINGS.api_client_id], 'allowedScopes': ['MCP.Access']}},
            'gatewayUrl': URL, 'interceptorConfigurations': [{'interceptorType': 'REQUEST'}]}


def items():
    return [{'name': 'CAMCPDemo', 'status': 'READY'}]


class AcceptanceTests(unittest.TestCase):
    def test_offline_report_is_never_live(self):
        r = offline()
        self.assertTrue(r['passed'])
        self.assertFalse(r['live_aws_tested'])
        self.assertFalse(r['live_entra_tested'])
        self.assertFalse(r['live_end_to_end_passed'])

    def test_expected_gateway_passes_metadata_checks(self):
        self.assertTrue(validate_live_gateway(gateway(), items(), REGION, SETTINGS)['passed'])

    def test_wrong_tenant_fails(self):
        self.assertFalse(validate_live_gateway(gateway(), items(), REGION, GatewayIdentitySettings('33333333-3333-4333-8333-333333333333', APP))['passed'])

    def test_wrong_api_fails(self):
        self.assertFalse(validate_live_gateway(gateway(), items(), REGION, GatewayIdentitySettings(TENANT, '33333333-3333-4333-8333-333333333333'))['passed'])

    def test_missing_interceptor_fails(self):
        g = gateway(); g['interceptorConfigurations'] = []
        self.assertFalse(validate_live_gateway(g, items(), REGION, SETTINGS)['passed'])

    def test_extra_target_fails(self):
        self.assertFalse(validate_live_gateway(gateway(), items()*2, REGION, SETTINGS)['passed'])

    def test_wrong_protocol_fails(self):
        g=gateway(); g['protocolType'] = 'OTHER'
        self.assertFalse(validate_live_gateway(g, items(), REGION, SETTINGS)['passed'])

    def test_missing_scope_fails(self):
        g=gateway(); g['authorizerConfiguration']['customJWTAuthorizer']['allowedScopes'] = []
        self.assertFalse(validate_live_gateway(g, items(), REGION, SETTINGS)['passed'])

    def test_nonaws_gateway_url_fails(self):
        g=gateway(); g['gatewayUrl']='https://example.org/mcp'
        self.assertFalse(validate_live_gateway(g, items(), REGION, SETTINGS)['passed'])

    def test_account_format_and_region_fail(self):
        with self.assertRaises(ValueError): require_account_region('12', REGION)
        with self.assertRaises(ValueError): require_account_region('123456789012','wrong')

    def test_account_mismatch_raises_before_gateway_lookup(self):
        session = Mock()
        session.client.return_value.get_caller_identity.return_value = {'Account':'999999999999'}
        with self.assertRaises(PermissionError):
            inspect('123456789012', REGION, None, 'gateway-id', SETTINGS, session_factory=lambda **kwargs: session)
        session.client.assert_called_once_with('sts')

    def test_unauthorized_endpoint_blocks_any_http(self):
        with self.assertRaises(ValueError):
            request_mcp('https://evil.example/mcp',REGION,'tools/list',{},None,Mock())

    def test_prevent_newline_in_bearer(self):
        with self.assertRaises(ValueError):
            request_mcp(URL,REGION,'tools/list',{},'X\rY',Mock())

    def test_no_positive_token_never_becomes_end_to_end_success(self):
        response=Mock()
        response.status=401
        response.headers={}
        opener=Mock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=None)
        result=probe(URL,REGION,None,False,opener)
        self.assertTrue(result['passed'])
        self.assertFalse(result['live_end_to_end_passed'])
        self.assertEqual(set(result['cases']),{'missing_token','malformed_token'})

    def test_normal_negative_evidence_has_no_tokens(self):
        result=offline()
        self.assertNotIn('authorization', json.dumps(result).lower())
        self.assertNotIn('bearer', json.dumps(result).lower())

    def test_invalid_region_url(self):
        with self.assertRaises(ValueError):
            probe(URL, 'eu-west-1')

    def test_only_two_demo_tools_will_be_called(self):
        self.assertEqual(DEMO, frozenset({'CAMCPDemo___whoami','CAMCPDemo___gateway_status'}))

    def test_empty_token_stdin_fails_closed(self):
        import io
        from unittest.mock import patch
        with patch('sys.stdin',io.StringIO('')):
            rc=main(['--mode','probe','--gateway-url',URL,'--token-stdin'])
        self.assertEqual(rc,2)


if __name__ == '__main__': unittest.main()
