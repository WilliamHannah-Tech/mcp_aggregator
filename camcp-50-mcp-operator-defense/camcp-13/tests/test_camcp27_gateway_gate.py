import io
import json
import unittest
import urllib.error
from unittest.mock import MagicMock
from src.identity.gateway_contract import GatewayIdentitySettings
from scripts.camcp27_gateway_gate import (
    validate_inputs, plan, gateway_endpoint_valid, evaluate_gateway,
    read_all_targets, aws_verify, probe_request, run_probes,
)

T = 'f0aa3da6-f5a5-4e16-a26b-d9116d99a0d0'
A = 'e1a0d080-42c1-46a2-bb1c-023b7eb9d872'
REGION = 'us-east-1'
URL = 'https://sample123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp'

def sample_gateway():
    settings = GatewayIdentitySettings(T, A)
    return {'gatewayId':'sample-1234567890', 'gatewayUrl':URL, 'status':'READY',
            'name':'camcp-dev-entra-gateway', 'protocolType':'MCP',
            'authorizerType':'CUSTOM_JWT', 'authorizerConfiguration':{
            'customJWTAuthorizer':{'discoveryUrl':settings.discovery_url,
                                   'allowedAudience':[A], 'allowedScopes':['MCP.Access']}}}

class Gateway27Tests(unittest.TestCase):
    def setUp(self):
        self.settings = GatewayIdentitySettings(T, A)

    def test_validate_input(self):
        with self.assertRaises(ValueError):
            validate_inputs('123', REGION, T, A)
        with self.assertRaises(ValueError):
            validate_inputs('123456789012', 'not-a-region', T, A)

    def test_plan_is_not_automatic_deployment(self):
        result = plan('123456789012', REGION, self.settings)
        self.assertEqual(result['mode'], 'OFFLINE_PLAN')
        self.assertEqual(result['commands']['deploy'][-2:], ['--require-approval','broadening'])
        self.assertIn('target=gateway-auth', result['commands']['synth'])

    def test_endpoint_strict(self):
        self.assertTrue(gateway_endpoint_valid(URL, REGION))
        for url in ['http://sample123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp',
                    'https://sample123.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp',
                    'https://sample123.gateway.bedrock-agentcore.us-east-1.amazonaws.com.evil.com/mcp',
                    'https://sample123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp?token=secret',
                    'https://sample123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/other']:
            self.assertFalse(gateway_endpoint_valid(url, REGION), url)

    def test_clean_gateway_passes(self):
        result = evaluate_gateway(sample_gateway(), [], self.settings, REGION)
        self.assertTrue(result['passed'])
        self.assertEqual(result['target_count'],0)

    def test_target_is_a_blocker(self):
        result = evaluate_gateway(sample_gateway(), [{'targetId':'bad'}],self.settings,REGION)
        self.assertFalse(result['passed'])
        self.assertFalse(result['checks']['no_gateway_targets'])

    def test_bad_authorizer_is_a_blocker(self):
        gateway = sample_gateway()
        gateway['authorizerConfiguration']['customJWTAuthorizer']['allowedAudience'] = ['wrong']
        self.assertFalse(evaluate_gateway(gateway, [], self.settings, REGION)['passed'])

    def test_interceptor_unexpected_is_a_blocker(self):
        gateway = sample_gateway()
        gateway['interceptorConfigurations']=[{'foo':'bar'}]
        self.assertFalse(evaluate_gateway(gateway, [], self.settings, REGION)['passed'])

    def test_pagination(self):
        client=MagicMock()
        client.list_gateway_targets.side_effect=[{'items':[{'targetId':'a'}], 'nextToken':'next'}, {'items':[{'targetId':'b'}]}]
        self.assertEqual(len(read_all_targets(client,'sample-1234567890')),2)

    def test_sts_mismatch_refused_before_gateway_read(self):
        sess=MagicMock()
        sess.client.return_value.get_caller_identity.return_value={'Account':'999999999999'}
        with self.assertRaises(RuntimeError):
            aws_verify('123456789012',REGION,'dev','sample-1234567890',self.settings,lambda **kw:sess)
        sess.client.assert_called_once_with('sts')

    def test_control_plane_live_mock(self):
        sess=MagicMock()
        sts=MagicMock()
        sts.get_caller_identity.return_value={'Account':'123456789012'}
        api=MagicMock()
        api.get_gateway.return_value=sample_gateway()
        api.list_gateway_targets.return_value={'items':[]}
        sess.client.side_effect=lambda name: sts if name=='sts' else api
        report=aws_verify('123456789012',REGION,'dev','sample-1234567890',self.settings,lambda **kw:sess)
        self.assertTrue(report['passed'])
        self.assertEqual(report['mode'],'READ_ONLY_AWS_VERIFICATION')

    def test_no_token_401(self):
        response=urllib.error.HTTPError(URL,401,'unauthorized',{'WWW-Authenticate':'Bearer token=secret'},io.BytesIO(b'secret'))
        opener=MagicMock();opener.open.side_effect=response
        result=probe_request(URL,REGION,None,opener)
        self.assertTrue(result['passed'])
        self.assertNotIn('secret',json.dumps(result))

    def test_wrong_token_fails_on_200(self):
        response=MagicMock()
        response.__enter__.return_value=response
        response.status=200
        response.headers={'WWW-Authenticate':''}
        opener=MagicMock();opener.open.return_value=response
        result=probe_request(URL,REGION,'invalid.camcp27.not-a-jwt',opener)
        self.assertFalse(result['passed'])
        self.assertNotIn('invalid.camcp27.not-a-jwt',json.dumps(result))

    def test_two_negative_probes(self):
        opener=MagicMock()
        opener.open.side_effect=[urllib.error.HTTPError(URL,401,'bad',{},None),urllib.error.HTTPError(URL,401,'bad',{},None)]
        r=run_probes(URL,REGION,opener)
        self.assertTrue(r['passed'])
        self.assertEqual(opener.open.call_count,2)

if __name__=='__main__':
    unittest.main()
