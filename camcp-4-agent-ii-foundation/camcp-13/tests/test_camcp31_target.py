"""CAMCP-31: offline checks for explicitly gated Lambda GatewayTarget."""
import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from src.gateway.target_contract import (
    assert_safe_attachment, demo_gateway_target_properties,
)
from scripts.camcp31_target_gate import validate_targets

BASE = Path(__file__).resolve().parents[1]


class CAMCP31Tests(unittest.TestCase):
    ARN = 'arn:aws:lambda:us-east-1:123456789012:function:camcp-dev-gateway-demo'

    def test_requires_all_gates(self):
        self.assertTrue(assert_safe_attachment(True, True, 'CAMCP-31-REVIEWED'))

    def test_blocks_no_interceptor(self):
        with self.assertRaises(ValueError):
            assert_safe_attachment(False, True, 'CAMCP-31-REVIEWED')

    def test_blocks_no_freshness(self):
        with self.assertRaises(ValueError):
            assert_safe_attachment(True, False, 'CAMCP-31-REVIEWED')

    def test_blocks_no_approval(self):
        with self.assertRaises(ValueError):
            assert_safe_attachment(True, True, 'approved')

    def test_exact_two_tools(self):
        props=demo_gateway_target_properties('my-gateway-test0123456789',self.ARN)
        tools=props['TargetConfiguration']['Mcp']['Lambda']['ToolSchema']['InlinePayload']
        self.assertEqual({t['Name'] for t in tools},{'whoami','gateway_status'})
        self.assertEqual({t['InputSchema']['Type'] for t in tools},{'object'})
        self.assertTrue(all(not t['InputSchema']['Properties'] for t in tools))

    def test_no_outbound_credential_configuration(self):
        props=demo_gateway_target_properties('my-gateway-test0123456789',self.ARN)
        self.assertNotIn('CredentialProviderConfigurations',props)
        self.assertNotIn('MetadataConfiguration',props)
        self.assertNotIn('Http',props['TargetConfiguration'])

    def test_reject_wrong_lambda(self):
        with self.assertRaises(ValueError):
            demo_gateway_target_properties('gw','arn:aws:lambda:us-east-1:123456789012:function:other')

    def test_reject_gateway_id_absent(self):
        with self.assertRaises(ValueError):
            demo_gateway_target_properties('',self.ARN)

    def test_read_only_verification_expected_one(self):
        self.assertTrue(validate_targets([{'name':'CAMCPDemo','status':'READY'}]))

    def test_read_only_verification_reject_many(self):
        with self.assertRaises(ValueError):
            validate_targets([{'name':'CAMCPDemo','status':'READY'},{'name':'other','status':'READY'}])

    def test_read_only_verification_reject_unready(self):
        with self.assertRaises(ValueError):
            validate_targets([{'name':'CAMCPDemo','status':'CREATING'}])

    def test_existing_interceptor_still_denies_tool_calls(self):
        # The request interceptor must stay discovery-only in CAMCP-31.
        from src.gateway.identity_interceptor import inspect_request
        event={'interceptorInputVersion':'1.0','mcp':{'gatewayRequest':{'httpMethod':'POST','path':'/mcp',
            'headers':{'Authorization':'Bearer fake'},'body':{'jsonrpc':'2.0','id':1,
            'method':'tools/call','params':{'name':'CAMCPDemo___whoami','arguments':{}}}}}}
        result=inspect_request(event, Mock())
        self.assertEqual(result['mcp']['transformedGatewayResponse']['statusCode'],403)

    def test_cdk_still_defaults_target_disabled(self):
        source=(BASE/'infrastructure/app.py').read_text()
        self.assertIn('attach_demo_target',source)
        self.assertIn('confirm_target_attachment',source)
        self.assertIn('if not interceptor_enabled or not freshness',source)

    def test_security_doc_requires_bypass_test(self):
        text=(BASE/'docs/CAMCP-31.md').read_text()
        self.assertIn('direct invocation denied',text)
        self.assertIn('tools/call',text)

if __name__=='__main__': unittest.main()
