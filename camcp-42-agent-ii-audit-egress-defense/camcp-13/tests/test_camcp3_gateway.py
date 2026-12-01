import json, unittest
from pathlib import Path
from src.gateway.demo_tools import handle, clean_request
from src.gateway.request_policy import inspect_mcp_request, deny_interceptor_response

class GatewayDemoTests(unittest.TestCase):
    def test_healthy(self): self.assertEqual(handle({'toolName':'gateway_status'})['status'],'healthy')
    def test_identity_not_faked(self): self.assertEqual(handle({'toolName':'whoami'})['identity_status'],'not_forwarded')
    def test_reject_arguments(self):
        with self.assertRaises(ValueError): handle({'toolName':'whoami','arguments':{'user':'admin'}})
    def test_unknown_tool(self):
        with self.assertRaises(ValueError): handle({'toolName':'delete_repo'})
    def test_invalid_type(self):
        with self.assertRaises(ValueError): handle('x')
    def test_known_method_fail_closed(self):
        event={'mcp':{'gatewayRequest':{'body':{'jsonrpc':'2.0','id':7,'method':'tools/call','params':{'name':'whoami'}}}}}
        self.assertFalse(inspect_mcp_request(event).permitted)
        resp=deny_interceptor_response(event)
        self.assertEqual(resp['mcp']['transformedGatewayResponse']['statusCode'],403)
        self.assertEqual(resp['mcp']['transformedGatewayResponse']['body']['id'],7)
    def test_list_not_open(self):
        self.assertFalse(inspect_mcp_request({'mcp':{'gatewayRequest':{'body':{'jsonrpc':'2.0','method':'tools/list'}}}}).permitted)
    def test_missing_request(self): self.assertFalse(inspect_mcp_request({}).permitted)
    def test_bad_tool(self):
        self.assertEqual(inspect_mcp_request({'mcp':{'gatewayRequest':{'body':{'jsonrpc':'2.0','method':'tools/call','params':{'name':'github_delete'}}}}}).reason,'unapproved_tool')
    def test_schema(self):
        schema=json.loads((Path(__file__).parents[1]/'config/gateway/demo-tool-schema.json').read_text())
        self.assertEqual({s['name'] for s in schema},{'whoami','gateway_status'})
    def test_no_gateway_target_in_stack(self):
        stack=(Path(__file__).parents[1]/'infrastructure/stacks/gateway_demo.py').read_text()
        self.assertNotIn('CfnGatewayTarget(',stack)
        self.assertNotIn('GatewayTarget(',stack)
    def test_no_iam_sensitive_access(self):
        stack=(Path(__file__).parents[1]/'infrastructure/stacks/gateway_demo.py').read_text()
        for forbidden in ('secretsmanager:', 'dynamodb:PutItem', 'iam:PassRole', 'bedrock:InvokeModel'):
            self.assertNotIn(forbidden, stack)
