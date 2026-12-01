"""CAMCP-32 offline authorization, least privilege and audit regression."""
import unittest
from pathlib import Path
from unittest.mock import Mock
from src.gateway.tool_authorization import require_demo_tool_permission, ToolDenied
from src.gateway.identity_interceptor import inspect_request
from src.identity.entitlement_freshness import FreshnessGate
from src.identity.verified_principal import VerifiedPrincipal

ROOT = Path(__file__).resolve().parents[1]
T='11111111-1111-4111-8111-111111111111'
U='22222222-2222-4222-8222-222222222222'
C='33333333-3333-4333-8333-333333333333'

def event(method='tools/call', name='CAMCPDemo___whoami', arguments=None, token='synthetic'):
    return {'interceptorInputVersion': '1.0', 'mcp': {'gatewayRequest': {
        'path': '/mcp', 'httpMethod': 'POST',
        'headers': {'Authorization': 'Bearer ' + token},
        'body': {'jsonrpc':'2.0','id':42,'method':method,'params':
                 {'name':name,'arguments':{} if arguments is None else arguments}}
    }}}

def deny(reply):
    return reply['mcp'].get('transformedGatewayResponse', {}).get('statusCode') == 403

class Camcp32Tests(unittest.TestCase):
    def setUp(self):
        self.principal=VerifiedPrincipal(T,U,C,'sub',frozenset({'MCP_Reader'}),
               frozenset({'MCP.Access'}),'issuer','aud',9999999999)
        self.verifier=Mock()
        self.verifier.authenticate.return_value=self.principal
        self.assignment=Mock(return_value=frozenset({'MCP_Reader'}))
        self.revocation=Mock(return_value=False)
        self.fresh=FreshnessGate(assignment_reader=self.assignment,
             revocation_reader=self.revocation, ttl_seconds=30)
    def run_request(self, request=None, enabled=True, freshness=True):
        return inspect_request(request or event(),self.verifier,
               self.fresh if freshness else None,tool_policy_enabled=enabled)
    def test_reader_can_call_exact_whoami(self):
        self.assertFalse(deny(self.run_request()))
    def test_reader_can_call_status(self):
        self.assertFalse(deny(self.run_request(event(name='CAMCPDemo___gateway_status'))))
    def test_developer_and_admin_can_call_safe_tool(self):
        for role in ('MCP_Developer','MCP_Admin'):
            with self.subTest(role=role):
                self.principal=VerifiedPrincipal(T,U,C,'sub',frozenset({role}),
                    frozenset({'MCP.Access'}),'iss','aud',9999999999)
                self.verifier.authenticate.return_value=self.principal
                self.assignment.return_value=frozenset({role})
                self.assertFalse(deny(self.run_request()))
                self.fresh.invalidate(T,U)
    def test_missing_freshness_denies_even_when_enabled(self):
        self.assertTrue(deny(self.run_request(freshness=False)))
    def test_disabled_policy_preserves_camcp31_deny(self):
        self.assertTrue(deny(self.run_request(enabled=False)))
    def test_unexpected_tool_denied(self):
        self.assertTrue(deny(self.run_request(event(name='Other___whoami'))))
    def test_similar_prefix_denied(self):
        self.assertTrue(deny(self.run_request(event(name='CAMCPDemo__whoami'))))
    def test_write_operation_denied(self):
        self.assertTrue(deny(self.run_request(event(name='CAMCPDemo___delete_repo'))))
    def test_extra_arguments_denied(self):
        self.assertTrue(deny(self.run_request(event(arguments={'repo':'private'}))))
    def test_wrong_argument_type_denied(self):
        self.assertTrue(deny(self.run_request(event(arguments=[]))))
    def test_extra_params_denied(self):
        e=event();e['mcp']['gatewayRequest']['body']['params']['_meta']={'user':'admin'}
        self.assertTrue(deny(self.run_request(e)))
    def test_missing_name_denied(self):
        e=event();del e['mcp']['gatewayRequest']['body']['params']['name']
        self.assertTrue(deny(self.run_request(e)))
    def test_wrong_method_denied(self):
        self.assertTrue(deny(self.run_request(event(method='resources/read'))))
    def test_unknown_role_denied(self):
        with self.assertRaises(ToolDenied):
            require_demo_tool_permission('tools/call',{'name':'CAMCPDemo___whoami','arguments':{}}, {'MCP_SuperAdmin'})
    def test_empty_roles_denied(self):
        self.assignment.return_value=frozenset()
        self.assertTrue(deny(self.run_request()))
    def test_removed_role_denied_with_stale_signed_token(self):
        self.assignment.return_value=frozenset({'MCP_Admin'})
        self.assertTrue(deny(self.run_request()))
    def test_emergency_revocation_denied(self):
        self.revocation.return_value=True
        self.assertTrue(deny(self.run_request()))
    def test_graph_outage_denied(self):
        self.assignment.side_effect=TimeoutError('graph')
        self.assertTrue(deny(self.run_request()))
    def test_dynamo_outage_denied(self):
        self.revocation.side_effect=TimeoutError('dynamodb')
        self.assertTrue(deny(self.run_request()))
    def test_verifier_failure_denied(self):
        self.verifier.authenticate.side_effect=ValueError('unapproved azp')
        self.assertTrue(deny(self.run_request()))
    def test_no_bearer_propagation(self):
        reply=self.run_request(event(token='secret-value'))
        self.assertFalse(deny(reply))
        self.assertNotIn('secret-value',str(reply))
        self.assertNotIn('Authorization',str(reply))
    def test_each_allowed_call_forces_fresh_assignment(self):
        self.assertFalse(deny(self.run_request()))
        self.assertFalse(deny(self.run_request()))
        self.assertEqual(self.assignment.call_count,2)
        self.assertEqual(self.revocation.call_count,2)
    def test_policy_only_allows_two(self):
        from src.gateway.tool_authorization import TOOLS
        self.assertEqual(TOOLS,{'CAMCPDemo___whoami','CAMCPDemo___gateway_status'})
    def test_no_token_log(self):
        s=(ROOT/'lambdas/gateway_interceptor/handler.py').read_text()
        self.assertNotIn('print(event)',s)
        self.assertNotIn('print(bearer)',s)
        self.assertIn('aws_request_id',s)
    def test_cdk_optin_and_review(self):
        s=(ROOT/'infrastructure/app.py').read_text()
        self.assertIn('confirm_tool_policy',s)
        self.assertIn('enable_tool_policy',s)
    def test_default_denies_without_policy_flag(self):
        self.assertTrue(deny(inspect_request(event(),self.verifier,self.fresh)))

if __name__=='__main__': unittest.main()
