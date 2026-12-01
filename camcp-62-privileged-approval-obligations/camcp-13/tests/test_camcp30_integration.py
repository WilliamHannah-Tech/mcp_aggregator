import unittest
from unittest.mock import Mock
from src.identity.live_adapters import (MicrosoftGraphCredential, LiveGraphAssignments, StrongDynamoRevocationReader)
from src.identity.entitlement_freshness import FreshnessGate
from src.gateway.identity_interceptor import inspect_request
from src.identity.verified_principal import VerifiedPrincipal

T='11111111-1111-4111-8111-111111111111'
U='22222222-2222-4222-8222-222222222222'
C='33333333-3333-4333-8333-333333333333'
R='44444444-4444-4444-8444-444444444444'
SP='55555555-5555-4555-8555-555555555555'


def principal():
    return VerifiedPrincipal(T,U,C,'test',frozenset({'MCP_Developer'}),
                             frozenset({'MCP.Access'}),'iss','aud',9999999999)


def request(method='tools/list'):
    return {'interceptorInputVersion':'1.0','mcp':{'gatewayRequest':{
        'path':'/mcp','httpMethod':'POST','headers':{'Authorization':'Bearer synthetic'},
        'body':{'jsonrpc':'2.0','id':1,'method':method}}}}


def outcome(response):
    return 'DENY' if 'transformedGatewayResponse' in response['mcp'] else 'ALLOW'


class Camcp30Tests(unittest.TestCase):
    def setUp(self):
        self.signed=principal()
        self.verify=Mock()
        self.verify.authenticate.return_value=self.signed
        self.clock=[0]
        self.roles=Mock(return_value=frozenset({'MCP_Developer'}))
        self.revoked=Mock(return_value=False)
        self.gate=FreshnessGate(assignment_reader=self.roles,revocation_reader=self.revoked,
                                ttl_seconds=30, clock=lambda:self.clock[0])

    def allow(self,method='tools/list'):
        return outcome(inspect_request(request(method),self.verify,self.gate))

    def test_allows_verified_current_role_discovery(self):
        self.assertEqual(self.allow(),'ALLOW')
    def test_tools_call_still_denied(self):
        self.assertEqual(self.allow('tools/call'),'DENY')
    def test_emergency_deny_even_on_cached_role(self):
        self.assertEqual(self.allow(),'ALLOW')
        self.revoked.return_value=True
        self.assertEqual(self.allow(),'DENY')
    def test_dynamo_outage_fails_closed(self):
        self.revoked.side_effect=RuntimeError('throttle')
        self.assertEqual(self.allow(),'DENY')
    def test_graph_outage_fails_closed(self):
        self.roles.side_effect=RuntimeError('graph down')
        self.assertEqual(self.allow(),'DENY')
    def test_role_removed_with_valid_old_token(self):
        self.assertEqual(self.allow(),'ALLOW')
        self.roles.return_value=frozenset()
        self.assertEqual(self.allow(),'DENY')
    def test_ping_cache_but_emergency_checked(self):
        self.assertEqual(self.allow('ping'),'ALLOW')
        self.roles.return_value=frozenset()
        self.assertEqual(self.allow('ping'),'ALLOW')
        self.revoked.return_value=True
        self.assertEqual(self.allow('ping'),'DENY')
    def test_roles_cannot_expand_from_graph_only(self):
        self.roles.return_value=frozenset({'MCP_Admin'})
        self.assertEqual(self.allow(),'DENY')
    def test_non_boolean_revocation_fails_closed(self):
        self.revoked.return_value=None
        self.assertEqual(self.allow(),'DENY')
    def test_get_item_strong_consistency(self):
        table=Mock()
        table.get_item.return_value={'Item':{'revoked':True}}
        reader=StrongDynamoRevocationReader(tenant_id=T,table=table)
        self.assertTrue(reader(T,U))
        table.get_item.assert_called_once_with(Key={'pk':'TENANT#'+T,'sk':'USER#'+U},ConsistentRead=True)
    def test_missing_revocation_record_is_clear(self):
        table=Mock();table.get_item.return_value={}
        self.assertFalse(StrongDynamoRevocationReader(tenant_id=T,table=table)(T,U))
    def test_bad_revocation_record_denied(self):
        table=Mock();table.get_item.return_value={'Item':{'revoked':'false'}}
        with self.assertRaises(Exception):
            StrongDynamoRevocationReader(tenant_id=T,table=table)(T,U)
    def test_wrong_tenant_never_reads_dynamo(self):
        table=Mock()
        with self.assertRaises(Exception):
            StrongDynamoRevocationReader(tenant_id=T,table=table)(U,U)
        table.get_item.assert_not_called()
    def test_graph_live_mapping(self):
        token=Mock();token.token.return_value='secret'
        def graph_fetch(url,headers=None,form=None):
            self.assertTrue(url.startswith('https://graph.microsoft.com/v1.0/users/'))
            return {'value':[{'resourceId':SP,'appRoleId':R}]}
        g=LiveGraphAssignments(tenant_id=T,resource_sp_id=SP,
               role_ids={'MCP_Developer':R},credential=token,http=graph_fetch)
        self.assertEqual(g(T,U),frozenset({'MCP_Developer'}))
    def test_graph_nextlink_origin_attack_denied(self):
        token=Mock();token.token.return_value='secret'
        g=LiveGraphAssignments(tenant_id=T,resource_sp_id=SP,
               role_ids={'MCP_Developer':R},credential=token,
               http=lambda *a,**kw:{'value':[], '@odata.nextLink':'https://attacker.example/v1.0/users/else'})
        with self.assertRaises(Exception):g(T,U)
    def test_secret_not_held_in_code(self):
        secret=Mock()
        secret.get_secret_value.return_value={'SecretString':'{"client_id":"'+C+'","client_secret":"supersecret12345678"}'}
        def http(url,form=None,headers=None):
            self.assertTrue(url.startswith('https://login.microsoftonline.com/'+T))
            self.assertEqual(form['scope'],'https://graph.microsoft.com/.default')
            return {'access_token':'SENSITIVE_TEST_TOKEN','expires_in':3600}
        cred=MicrosoftGraphCredential(tenant_id=T,
             secret_arn='arn:aws:secretsmanager:us-east-1:123456789012:secret:test',
             secrets_client=secret,http=http,clock=lambda:100)
        self.assertEqual(cred.token(),'SENSITIVE_TEST_TOKEN')
        self.assertEqual(cred.token(),'SENSITIVE_TEST_TOKEN')
        secret.get_secret_value.assert_called_once()
    def test_bad_graph_token_rejected(self):
        secret=Mock();secret.get_secret_value.return_value={'SecretString':'{"client_id":"'+C+'","client_secret":"supersecret12345678"}'}
        cred=MicrosoftGraphCredential(tenant_id=T,secret_arn='arn:aws:secretsmanager:us-east-1:123456789012:secret:test',secrets_client=secret,http=lambda *a,**k:{'access_token':'','expires_in':3600})
        with self.assertRaises(Exception):cred.token()
    def test_no_entitlement_claim_propagation(self):
        s=str(inspect_request(request(),self.verify,self.gate))
        self.assertNotIn(U,s)
        self.assertNotIn('synthetic',s)
        self.assertNotIn('Authorization',s)
    def test_cdk_never_attaches_target(self):
        from pathlib import Path
        root=Path(__file__).resolve().parents[1]
        s=(root/'infrastructure/stacks/gateway_auth.py').read_text()
        self.assertNotIn('CfnGatewayTarget(',s)
        self.assertIn('dynamodb:GetItem',s)
        self.assertIn('secretsmanager:GetSecretValue',s)
    def test_cdk_table_no_ttl(self):
        from pathlib import Path
        s=(Path(__file__).resolve().parents[1]/'infrastructure/stacks/revocation.py').read_text()
        self.assertIn('point_in_time_recovery=True',s)
        self.assertNotIn('time_to_live_attribute',s)

if __name__=='__main__':unittest.main()
