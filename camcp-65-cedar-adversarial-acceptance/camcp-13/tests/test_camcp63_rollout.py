"""CAMCP-63 offline rollout contract tests; never modifies AWS."""
import unittest
from pydantic import ValidationError
from src.agent_ii.cedar_enforce_rollout import *

G='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/camcpdev'
E='arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/camcpenforce-0123456789'
H='a'*64

def fixture():
    i=RolloutIntent(gateway_id='camcpdev',engine_arn=E,policy_digest=H)
    g=GatewaySnapshot(gateway_arn=G,gateway_id='camcpdev',name='camcpdev',role_arn='arn:aws:iam::123456789012:role/CAMCPGateway',authorizer_type='CUSTOM_JWT',protocol_type='MCP',status='READY',policy_engine_arn=E,policy_mode='LOG_ONLY',snapshot_revision='gateway-revision-00001',observed_epoch=1000)
    e=RolloutEvidence(ticket_ref='SEC-123456',policy_digest=H,catalog_digest='b'*64,schema_validation_ref='aws-schema-evidence-0001',semantic_validation_ref='aws-semantic-evidence-0001',log_only_allow_ref='canary-allow-evidence-0001',log_only_deny_ref='canary-deny-evidence-0001',reviewer_ref='reviewer-evidence-0001',signature_ref='signed-evidence-0001',rollback_ref='rollback-record-0001',direct_bypass_deny_ref='direct-bypass-evidence-0001',gateway_update_iam_review_ref='update-iam-evidence-0001',execution_role_policy_access_ref='engine-iam-evidence-0001',schema_finding_count=0,semantic_finding_count=0,canary_allow_cases=2,canary_deny_cases=2,engine_policies_active=True,rollout_environment='DEV',approved_epoch=900,expires_epoch=1300)
    return i,g,e

class TestCAMCP63(unittest.TestCase):
    def test_preview(self):
        p=compile_enforce_plan(*fixture(),now_epoch=1000)
        self.assertEqual(p.state,'REVIEW_ONLY');self.assertEqual(p.aws_update_request['policyEngineConfiguration']['mode'],'ENFORCE')
        self.assertEqual(p.rollback_request['policyEngineConfiguration']['mode'],'LOG_ONLY')
        self.assertTrue(validate_sdk_shape(p.aws_update_request))
        self.assertTrue(validate_sdk_shape(p.rollback_request))
        self.assertFalse(p.execution_permitted or p.actual_gateway_updated or p.actual_enforce_verified)
    def test_deterministic(self):
        self.assertEqual(compile_enforce_plan(*fixture(),now_epoch=1000).plan_sha256,compile_enforce_plan(*fixture(),now_epoch=1000).plan_sha256)
    def test_all_outputs_no_secret(self):
        p=compile_enforce_plan(*fixture(),now_epoch=1000)
        data=p.model_dump_json().lower()
        for k in ('accesstoken','authorizationdata','clientsecret','bearer ','principal_id','github_token'):
            self.assertNotIn(k,data)
    def test_preserve_role_and_authorizer(self):
        p=compile_enforce_plan(*fixture(),now_epoch=1000)
        self.assertEqual(p.aws_update_request['roleArn'],fixture()[1].role_arn)
        self.assertEqual(p.aws_update_request['authorizerType'],'CUSTOM_JWT')
    def test_reject_conditions(self):
        mutations=[
            (0,{'gateway_id':'wronggw'}),(0,{'engine_arn':E.replace('0123456789','0123456788')}),(0,{'policy_digest':'c'*64}),
            (1,{'status':'FAILED'}),(1,{'policy_mode':'ENFORCE'}),(1,{'policy_mode':None}),(1,{'policy_engine_arn':None}),(1,{'policy_engine_arn':E.replace('0123456789','0123456788')}),
            (1,{'observed_epoch':960}),(1,{'observed_epoch':1010}),(1,{'gateway_id':'wronggw'}),(1,{'gateway_arn':G.replace('123456789012','123456789011')}),
            (1,{'role_arn':'arn:aws:iam::123456789011:role/CAMCPGateway'}),(1,{'authorizer_type':'NONE'}),
            (2,{'policy_digest':'c'*64}),(2,{'catalog_digest':'bad'}),(2,{'schema_finding_count':1}),(2,{'semantic_finding_count':2}),
            (2,{'engine_policies_active':False}),(2,{'expires_epoch':1000}),(2,{'approved_epoch':1001}),
            (2,{'log_only_allow_ref':'x'}),(2,{'rollback_ref':''}),(2,{'signature_ref':'bad*signature'}),
        ]
        for idx,changes in mutations:
            with self.subTest(idx=idx,changes=changes):
                a=list(fixture()); a[idx]=a[idx].model_copy(update=changes)
                with self.assertRaises((RolloutDenied,ValidationError)): compile_enforce_plan(*a,now_epoch=1000)
    def test_model_copy_extra_fields(self):
        for idx in range(3):
            a=list(fixture());a[idx]=a[idx].model_copy(update={'approved_by_llm':True})
            with self.subTest(idx=idx),self.assertRaises(RolloutDenied):compile_enforce_plan(*a,now_epoch=1000)
    def test_missing_live_snapshot(self):
        a=list(fixture());a[1]=None
        with self.assertRaises(RolloutDenied):compile_enforce_plan(*a,now_epoch=1000)
    def test_wrong_types(self):
        a=list(fixture())
        for x in (True,0,'1000',None):
            with self.subTest(now=x),self.assertRaises(RolloutDenied):compile_enforce_plan(*a,now_epoch=x)
    def test_no_update_client_path(self):
        import inspect
        from src.agent_ii import cedar_enforce_rollout as mod
        code=inspect.getsource(mod)
        self.assertNotIn('client.update_gateway(',code)
        self.assertNotIn('client.create_policy_engine(',code)
    def test_bad_sdk_request(self):
        self.assertFalse(validate_sdk_shape({'gatewayIdentifier':'abc'}))
    def test_stale_rollout(self):
        with self.assertRaises(RolloutDenied):compile_enforce_plan(*fixture(),now_epoch=1300)
    def test_engine_region_or_account(self):
        for old,new in [('us-east-1','us-west-2'),('123456789012','123456789011')]:
            i,g,e=fixture();i=i.model_copy(update={'engine_arn':E.replace(old,new)})
            with self.subTest(new=new),self.assertRaises(RolloutDenied):compile_enforce_plan(i,g,e,now_epoch=1000)

if __name__=='__main__': unittest.main()
