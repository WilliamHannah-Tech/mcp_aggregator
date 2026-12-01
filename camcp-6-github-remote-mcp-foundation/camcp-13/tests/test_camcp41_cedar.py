import unittest
from pathlib import Path
from src.agent_ii.cedar_compiler import (compile_demo_readonly,guard_policy_configuration,
                                       cfn_policy_properties,CedarContractError,DEMO_ACTIONS)
from scripts.camcp41_cedar import report

ROOT=Path(__file__).resolve().parents[1]
ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/gw-test_123'

class CedarTests(unittest.TestCase):
    def plan(self):return compile_demo_readonly(ARN)
    def test_explicit_two(self):
        p=self.plan();self.assertEqual(p.actions,DEMO_ACTIONS)
        self.assertIn('CAMCPDemo___whoami',p.statement)
        self.assertIn('CAMCPDemo___gateway_status',p.statement)
    def test_principal_type(self):self.assertIn('principal is AgentCore::OAuthUser',self.plan().statement)
    def test_specific_gateway(self):self.assertIn(f'AgentCore::Gateway::"{ARN}"',self.plan().statement)
    def test_no_external_actions(self):self.assertNotIn('EXTERNAL_FM',self.plan().statement)
    def test_digest_deterministic(self):self.assertEqual(self.plan().sha256,self.plan().sha256)
    def test_reject_wrong_service(self):
        with self.assertRaises(CedarContractError):compile_demo_readonly(ARN.replace('bedrock-agentcore','lambda'))
    def test_reject_wildcard(self):
        with self.assertRaises(CedarContractError):compile_demo_readonly(ARN.replace('gw-test_123','*'))
    def test_reject_injection(self):
        with self.assertRaises(CedarContractError):compile_demo_readonly(ARN+'" ); permit(principal, action, resource);')
    def test_reject_wrong_region(self):
        with self.assertRaises(CedarContractError):compile_demo_readonly(ARN.replace('us-east-1','US_EAST'))
    def test_reject_missing(self):
        with self.assertRaises(CedarContractError):compile_demo_readonly('')
    def test_log_only_gate(self):
        self.assertEqual(guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=True,mode='LOG_ONLY'),'LOG_ONLY')
    def test_missing_interceptor(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=False,freshness=True,tool_policy=True,mode='LOG_ONLY')
    def test_missing_freshness(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=True,freshness=False,tool_policy=True,mode='LOG_ONLY')
    def test_missing_tool_policy(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=False,mode='LOG_ONLY')
    def test_missing_target(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=False,interceptor=True,freshness=True,tool_policy=True,mode='LOG_ONLY')
    def test_bad_mode(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=True,mode='DISABLED')
    def test_enforce_requires_approval(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=True,mode='ENFORCE')
    def test_enforce_requires_canary(self):
        with self.assertRaises(CedarContractError):guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=True,mode='ENFORCE',confirmation='CAMCP-41-ENFORCE-REVIEWED')
    def test_enforce_with_review_ref(self):
        self.assertEqual(guard_policy_configuration(attach_target=True,interceptor=True,freshness=True,tool_policy=True,mode='ENFORCE',confirmation='CAMCP-41-ENFORCE-REVIEWED',canary_evidence='reviewed:CAMCP-41-CANARY-123'),'ENFORCE')
    def test_cfn_definition_shape(self):
        obj=cfn_policy_properties('test-engine-id',self.plan().statement)
        self.assertEqual(obj['ValidationMode'],'FAIL_ON_ANY_FINDINGS')
        self.assertEqual(obj['EnforcementMode'],'ACTIVE')
        self.assertEqual(obj['Definition']['Cedar']['Statement'],self.plan().statement)
    def test_readonly_report(self):
        r=report(ARN);self.assertFalse(r['aws_deployed']);self.assertFalse(r['engine_enforcing'])
        self.assertEqual(r['engine_mode'],'LOG_ONLY')
    def test_cdk_optional_flags(self):
        s=(ROOT/'infrastructure/app.py').read_text()
        self.assertIn('enable_cedar_policy',s)
        self.assertIn('confirm_cedar_enforce',s)
    def test_aws_resources_declared(self):
        s=(ROOT/'infrastructure/stacks/gateway_auth.py').read_text()
        self.assertIn('AWS::BedrockAgentCore::PolicyEngine',s)
        self.assertIn('AWS::BedrockAgentCore::Policy',s)
        self.assertIn('PartiallyAuthorizeActions',s)
    def test_gateway_has_policy_config(self):
        self.assertIn('policy_engine_configuration=policy_engine_config',(ROOT/'infrastructure/stacks/gateway_auth.py').read_text())
    def test_no_iam_wildcards(self):
        s=(ROOT/'infrastructure/stacks/gateway_auth.py').read_text()
        self.assertNotIn("gateway/*'",s)
    def test_no_fake_live_success(self):self.assertFalse(report(ARN)['live_schema_validation'])

if __name__=='__main__':unittest.main()
