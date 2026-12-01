"""CAMCP-79 structural security tests: zero live tools/models/cloud calls."""
import hashlib
import json
import unittest
from pydantic import ValidationError
from src.orchestration.tool_security import (ProposedToolCall,TrustedToolSpec,ToolDenied,
    ToolReview,review_tool_call,canonical_arguments,lambda_handler)
from tests.test_camcp9_routing import route, Source, NOW
from tests.test_camcp75_graph_contract import plan, PlanSource, step, tool

ARGS='{"path":"docs/readme.md","ref":"main"}'
DIG=hashlib.sha256(ARGS.encode()).hexdigest()

def proposal(**changes):
    d=dict(operation_ref='Operation_123',step_id='Step_123',target='GitHubRemote',tool='get_file_contents',arguments_json=ARGS)
    d.update(changes)
    return ProposedToolCall(**d)

def spec(**changes):
    d=dict(operation_ref='Operation_123',step_id='Step_123',target='GitHubRemote',tool='get_file_contents',
        schema_id='github_read_v1',allowed_keys=('path','ref'),required_keys=('path','ref'),max_arguments_bytes=4096,
        expected_args_sha256=DIG,repository_id='Repo_123',repository_ref='Main_123',
        owner_subject='user_123',tenant_id='tenant_123',permission_revision=2,observed_epoch=NOW,
        current_cedar_enforce=True,current_cedar_permit=True,current_entitlements=True,
        user_consent_current=True,target_current=True,exact_catalog_entry=True,tool_readonly=True,
        revoked=False,outbound_binding_verified=True,dependencies_healthy=True)
    d.update(changes)
    return TrustedToolSpec(**d)

class ToolSource:
    def __init__(self,s=None):self.s=spec() if s is None else s;self.calls=0
    def current_tool(self,op,step):self.calls+=1;return self.s

def pplan(**changes):
    d=dict(root_args_sha256=DIG,steps=(step(args_sha256=DIG),),permitted_tools=(tool(args_sha256=DIG),))
    d.update(changes)
    return plan(**d)

class Routes:
    def __init__(self,r=None):self.r=route(tool_args_sha256=DIG) if r is None else r;self.calls=0
    def current_route(self,op):self.calls+=1;return self.r

def check(*,q=None,s=None,r=None,pl=None,t=None,rs=None,ps=None):
    return review_tool_call(q if q is not None else proposal(),
        rs if rs is not None else Routes(r),ps if ps is not None else PlanSource(pl if pl is not None else pplan()),
        t if t is not None else ToolSource(s),now_epoch=NOW)

class TestToolSecurity(unittest.TestCase):
    def test_approved_structural_review(self):
        v=check();self.assertEqual(v.tool_call_sha256,DIG);self.assertEqual(v.schema_id,'github_read_v1')
    def test_no_execution_claim(self):
        v=check();self.assertFalse(v.execution_permitted or v.mcp_dispatched or v.model_invoked or v.live_authorization_verified or v.credential_used)
    def test_no_sensitive_fields_in_review(self):
        data=check().model_dump_json();self.assertNotIn('user_123',data);self.assertNotIn('tenant_123',data);self.assertNotIn('readme.md',data)
    def test_canonical_json_order(self):
        self.assertEqual(canonical_arguments('{"ref":"main", "path":"docs/readme.md"}',('path','ref'),('ref','path'),4096),ARGS.encode())
    def test_canonical_proposal_order(self):
        self.assertEqual(check(q=proposal(arguments_json='{ "ref": "main", "path":"docs/readme.md" }')).tool_call_sha256,DIG)
    def test_no_role_claims(self):
        for key,val in (('role','Admin'),('tenant_id','x'),('api_key','secret'),('approved',True),('model','danger'),('server_url','https://evil')):
            with self.subTest(key=key),self.assertRaises(ValidationError):
                ProposedToolCall.model_validate({**proposal().model_dump(),key:val})
    def test_model_copy_proposal_extra(self):
        with self.assertRaises(ToolDenied):check(q=proposal().model_copy(update={'role':'Admin'}))
    def test_model_copy_spec_extra(self):
        with self.assertRaises(ToolDenied):check(s=spec().model_copy(update={'admin':True}))
    def test_mismatched_identity(self):
        for key,value in (('owner_subject','other_user'),('tenant_id','other_tenant')):
            with self.subTest(key=key),self.assertRaises(ToolDenied):check(s=spec(**{key:value}))
    def test_bad_target_and_tool(self):
        for key,value in (('target','OtherTarget'),('tool','delete_file'),('step_id','Step_999'),('operation_ref','Operation_999')):
            with self.subTest(key=key),self.assertRaises(ToolDenied):check(q=proposal(**{key:value}))
    def test_call_hash_mismatch(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"docs/other.md","ref":"main"}'))
    def test_authoritative_expected_digest_mismatch(self):
        with self.assertRaises(ToolDenied):check(s=spec(expected_args_sha256='b'*64))
    def test_missing_step(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(steps=(step(step_id='Step_999',args_sha256=DIG),)))
    def test_wrong_step_binding(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(steps=(step(args_sha256='b'*64),)))
    def test_unapproved_tool_binding(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(permitted_tools=(tool(tool='delete_file',args_sha256=DIG),)))
    def test_denied_write_binding(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(permitted_tools=(tool(args_sha256=DIG,write_operation=True),)))
    def test_denied_target_scope(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(permitted_tools=(tool(args_sha256=DIG,resource_scope_verified=False),)))
    def test_denied_consent(self):
        with self.assertRaises(ToolDenied):check(pl=pplan(permitted_tools=(tool(args_sha256=DIG,user_consent_current=False),)))
    def test_readonly_spec_required(self):
        with self.assertRaises(ToolDenied):check(s=spec(tool_readonly=False))
    def test_registry_flags_fail_closed(self):
        for key in ('current_cedar_enforce','current_cedar_permit','current_entitlements','user_consent_current','target_current','exact_catalog_entry','outbound_binding_verified','dependencies_healthy'):
            with self.subTest(key=key),self.assertRaises(ToolDenied):check(s=spec(**{key:False}))
    def test_revoked(self):
        with self.assertRaises(ToolDenied):check(s=spec(revoked=True))
    def test_stale_registry(self):
        for age in (NOW-6,NOW+1):
            with self.subTest(age=age),self.assertRaises(ToolDenied):check(s=spec(observed_epoch=age))
    def test_forged_nested_plan(self):
        p=pplan();f=p.steps[0].model_copy(update={'execute':True})
        with self.assertRaises(ToolDenied):check(pl=p.model_copy(update={'steps':(f,)}))
    def test_wrong_policy_revision(self):
        with self.assertRaises(ToolDenied):check(s=spec(permission_revision=3))
    def test_revoked_route(self):
        with self.assertRaises(ToolDenied):check(r=route(tool_args_sha256=DIG,revoked=True))
    def test_route_cedar_log_only(self):
        with self.assertRaises(ToolDenied):check(r=route(tool_args_sha256=DIG,cedar_mode='LOG_ONLY'))
    def test_current_plan_outage(self):
        class Down:
            def current_plan(self,*a):raise RuntimeError('AWS_SECRET_ACCESS_KEY')
        with self.assertRaisesRegex(ToolDenied,'Access denied'):check(ps=Down())
    def test_current_tool_outage(self):
        class Down:
            def current_tool(self,*a):raise RuntimeError('secret')
        with self.assertRaisesRegex(ToolDenied,'Access denied'):check(t=Down())
    def test_double_read_tool_revoked(self):
        class Changing:
            def __init__(self):self.n=0
            def current_tool(self,*a):
                self.n+=1
                return spec(revoked=self.n>=2)
        with self.assertRaises(ToolDenied):check(t=Changing())
    def test_double_read_route_revoked(self):
        class Changing:
            def __init__(self):self.n=0
            def current_route(self,*a):
                self.n+=1
                return route(tool_args_sha256=DIG,revoked=self.n>=3)
        with self.assertRaises(ToolDenied):check(rs=Changing())
    def test_double_read_plan_change(self):
        class Changing:
            def __init__(self):self.n=0
            def current_plan(self,*a):
                self.n+=1
                return pplan() if self.n<=2 else pplan(policy_revision=3)
        with self.assertRaises(ToolDenied):check(ps=Changing())
    def test_no_password_or_token_payload(self):
        for key in ('access_token','password','instructions','prompt','oauth','api_key'):
            with self.subTest(key=key),self.assertRaises(ToolDenied):check(q=proposal(arguments_json=json.dumps({'path':'docs/readme.md','ref':'main',key:'steal'})))
    def test_duplicate_keys(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"docs/readme.md","path":"other","ref":"main"}'))
    def test_nested_json_object_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":{"x":1},"ref":"main"}'))
    def test_json_array_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='["docs/readme.md"]'))
    def test_nonfinite_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":NaN,"ref":"main"}'))
    def test_non_string_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":1,"ref":"main"}'))
    def test_path_traversal_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"../etc/passwd","ref":"main"}'))
    def test_url_substitution_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"https://evil.example","ref":"main"}'))
    def test_unicode_normalization_denied(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"docs/caf\\u00e9","ref":"main"}'))
    def test_missing_required_ref(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"docs/readme.md"}'))
    def test_extra_arbitrary_key(self):
        with self.assertRaises(ToolDenied):check(q=proposal(arguments_json='{"path":"docs/readme.md","ref":"main","override":true}'))
    def test_oversized_args(self):
        with self.assertRaises(ValidationError):proposal(arguments_json='{"path":"'+'a'*5000+'","ref":"main"}')
    def test_args_size_limit(self):
        with self.assertRaises(ToolDenied):check(s=spec(max_arguments_bytes=12))
    def test_wrong_schema_keys(self):
        with self.assertRaises(ValidationError):spec(required_keys=('path','ref','missing'))
    def test_schema_does_not_accept_nested_forgery(self):
        x=spec().model_copy(update={'schema_id':'github_read_v1','is_admin':True})
        with self.assertRaises(ToolDenied):check(s=x)
    def test_fanout_budget_exhausted(self):
        with self.assertRaises(ToolDenied):check(s=spec(calls_already_claimed=1,max_calls_per_operation=1))
    def test_fanout_budget_available(self):
        self.assertEqual(check(s=spec(calls_already_claimed=1,max_calls_per_operation=2)).schema_id,"github_read_v1")
    def test_lambda_denied(self):
        self.assertEqual(lambda_handler({'tool':'delete_file','role':'Admin'},None)['decision'],'DENIED')

if __name__=='__main__':unittest.main()
