import unittest
from pydantic import ValidationError
from src.orchestration.graph_contract import (GraphDenied,GraphRequest,GraphReview,ToolBinding,PlanStep,ProtectedPlan,
 ResultEnvelope,review_graph,lambda_handler)
from src.orchestration.route_foundation import RouteKind,Classification
from tests.test_camcp9_routing import route,Source,NOW,SHA

def req(planning=True):
 return GraphRequest(operation_ref='Operation_123',tool_name='get_file_contents',tool_args_sha256=SHA,requires_planning=planning)

def tool(**kwargs):
 d=dict(target='GitHubRemote',tool='get_file_contents',args_sha256=SHA,permission_revision=2,resource_scope_verified=True,user_consent_current=True,write_operation=False)
 d.update(kwargs);return ToolBinding(**d)

def step(**kwargs):
 d=dict(step_id='Step_123',target='GitHubRemote',tool='get_file_contents',args_sha256=SHA,depends_on=())
 d.update(kwargs);return PlanStep(**d)

def plan(**kwargs):
 d=dict(operation_ref='Operation_123',root_tool='get_file_contents',root_args_sha256=SHA,policy_revision=2,model_key='bedrock_approved',model_output_validated=True,current_user_authorization=True,current_cedar_enforce=True,healthy=True,observed_epoch=NOW,permitted_tools=(tool(),),steps=(step(),))
 d.update(kwargs);return ProtectedPlan(**d)

class PlanSource:
 def __init__(self,obj=None): self.obj=obj or plan();self.calls=0
 def current_plan(self,operation_ref):self.calls+=1;return self.obj

def review(p=True,r=None,s=None):
 return review_graph(req(p),Source(r or route()),s or PlanSource(),now_epoch=NOW)

class TestGraphContracts(unittest.TestCase):
 def test_direct_path_never_reads_plan(self):
  src=PlanSource();v=review_graph(req(False),Source(route()),src,now_epoch=NOW)
  self.assertEqual(v.route,RouteKind.DIRECT_MCP);self.assertEqual(src.calls,0)
 def test_direct_path_works_with_broken_plan_source(self):
  class Down:
   def current_plan(self,x):raise RuntimeError('fatal secret')
  self.assertEqual(review_graph(req(False),Source(route()),Down(),now_epoch=NOW).step_count,0)
 def test_direct_zero_budgets(self):
  v=review(False);self.assertEqual((v.max_tokens,v.max_llm_calls,v.max_graph_steps),(0,0,0));self.assertIsNone(v.plan_sha256)
 def test_direct_no_models_needed(self):
  v=review(False,route(allowed_models=(),selected_model_key=None,max_llm_calls=0,token_budget=0));self.assertEqual(v.route,RouteKind.DIRECT_MCP)
 def test_graph_review(self):
  v=review();self.assertEqual(v.step_count,1);self.assertEqual(v.route,RouteKind.GRAPH_PLAN);self.assertEqual(v.max_llm_calls,2);self.assertEqual(len(v.plan_sha256),64)
 def test_never_executable(self):
  for mode in (True,False):
   v=review(mode);self.assertFalse(v.tool_execution_allowed or v.llm_called or v.mcp_called or v.graph_executed or v.live_authorization_verified or v.plan_provenance_verified_live)
 def test_private_metadata_not_exposed(self):
  v=review().model_dump_json();self.assertNotIn('tenant_123',v);self.assertNotIn('user_123',v);self.assertNotIn('anthropic.claude',v)
 def test_extra_request_fields(self):
  for k,value in [('role','Admin'),('model_key','evil'),('tenant_id','x'),('tool_args',{}),('approval',True),('provider','bad')]:
   with self.subTest(k=k),self.assertRaises(ValidationError):GraphRequest.model_validate({**req().model_dump(),k:value})
 def test_copied_request_forgery(self):
  with self.assertRaises(GraphDenied):review_graph(req().model_copy(update={'role':'Admin'}),Source(route()),PlanSource(),now_epoch=NOW)
 def test_bad_references(self):
  for field,val in [('operation_ref','../a'),('tool_name','-'),('tool_args_sha256','ZZ')]:
   with self.subTest(field=field),self.assertRaises(ValidationError):GraphRequest(**{**req().model_dump(),field:val})
 def test_model_output_unvalidated(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(model_output_validated=False)))
 def test_policy_rev_mismatch(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(policy_revision=3)))
 def test_model_mismatch(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(model_key='other_model')))
 def test_root_tool_mismatch(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(root_tool='push_files')))
 def test_root_digest_mismatch(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(root_args_sha256='b'*64)))
 def test_missing_permit(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(current_user_authorization=False)))
 def test_not_enforce(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(current_cedar_enforce=False)))
 def test_source_unhealthy(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(healthy=False)))
 def test_stale_or_future(self):
  for e in (NOW-6,NOW+1):
   with self.subTest(epoch=e),self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(observed_epoch=e)))
 def test_no_plan_steps(self):
  with self.assertRaises(ValidationError):plan(steps=())
 def test_no_bindings(self):
  with self.assertRaises(ValidationError):plan(permitted_tools=())
 def test_unapproved_tool(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(tool='delete_file'),))))
 def test_unapproved_args(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(args_sha256='b'*64),))))
 def test_root_required(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(tool='another_read',args_sha256='b'*64),),permitted_tools=(tool(tool='another_read',args_sha256='b'*64),))))
 def test_write_tool_denied(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(permitted_tools=(tool(write_operation=True),))))
 def test_consent_missing(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(permitted_tools=(tool(user_consent_current=False),))))
 def test_resource_scope_missing(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(permitted_tools=(tool(resource_scope_verified=False),))))
 def test_binding_version_mismatch(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(permitted_tools=(tool(permission_revision=3),))))
 def test_extra_binding_forgery(self):
  x=tool().model_copy(update={'is_admin':True});p=plan().model_copy(update={'permitted_tools':(x,)})
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(p))
 def test_extra_step_forgery(self):
  x=step().model_copy(update={'exec':True});p=plan().model_copy(update={'steps':(x,)})
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(p))
 def test_extra_plan_forgery(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan().model_copy(update={'allow':True})))
 def test_duplicate_steps(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(),step()))))
 def test_duplicate_permissions(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(permitted_tools=(tool(),tool()))))
 def test_dependencies_future(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(depends_on=('Later_123',)),))))
 def test_dependencies_self(self):
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=(step(depends_on=('Step_123',)),))))
 def test_valid_dependent_read_only_steps(self):
  p=plan(steps=(step(),step(step_id='Step_456',depends_on=('Step_123',),args_sha256='b'*64,tool='get_file_contents')),
    permitted_tools=(tool(),tool(args_sha256='b'*64)))
  v=review(True,s=PlanSource(p));self.assertEqual(v.step_count,2)
 def test_exceeds_graph_budget(self):
  steps=tuple(step(step_id='Step_%03d'%i) for i in range(101,107))
  with self.assertRaises(GraphDenied):review(True,s=PlanSource(plan(steps=steps)))
 def test_source_outage(self):
  class Broken:
   def current_plan(self,op):raise RuntimeError('super secret')
  with self.assertRaisesRegex(GraphDenied,'Access denied'):review_graph(req(),Source(route()),Broken(),now_epoch=NOW)
 def test_second_route_read_revoke(self):
  class Changing:
   def __init__(self):self.n=0
   def current_route(self,op):
    self.n+=1
    return route(revoked=self.n>=2)
  with self.assertRaises(GraphDenied):review_graph(req(),Changing(),PlanSource(),now_epoch=NOW)
 def test_second_route_read_drift(self):
  class Changing:
   def __init__(self):self.n=0
   def current_route(self,op):
    self.n+=1
    return route(policy_revision=3 if self.n>1 else 2)
  with self.assertRaises(GraphDenied):review_graph(req(),Changing(),PlanSource(),now_epoch=NOW)
 def test_second_route_classification_escalation(self):
  class Changing:
   def __init__(self):self.n=0
   def current_route(self,op):
    self.n+=1
    return route(classification=Classification.RESTRICTED if self.n>=2 else Classification.INTERNAL)
  with self.assertRaises(GraphDenied):review_graph(req(),Changing(),PlanSource(),now_epoch=NOW)
 def test_second_route_environment_drift(self):
  class Changing:
   def __init__(self):self.n=0
   def current_route(self,op):
    self.n+=1
    return route(environment='PROD' if self.n>=2 else 'DEV')
  with self.assertRaises(GraphDenied):review_graph(req(),Changing(),PlanSource(),now_epoch=NOW)
 def test_second_route_model_removed(self):
  class Changing:
   def __init__(self):self.n=0
   def current_route(self,op):
    self.n+=1
    return route(allowed_models=() if self.n>=2 else route().allowed_models)
  with self.assertRaises(GraphDenied):review_graph(req(),Changing(),PlanSource(),now_epoch=NOW)
 def test_second_route_missing_selected_model(self):
  with self.assertRaises(GraphDenied):review(True,r=route(selected_model_key=None))
 def test_plan_limit(self):
  with self.assertRaises(ValidationError):plan(steps=tuple(step(step_id='Step_%03d'%i) for i in range(17)))
 def test_invalid_result_envelope(self):
  with self.assertRaises(ValidationError):ResultEnvelope(operation_fingerprint='bad',result_sha256=SHA,result_type='MCP_REFERENCE')
 def test_result_envelope_no_payload(self):
  v=ResultEnvelope(operation_fingerprint=SHA,result_sha256='b'*64,result_type='GRAPH_REFERENCE');self.assertNotIn('payload',v.model_dump())
 def test_result_envelope_extra(self):
  with self.assertRaises(ValidationError):ResultEnvelope(operation_fingerprint=SHA,result_sha256=SHA,result_type='MCP_REFERENCE',role='Admin')
 def test_lambda_denies(self):
  self.assertEqual(lambda_handler({'role':'Admin'},None)['decision'],'DENIED')
 def test_forbid_token_in_input(self):
  with self.assertRaises(ValidationError):GraphRequest.model_validate({**req().model_dump(),'api_key':'abc'})
 def test_bad_dependency_syntax(self):
  with self.assertRaises(ValidationError):step(depends_on=('../a',))
 def test_schema_roundtrip(self):
  self.assertEqual(ProtectedPlan.model_validate(plan().model_dump()),plan())
