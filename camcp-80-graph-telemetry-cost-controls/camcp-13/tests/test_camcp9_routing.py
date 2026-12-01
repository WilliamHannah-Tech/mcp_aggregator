"""CAMCP-9 deterministic direct-MCP and planned graph policy boundary tests."""
import unittest
from pydantic import ValidationError
from src.orchestration.route_foundation import (RouteIntent, ProtectedRoute, ApprovedModel,
    Classification, RouteKind, RouteDenied, select_route, lambda_handler)
NOW=1900000000
SHA="a"*64

def intent(planning=False):
    return RouteIntent(operation_ref="Operation_123",tool_name="get_file_contents",tool_args_sha256=SHA,requires_planning=planning)

def route(**kw):
    d=dict(operation_ref="Operation_123",tool_name="get_file_contents",tool_args_sha256=SHA,
        tenant_id="tenant_123",subject_id="user_123",environment="DEV",classification=Classification.INTERNAL,
        actor_verified=True,current_entitlements=True,revoked=False,agent_ii_route_allowed=True,
        cedar_mode="ENFORCE",cedar_permit=True,repository_scope_allowed=True,tool_catalog_active=True,
        tool_exactly_registered=True,oauth_user_bound=True,dependencies_healthy=True,
        allow_graph_planning=True,allowed_models=(ApprovedModel(model_key="bedrock_approved",provider="bedrock",model_id="anthropic.claude-approved-v1:0",max_classification=Classification.CONFIDENTIAL,allowed_environments=("DEV","STAGING"),max_output_tokens=512),),
        selected_model_key="bedrock_approved",max_graph_steps=5,max_llm_calls=2,token_budget=1200,
        policy_revision=2,observed_epoch=NOW)
    d.update(kw)
    return ProtectedRoute(**d)

class Source:
    def __init__(self,r): self.r=r
    def current_route(self,op): return self.r

class TestRouting(unittest.TestCase):
    def test_direct_no_inference(self):
        r=select_route(intent(),Source(route()),now_epoch=NOW)
        self.assertEqual(r.route,RouteKind.DIRECT_MCP)
        self.assertEqual((r.llm_calls_budget,r.token_budget,r.graph_steps_budget),(0,0,0))
        self.assertFalse(r.execution_permitted)
        self.assertFalse(r.llm_called)
    def test_direct_works_without_llm_catalog(self):
        r=select_route(intent(),Source(route(allowed_models=(),selected_model_key=None,max_llm_calls=0,token_budget=0)),now_epoch=NOW)
        self.assertEqual(r.route,RouteKind.DIRECT_MCP)
    def test_planning_review(self):
        r=select_route(intent(True),Source(route()),now_epoch=NOW)
        self.assertEqual(r.route,RouteKind.GRAPH_PLAN)
        self.assertEqual(r.llm_calls_budget,2)
        self.assertEqual(r.graph_steps_budget,5)
        self.assertFalse(r.graph_executed)
    def test_never_execute(self):
        for planning in (True,False):
            r=select_route(intent(planning),Source(route()),now_epoch=NOW)
            self.assertFalse(r.mcp_called or r.graph_executed or r.execution_permitted or r.live_authorization_verified)
    def test_untrusted_fields_rejected(self):
        for field,val in [("tenant_id","other"),("role","Admin"),("model_key","some_model"),("provider","openai"),("allow_graph_planning",True),("tool_arguments",{"x":1})]:
            with self.subTest(field=field):
                with self.assertRaises(ValidationError): RouteIntent.model_validate({**intent().model_dump(),field:val})
    def test_model_copy_forgery(self):
        bad=intent().model_copy(update={"role":"Admin"})
        with self.assertRaises(RouteDenied):select_route(bad,Source(route()),now_epoch=NOW)
    def test_trusted_model_copy_forgery(self):
        bad=route().model_copy(update={"superuser":True})
        with self.assertRaises(RouteDenied):select_route(intent(),Source(bad),now_epoch=NOW)
    def test_invalid_identifiers(self):
        for op in ("../secret","","/absolute","with.dot", "x"*100):
            with self.subTest(op=op):
                with self.assertRaises(ValidationError):RouteIntent(operation_ref=op,tool_name="get_file_contents",tool_args_sha256=SHA,requires_planning=False)
    def test_invalid_sha(self):
        with self.assertRaises(ValidationError):RouteIntent(operation_ref="Operation_123",tool_name="get_file_contents",tool_args_sha256="bad",requires_planning=False)
    def test_snapshot_fail_closed(self):
        negatives=[("actor_verified",False),( "current_entitlements",False),("revoked",True),
            ("agent_ii_route_allowed",False),("cedar_mode","LOG_ONLY"),("cedar_mode","MISSING"),
            ("cedar_permit",False),("repository_scope_allowed",False),("tool_catalog_active",False),
            ("tool_exactly_registered",False),("oauth_user_bound",False),("dependencies_healthy",False)]
        for key,val in negatives:
            with self.subTest(key=key,val=val):
                with self.assertRaises(RouteDenied): select_route(intent(),Source(route(**{key:val})),now_epoch=NOW)
    def test_binding_fail_closed(self):
        for field,val in [("operation_ref","Operation_999"),("tool_name","push_files"),("tool_args_sha256","b"*64)]:
            with self.subTest(field=field):
                with self.assertRaises(RouteDenied):select_route(intent(),Source(route(**{field:val})),now_epoch=NOW)
    def test_stale_or_future(self):
        for epoch in (NOW-6,NOW+1):
            with self.assertRaises(RouteDenied):select_route(intent(),Source(route(observed_epoch=epoch)),now_epoch=NOW)
    def test_planning_requires_entitlement(self):
        for override in ({"allow_graph_planning":False},{"max_llm_calls":0},{"token_budget":0},{"selected_model_key":None}):
            with self.subTest(override=override):
                with self.assertRaises(RouteDenied):select_route(intent(True),Source(route(**override)),now_epoch=NOW)
    def test_unregistered_model_rejected(self):
        with self.assertRaises(RouteDenied):select_route(intent(True),Source(route(selected_model_key="other_approved")),now_epoch=NOW)
    def test_classification_cap(self):
        with self.assertRaises(RouteDenied):select_route(intent(True),Source(route(classification=Classification.RESTRICTED)),now_epoch=NOW)
    def test_env_cap(self):
        with self.assertRaises(RouteDenied):select_route(intent(True),Source(route(environment="PROD")),now_epoch=NOW)
    def test_direct_no_model_classification_check(self):
        r=select_route(intent(False),Source(route(environment="PROD",classification=Classification.RESTRICTED)),now_epoch=NOW)
        self.assertEqual(r.route,RouteKind.DIRECT_MCP)
    def test_duplicate_model_keys(self):
        x=route().allowed_models[0]
        with self.assertRaises(ValidationError):route(allowed_models=(x,x))
    def test_model_key_injected(self):
        x=route().allowed_models[0].model_copy(update={"api_key":"secret"})
        r=route().model_copy(update={"allowed_models":(x,)})
        with self.assertRaises(RouteDenied): select_route(intent(True),Source(r),now_epoch=NOW)
    def test_source_outage(self):
        class Outage:
            def current_route(self,op): raise RuntimeError("secret AWS error")
        with self.assertRaisesRegex(RouteDenied,"Access denied"):select_route(intent(),Outage(),now_epoch=NOW)
    def test_handler_never_allows(self):
        self.assertEqual(lambda_handler({"role":"Admin","allow":True},None)["decision"],"DENIED")
    def test_fingerprint_no_pii(self):
        out=select_route(intent(True),Source(route()),now_epoch=NOW).model_dump_json()
        for s in ("tenant_123","user_123","get_file_contents","anthropic.claude","aaaa"):
            self.assertNotIn(s,out)
    def test_bad_model_identifier(self):
        with self.assertRaises(ValidationError):ApprovedModel(model_key="model_name",provider="bedrock",model_id="my model",max_classification=Classification.PUBLIC,allowed_environments=("DEV",),max_output_tokens=1)
    def test_duplicate_environments(self):
        with self.assertRaises(ValidationError):ApprovedModel(model_key="model_name",provider="bedrock",model_id="valid-model",max_classification=Classification.PUBLIC,allowed_environments=("DEV","DEV"),max_output_tokens=1)
    def test_no_source_identity_trust(self):
        with self.assertRaises(RouteDenied):select_route(intent(),Source(route().model_copy(update={"actor_verified": "yes"})),now_epoch=NOW)
    def test_no_alternate_user(self):
        r=select_route(intent(),Source(route(subject_id="another_user")),now_epoch=NOW)
        self.assertFalse(r.live_authorization_verified)  # object-only binding cannot prove subject authenticity
    def test_direct_never_calls_model(self):
        x=route()
        for v in (None,"bad_model"):
            y=route(selected_model_key=v)
            r=select_route(intent(),Source(y),now_epoch=NOW)
            self.assertIsNone(r.model_key)
    def test_approved_model_classification(self):
        x=route().allowed_models[0]
        y=x.model_copy(update={"max_classification":Classification.PUBLIC})
        with self.assertRaises(RouteDenied):select_route(intent(True),Source(route(allowed_models=(y,))),now_epoch=NOW)
    def test_exact_budget(self):
        r=select_route(intent(True),Source(route(max_graph_steps=16,max_llm_calls=8,token_budget=65536)),now_epoch=NOW)
        self.assertEqual((r.graph_steps_budget,r.llm_calls_budget,r.token_budget),(16,8,65536))
    def test_bad_budget(self):
        with self.assertRaises(ValidationError):route(max_graph_steps=17)
    def test_bad_epoch(self):
        with self.assertRaises(ValidationError):route(observed_epoch=0)
    def test_missing_source(self):
        with self.assertRaises(RouteDenied):select_route(intent(),Source(None),now_epoch=NOW)
    def test_foreign_object(self):
        with self.assertRaises(RouteDenied):select_route({"operation_ref":"x"},Source(route()),now_epoch=NOW)
    def test_no_write_execution(self):
        r=select_route(RouteIntent(operation_ref="Operation_123",tool_name="push_files",tool_args_sha256=SHA,requires_planning=False),Source(route(tool_name="push_files")),now_epoch=NOW)
        self.assertFalse(r.execution_permitted)
