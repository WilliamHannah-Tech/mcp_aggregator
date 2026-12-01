"""CAMCP-76 policy registry and safe fallback negative tests; synthetic sources only."""
import unittest
from pydantic import ValidationError
from src.orchestration.model_registry import (ModelIntent, RegisteredModel, ModelRegistry,
    TrustedModelPolicy, ModelPolicyDenied, review_model_route, lambda_handler)
from src.orchestration.route_foundation import Classification, RouteKind
from tests.test_camcp9_routing import NOW, SHA, route, Source

def intent(planning=True,**kw):
    d=dict(operation_ref="Operation_123",tool_name="get_file_contents",tool_args_sha256=SHA,requires_planning=planning)
    d.update(kw)
    return ModelIntent(**d)

def model(**kw):
    d=dict(model_key="bedrock_approved",provider="bedrock",pinned_model_id="anthropic.claude-approved-v1:0",
        endpoint_id="RuntimeMain",deployment_region="us-east-1",allowed_environments=("DEV","STAGING"),
        max_classification=Classification.CONFIDENTIAL,max_output_tokens=1024,max_input_tokens=4096,
        max_time_ms=30000,max_cost_microusd=1000000,enabled=True,reviewed=True,logging_safe=True,allows_fallback=True)
    d.update(kw);return RegisteredModel(**d)

def registry(**kw):
    d=dict(tenant_id="tenant_123",registry_revision=1,policy_revision=2,approved_region="us-east-1",entries=(model(),))
    d.update(kw);return ModelRegistry(**d)

def policy(**kw):
    d=dict(operation_ref="Operation_123",tenant_id="tenant_123",subject_id="user_123",environment="DEV",
        classification=Classification.INTERNAL,data_residency_region="us-east-1",current_identity_verified=True,
        current_entitlements=True,revoked=False,cedar_enforce=True,repository_allowed=True,
        broker_user_bound=True,policy_service_healthy=True,selected_model_key="bedrock_approved",fallback_order=(),
        max_input_tokens=1000,max_output_tokens=512,max_time_ms=10000,max_cost_microusd=150000,observed_epoch=NOW)
    d.update(kw);return TrustedModelPolicy(**d)

class Models:
    def __init__(self,p=None,r=None): self.p=p if p is not None else policy();self.r=r if r is not None else registry();self.calls=0
    def current_policy(self,op): self.calls+=1;return self.p
    def current_registry(self,tenant):self.calls+=1;return self.r

class TestModelRegistry(unittest.TestCase):
    def check(self, i=None, p=None, r=None, route_kw=None, source=None):
        return review_model_route(i or intent(),Source(route(**(route_kw or {}))),source or Models(p,r),now_epoch=NOW)
    def test_approved_review(self):
        v=self.check();self.assertEqual(v.route,RouteKind.GRAPH_PLAN);self.assertEqual(v.model_key,"bedrock_approved")
    def test_no_execution(self):
        v=self.check();self.assertFalse(v.execution_permitted or v.llm_called or v.mcp_called or v.model_client_created or v.provider_credentials_verified_live)
    def test_direct_does_not_read_model_registry(self):
        m=Models();v=self.check(i=intent(False),source=m);self.assertEqual(m.calls,0);self.assertEqual(v.input_token_limit,0);self.assertIsNone(v.model_key)
    def test_direct_bad_registry_ignored(self):
        m=Models();m.current_policy=lambda _: (_ for _ in ()).throw(RuntimeError('provider broken'))
        self.assertEqual(self.check(i=intent(False),source=m).route,RouteKind.DIRECT_MCP)
    def test_fallback_approved(self):
        second=model(model_key="vertex_reviewed",provider="google_vertexai",pinned_model_id="gemini-2.5-approved-001",endpoint_id="VertexMain")
        v=self.check(p=policy(fallback_order=("vertex_reviewed",)),r=registry(entries=(model(),second)))
        self.assertEqual(v.fallback_keys,("vertex_reviewed",))
    def test_fallback_same_region_required(self):
        second=model(model_key="vertex_reviewed",provider="google_vertexai",pinned_model_id="gemini-approved",endpoint_id="VertexMain",deployment_region="us-west-2")
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("vertex_reviewed",)),r=registry(entries=(model(),second)))
    def test_fallback_no_classification_downgrade(self):
        second=model(model_key="vertex_reviewed",provider="google_vertexai",pinned_model_id="gemini-approved",endpoint_id="VertexMain",max_classification=Classification.PUBLIC)
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("vertex_reviewed",)),r=registry(entries=(model(),second)))
    def test_fallback_requires_primary_permission(self):
        second=model(model_key="backup",pinned_model_id="other-model",endpoint_id="RuntimeBackup")
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("backup",)),r=registry(entries=(model(allows_fallback=False),second)))
    def test_fallback_unknown_denied(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("unlisted",)))
    def test_fallback_not_reviewed(self):
        second=model(model_key="backup",pinned_model_id="other-model",endpoint_id="RuntimeBackup",reviewed=False)
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("backup",)),r=registry(entries=(model(),second)))
    def test_fallback_explicit_environment(self):
        second=model(model_key="backup",pinned_model_id="other-model",endpoint_id="RuntimeBackup",allowed_environments=("PROD",))
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(fallback_order=("backup",)),r=registry(entries=(model(),second)))
    def test_unknown_primary(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(selected_model_key="unknown"))
    def test_unreviewed_primary(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry(entries=(model(reviewed=False),)))
    def test_disabled_primary(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry(entries=(model(enabled=False),)))
    def test_unsafe_logging(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry(entries=(model(logging_safe=False),)))
    def test_wrong_region(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(data_residency_region="us-west-2"))
    def test_tenant_cross_binding(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(tenant_id="tenant_other"),r=registry(tenant_id="tenant_other"))
    def test_user_cross_binding(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(subject_id="user_other"))
    def test_classification_consistency(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(classification=Classification.PUBLIC))
    def test_environment_consistency(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(environment="STAGING"))
    def test_registry_policy_revision(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry(policy_revision=3))
    def test_classification_ceiling(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(classification=Classification.RESTRICTED),route_kw={"classification":Classification.RESTRICTED})
    def test_env_prohibition(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(environment="PROD"),route_kw={"environment":"PROD","allowed_models":(route().allowed_models[0].model_copy(update={"allowed_environments":("DEV","STAGING","PROD")}),)})
    def test_token_budget(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(max_input_tokens=2000))
    def test_output_model_limit(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(max_output_tokens=1500))
    def test_time_model_limit(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(max_time_ms=40000))
    def test_cost_model_limit(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(max_cost_microusd=1500000))
    def test_policy_stale(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(observed_epoch=NOW-6))
    def test_policy_future(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy(observed_epoch=NOW+1))
    def test_revocation_and_outages(self):
        for key,value in [("revoked",True),("current_identity_verified",False),("current_entitlements",False),("cedar_enforce",False),("repository_allowed",False),("broker_user_bound",False),("policy_service_healthy",False)]:
            with self.subTest(key=key),self.assertRaises(ModelPolicyDenied): self.check(p=policy(**{key:value}))
    def test_forged_caller_fields(self):
        for field in ("role","provider","model_key","api_key","tenant_id","base_url"):
            with self.subTest(field=field),self.assertRaises(ValidationError): ModelIntent.model_validate({**intent().model_dump(),field:"evil"})
    def test_forged_caller_copy(self):
        with self.assertRaises(ModelPolicyDenied): self.check(i=intent().model_copy(update={"role":"Admin"}))
    def test_forged_registry_copy(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry().model_copy(update={"api_key":"secret"}))
    def test_forged_nested_model(self):
        with self.assertRaises(ModelPolicyDenied): self.check(r=registry().model_copy(update={"entries":(model().model_copy(update={"base_url":"https://malicious"}),)}))
    def test_forged_policy_copy(self):
        with self.assertRaises(ModelPolicyDenied): self.check(p=policy().model_copy(update={"is_admin":True}))
    def test_duplicate_model_key(self):
        with self.assertRaises(ValidationError):registry(entries=(model(),model()))
    def test_duplicate_endpoint_binding(self):
        with self.assertRaises(ValidationError): registry(entries=(model(),model(model_key="another")))
    def test_unreviewed_untrusted_fallback(self):
        with self.assertRaises(ValidationError): policy(fallback_order=("bedrock_approved",))
    def test_bad_model_id(self):
        with self.assertRaises(ValidationError):model(pinned_model_id="my model")
    def test_bad_endpoint(self):
        with self.assertRaises(ValidationError):model(endpoint_id="https://unreviewed.example")
    def test_source_outage(self):
        s=Models();s.current_policy=lambda _: (_ for _ in ()).throw(RuntimeError('secret'))
        with self.assertRaisesRegex(ModelPolicyDenied,"Access denied"):self.check(source=s)
    def test_midread_revocation(self):
        s=Models();old=s.current_policy;count=[0]
        def evolving(o):
            count[0]+=1
            return old(o) if count[0]==1 else policy(revoked=True)
        s.current_policy=evolving
        with self.assertRaises(ModelPolicyDenied):self.check(source=s)
    def test_midread_registry_change(self):
        s=Models();old=s.current_registry;count=[0]
        def evolving(o):
            count[0]+=1
            return old(o) if count[0]==1 else registry(registry_revision=2)
        s.current_registry=evolving
        with self.assertRaises(ModelPolicyDenied):self.check(source=s)
    def test_no_sensitive_output(self):
        v=self.check().model_dump_json()
        for raw in ("tenant_123","user_123","anthropic.claude","RuntimeMain","get_file_contents"):
            self.assertNotIn(raw,v)
    def test_handler_fail_closed(self):
        self.assertEqual(lambda_handler({"model_key":"other","role":"Admin"},None)["decision"],"DENIED")

if __name__=='__main__':unittest.main()
