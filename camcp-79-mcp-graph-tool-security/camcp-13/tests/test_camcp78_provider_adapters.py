"""CAMCP-78 security tests; no imports of real LangChain providers and no network."""
import unittest
from pydantic import ValidationError
from src.orchestration.provider_adapters import (ProviderSelection,ProviderDenied,
    AdapterRecipe,ProviderReview,review_provider,lambda_handler,IMPLEMENTATIONS)
from src.orchestration.route_foundation import Classification, RouteKind
from tests.test_camcp76_model_registry import intent,policy,registry,model,Models,NOW
from tests.test_camcp9_routing import Source,route,SHA

def request(planning=True,**kw):
    d=dict(operation_ref='Operation_123',tool_name='get_file_contents',tool_args_sha256=SHA,requires_planning=planning)
    d.update(kw);return ProviderSelection(**d)

def second(**kw):
    d=dict(model_key='vertex_reviewed',provider='google_vertexai',pinned_model_id='gemini-2.5-reviewed-001',endpoint_id='VertexMain')
    d.update(kw);return model(**d)

def local(**kw):
    d=dict(model_key='ollama_reviewed',provider='local',pinned_model_id='llama3.1:8b',endpoint_id='ApprovedLocal')
    d.update(kw);return model(**d)

class TestProviderAdapters(unittest.TestCase):
    def run_case(self,*,i=None,p=None,r=None,rsource=None,msource=None):
        return review_provider(i if i is not None else request(),rsource if rsource is not None else Source(route()),
            msource if msource is not None else Models(p,r),now_epoch=NOW)
    def test_primary_bedrock(self):
        v=self.run_case();self.assertEqual(v.primary_recipe.package_name,'langchain_aws');self.assertEqual(v.primary_recipe.class_name,'ChatBedrockConverse')
    def test_primary_model_exact(self):self.assertEqual(self.run_case().primary_recipe.pinned_model_id,model().pinned_model_id)
    def test_timeout_budget(self):self.assertEqual(self.run_case().primary_recipe.timeout_ms,10000)
    def test_output_budget(self):self.assertEqual(self.run_case().primary_recipe.max_output_tokens,512)
    def test_primary_endpoint(self):self.assertEqual(self.run_case().primary_recipe.endpoint_id,'RuntimeMain')
    def test_no_live_invocation(self):
        v=self.run_case();self.assertFalse(any([v.client_constructed,v.llm_invoked,v.cloud_connected,v.execution_permitted,v.live_iam_verified]))
    def test_no_secrets(self):
        text=self.run_case().model_dump_json()
        for secret in ('tenant_123','user_123','"api_key":','oauth','secret','AWS_SECRET_ACCESS_KEY'):self.assertNotIn(secret,text)
    def test_direct_bypass_no_model_source(self):
        s=Models();v=self.run_case(i=request(False),msource=s);self.assertEqual(s.calls,0);self.assertIsNone(v.primary_recipe)
    def test_direct_no_fallback(self):self.assertEqual(self.run_case(i=request(False)).fallback_recipes,())
    def test_direct_no_registry_even_outage(self):
        s=Models();s.current_policy=lambda op: (_ for _ in ()).throw(RuntimeError('provider down'))
        self.assertEqual(self.run_case(i=request(False),msource=s).route,RouteKind.DIRECT_MCP)
    def test_vertex_fallback(self):
        v=self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second())))
        self.assertEqual(v.fallback_recipes[0].class_name,'ChatGoogleGenerativeAI')
    def test_local_fallback(self):
        v=self.run_case(p=policy(fallback_order=('ollama_reviewed',)),r=registry(entries=(model(),local())))
        self.assertEqual(v.fallback_recipes[0].class_name,'ChatOllama')
    def test_primary_only_from_agent_policy(self):
        with self.assertRaises(ProviderDenied):
            self.run_case(p=policy(selected_model_key='vertex_reviewed'),r=registry(entries=(second(),)))
    def test_unregistered_fallback(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('ghost_model',)))
    def test_wrong_region(self):
        with self.assertRaises(ProviderDenied):self.run_case(r=registry(entries=(model(deployment_region='us-west-2'),)))
    def test_bad_classification_fallback(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(max_classification=Classification.PUBLIC))))
    def test_unreviewed_fallback(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(reviewed=False))))
    def test_disabled_fallback(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(enabled=False))))
    def test_disallowed_fallback(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(allows_fallback=False),second())))
    def test_fallback_environment(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(allowed_environments=('PROD',)))))
    def test_model_policy_revoked(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(revoked=True))
    def test_cedar_log_only(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(cedar_enforce=False))
    def test_provider_outage(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(policy_service_healthy=False))
    def test_no_user_bound_broker(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(broker_user_bound=False))
    def test_time_budget(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(max_time_ms=40000))
    def test_cost_budget(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(max_cost_microusd=1500000))
    def test_token_budget(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(max_output_tokens=1500))
    def test_registry_revision_drift(self):
        s=Models();orig=s.current_registry;count=[0]
        def changed(k):
            count[0]+=1
            return orig(k) if count[0]<=2 else registry(registry_revision=2)
        s.current_registry=changed
        with self.assertRaises(ProviderDenied):self.run_case(msource=s)
    def test_policy_revocation_after_review(self):
        s=Models();orig=s.current_policy;count=[0]
        def changed(k):
            count[0]+=1
            return orig(k) if count[0]<=2 else policy(revoked=True)
        s.current_policy=changed
        with self.assertRaises(ProviderDenied):self.run_case(msource=s)
    def test_policy_source_exception(self):
        s=Models();s.current_policy=lambda o: (_ for _ in ()).throw(RuntimeError('secret'))
        with self.assertRaisesRegex(ProviderDenied,'Access denied'):self.run_case(msource=s)
    def test_tenant_mismatch(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(tenant_id='another_tenant'),r=registry(tenant_id='another_tenant'))
    def test_subject_mismatch(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(subject_id='another_subject'))
    def test_stale_identity(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy(observed_epoch=NOW-10))
    def test_extra_user_role(self):
        with self.assertRaises(ValidationError):request(role='admin')
    def test_extra_user_model(self):
        with self.assertRaises(ValidationError):request(model='any')
    def test_extra_user_endpoint(self):
        with self.assertRaises(ValidationError):request(base_url='http://evil')
    def test_extra_user_credentials(self):
        with self.assertRaises(ValidationError):request(api_key='fake')
    def test_model_copy_user_forgery(self):
        with self.assertRaises(ProviderDenied):self.run_case(i=request().model_copy(update={'model_provider':'bad'}))
    def test_model_copy_registry_forgery(self):
        with self.assertRaises(ProviderDenied):self.run_case(r=registry().model_copy(update={'api_key':'secret'}))
    def test_model_copy_nested_forgery(self):
        with self.assertRaises(ProviderDenied):self.run_case(r=registry().model_copy(update={'entries':(model().model_copy(update={'base_url':'http://malicious'}),)}))
    def test_model_copy_policy_forgery(self):
        with self.assertRaises(ProviderDenied):self.run_case(p=policy().model_copy(update={'role':'admin'}))
    def test_recipe_not_configurable(self):self.assertEqual(self.run_case().primary_recipe.runtime_configurable_fields,())
    def test_recipe_no_key(self):self.assertFalse(self.run_case().primary_recipe.api_key_embedded)
    def test_recipe_no_arbitrary_url(self):self.assertFalse(self.run_case().primary_recipe.arbitrary_base_url_allowed)
    def test_invalid_recipe_provider(self):
        with self.assertRaises(ValidationError):AdapterRecipe(provider='evil',registry_key='key',pinned_model_id='x',region='us-east-1',endpoint_id='test',package_name='x',class_name='x',max_output_tokens=1,timeout_ms=100)
    def test_invalid_recipe_runtime_config(self):
        with self.assertRaises(ValidationError):AdapterRecipe(provider='bedrock',registry_key='key',pinned_model_id='x',region='us-east-1',endpoint_id='test',package_name='x',class_name='x',max_output_tokens=1,timeout_ms=100,runtime_configurable_fields=('model',))
    def test_no_handler_dispatch(self):self.assertEqual(lambda_handler({'api_key':'secret'},None)['decision'],'DENIED')
    def test_immutable_receipt(self):
        tampered=self.run_case().model_copy(update={'bad':1})
        self.assertIn('bad',set(vars(tampered))-set(ProviderReview.model_fields))

if __name__=='__main__':unittest.main()
