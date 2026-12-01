import time
import unittest
from pathlib import Path
from dataclasses import replace
from pydantic import ValidationError
from src.agent_ii.contracts import AIRoute,DataClassification,PolicyEffect,UserRoutePreference
from src.agent_ii.contract_boundary import (UntrustedToolIntent,TrustedProviderSnapshot,ApprovedPolicySnapshot)
from src.agent_ii.intersection import TenantPolicy,intersect,IntersectionDenied,execution_allowed
from src.agent_ii.classification import ClassificationResolver,ClassificationRecord
from src.agent_ii.contract_boundary import ClassificationAuthority
from src.agent_ii.contracts import OrganizationPolicy
from src.identity.verified_principal import VerifiedPrincipal
from src.identity.entitlement_freshness import FreshEntitlement

GUID='00000000-0000-4000-8000-000000000001'
ROOT=Path(__file__).resolve().parents[1]
class Catalog:
 def get_record(self,*,tenant_id,resource_id):
  if tenant_id=='training' and resource_id=='record':
   return ClassificationRecord(tenant_id='training',resource_id='record',label=DataClassification.E7,authority=ClassificationAuthority.TRUSTED_DATA_CATALOG,authority_record_id='authority:001',revision=1)

class TestIntersection37(unittest.TestCase):
 def setUp(self):
  p=VerifiedPrincipal(tenant_id='training',user_object_id=GUID,client_app_id=GUID,subject='s',roles=frozenset({'MCP_Reader'}),scopes=frozenset({'MCP.Access'}),issuer='issuer',audience=GUID,expires_at=int(time.time())+500,identity_kind='delegated_user')
  self.entitlement=FreshEntitlement(p,frozenset({'MCP_Reader'}),0)
  self.classification=ClassificationResolver(Catalog(),allowed_authorities=frozenset({ClassificationAuthority.TRUSTED_DATA_CATALOG})).resolve(tenant_id='training',resource_ids=('record',))
  self.intent=UntrustedToolIntent(request_id='camcp37-test-01',requested_tool='CAMCPDemo___whoami',capability='read_status')
  self.providers=TrustedProviderSnapshot(available_routes=frozenset(AIRoute),inventory_version='inventory-v1')
  self.policy=ApprovedPolicySnapshot.from_approved_policy(OrganizationPolicy.model_validate_json((ROOT/'config/agent_ii.example.json').read_text()))
  self.tenant=TenantPolicy(tenant_id='training',version='tenant-v1',allowed_tools=frozenset({'CAMCPDemo___whoami'}),allowed_capabilities=frozenset({'read_status'}),allowed_routes=frozenset(AIRoute),role_tools={'MCP_Reader':frozenset({'CAMCPDemo___whoami'})})
 def run_it(self,**changes):
  values=dict(intent=self.intent,entitlement=self.entitlement,classification=self.classification,providers=self.providers,organization=self.policy,tenant_policy=self.tenant); values.update(changes);return intersect(**values)
 def test_valid_e7_company(self):
  d=self.run_it().decision;self.assertEqual(d.selected_route,AIRoute.COMPANY_ONPREM_LLM);self.assertEqual(d.effect,PolicyEffect.RESTRICT)
 def test_restrict_not_execution(self):self.assertFalse(execution_allowed(self.run_it()))
 def test_policy_digest(self):self.assertEqual(self.run_it().organization_policy_digest,self.policy.sha256_hex)
 def test_lineage_digest(self):self.assertEqual(self.run_it().classification_lineage_digest,self.classification.lineage_digest)
 def test_inventory_version(self):self.assertEqual(self.run_it().provider_inventory_version,'inventory-v1')
 def test_tenant_version(self):self.assertEqual(self.run_it().tenant_policy_version,'tenant-v1')
 def test_tenant_mismatch(self):
  with self.assertRaises(IntersectionDenied):self.run_it(tenant_policy=self.tenant.model_copy(update={'tenant_id':'other'}))
 def test_classification_tenant_mismatch(self):
  with self.assertRaises(IntersectionDenied):self.run_it(classification=replace(self.classification,tenant_id='other'))
 def test_tenant_tool_deny(self):
  with self.assertRaises(IntersectionDenied):self.run_it(tenant_policy=self.tenant.model_copy(update={'allowed_tools':frozenset()}))
 def test_tenant_capability_deny(self):
  with self.assertRaises(IntersectionDenied):self.run_it(tenant_policy=self.tenant.model_copy(update={'allowed_capabilities':frozenset()}))
 def test_tenant_role_deny(self):
  with self.assertRaises(IntersectionDenied):self.run_it(tenant_policy=self.tenant.model_copy(update={'role_tools':{}}))
 def test_role_spoof_rejected(self):
  with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({**self.intent.model_dump(),'effective_roles':['MCP_Admin']})
 def test_label_spoof_rejected(self):
  with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({**self.intent.model_dump(),'classification':'E1'})
 def test_provider_spoof_rejected(self):
  with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({**self.intent.model_dump(),'available_routes':['EXTERNAL_FM']})
 def test_unknown_tool_denied(self):
  with self.assertRaises(IntersectionDenied):self.run_it(intent=self.intent.model_copy(update={'requested_tool':'Other___write'}))
 def test_unknown_capability_denied(self):
  with self.assertRaises(IntersectionDenied):self.run_it(intent=self.intent.model_copy(update={'capability':'write'}))
 def test_empty_entitlement(self):
  with self.assertRaises(IntersectionDenied):self.run_it(entitlement=FreshEntitlement(self.entitlement.principal,frozenset(),0))
 def test_role_escalation(self):
  with self.assertRaises(IntersectionDenied):self.run_it(entitlement=FreshEntitlement(self.entitlement.principal,frozenset({'MCP_Admin'}),0))
 def test_invalid_policy_digest(self):
  with self.assertRaises(IntersectionDenied):self.run_it(organization=ApprovedPolicySnapshot(self.policy.canonical_payload,'0'*64))
 def test_tenant_route_restriction(self):
  tenant=self.tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.COMPANY_CLOUD_LLM})})
  self.assertEqual(self.run_it(tenant_policy=tenant).decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
 def test_external_only_e7_denied(self):
  tenant=self.tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.EXTERNAL_FM})})
  self.assertEqual(self.run_it(tenant_policy=tenant).decision.effect,PolicyEffect.DENY)
 def test_no_providers_deny(self):
  p=self.providers.model_copy(update={'available_routes':frozenset()})
  self.assertEqual(self.run_it(providers=p).decision.effect,PolicyEffect.DENY)
 def test_onprem_user_preference(self):
  intent=self.intent.model_copy(update={'preference':UserRoutePreference.ONPREM_ONLY})
  self.assertEqual(self.run_it(intent=intent).decision.selected_route,AIRoute.COMPANY_ONPREM_LLM)
 def test_user_pref_cannot_expand(self):
  tenant=self.tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.COMPANY_CLOUD_LLM})})
  intent=self.intent.model_copy(update={'preference':UserRoutePreference.ONPREM_ONLY})
  self.assertEqual(self.run_it(intent=intent,tenant_policy=tenant).decision.effect,PolicyEffect.DENY)
 def test_untrusted_inputs_rejected(self):
  with self.assertRaises(IntersectionDenied):self.run_it(entitlement={'roles':['MCP_Reader']})
 def test_tenant_deny_and_allow_overlap_rejected(self):
  with self.assertRaises(ValidationError):self.tenant.model_copy(update={'denied_tools':frozenset({'CAMCPDemo___whoami'})}).model_validate(self.tenant.model_dump()|{'denied_tools':['CAMCPDemo___whoami']})
 def test_bad_tenant_role_grant(self):
  with self.assertRaises(ValidationError):TenantPolicy.model_validate({**self.tenant.model_dump(),'role_tools':{'MCP_Admin':['Unknown___tool']}})
 def test_unknown_role_in_tenant(self):
  with self.assertRaises(ValidationError):TenantPolicy.model_validate({**self.tenant.model_dump(),'role_tools':{'SuperAdmin':['CAMCPDemo___whoami']}})
if __name__=='__main__':unittest.main()
