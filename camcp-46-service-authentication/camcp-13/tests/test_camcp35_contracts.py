import json
import time
import unittest
from pathlib import Path
from pydantic import ValidationError
from src.agent_ii.contracts import (
 AIRoute, DataClassification, FallbackStrategy, OrganizationPolicy,
 PolicyEffect, PolicyRequest, RoutingStatus, UserRoutePreference,
)
from src.agent_ii.contract_boundary import (
 ClassificationAuthority, TrustedClassification, TrustedProviderSnapshot,
 UntrustedToolIntent, DecisionWireV1, bind_trusted_request,
 canonical_json, decision_to_wire, policy_digest, read_decision_wire,
 CONTRACT_VERSION, ApprovedPolicySnapshot,
)
from src.agent_ii.engine import evaluate
from src.identity.verified_principal import VerifiedPrincipal
from src.identity.entitlement_freshness import FreshEntitlement
from scripts.camcp35_contracts import generate

ROOT=Path(__file__).resolve().parents[1]
GUID='00000000-0000-4000-8000-000000000001'
class Contracts35Test(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.org=OrganizationPolicy.model_validate_json((ROOT/'config/agent_ii.example.json').read_text())
 def intent(self,**changes):
  values={'request_id':'camcp35_request_001','requested_tool':'CAMCPDemo___whoami','capability':'read_status'}
  values.update(changes)
  return UntrustedToolIntent.model_validate(values)
 def principal(self, **changes):
  d=dict(tenant_id=GUID,user_object_id=GUID,client_app_id=GUID,subject='opaque',roles=frozenset({'MCP_Reader'}),scopes=frozenset({'MCP.Access'}),issuer='issuer',audience=GUID,expires_at=int(time.time())+120,identity_kind='delegated_user')
  d.update(changes);return VerifiedPrincipal(**d)
 def binding(self, **changes):
  p=self.principal()
  values=dict(intent=self.intent(),entitlement=FreshEntitlement(p,frozenset({'MCP_Reader'}),0.0),classification=TrustedClassification(DataClassification.E7,ClassificationAuthority.TRUSTED_DATA_CATALOG,'ref:test'),providers=TrustedProviderSnapshot(available_routes=frozenset(AIRoute),inventory_version='test-v1'))
  values.update(changes)
  return bind_trusted_request(**values)
 def decision(self):
  return decision_to_wire(evaluate(self.binding(),self.org))
 def test_enum_compatibility(self):
  self.assertEqual([e.value for e in AIRoute],['EXTERNAL_FM','COMPANY_CLOUD_LLM','COMPANY_ONPREM_LLM'])
  self.assertEqual([e.value for e in PolicyEffect],['ALLOW','DENY','RESTRICT','INDETERMINATE'])
  self.assertEqual([e.value for e in RoutingStatus],['SELECTED','BLOCKED','NO_VIABLE_ROUTE','NULL'])
  self.assertEqual([e.value for e in FallbackStrategy],['NONE','NEXT_VIABLE'])
  self.assertEqual([e.value for e in UserRoutePreference],['ORGANIZATION_DEFAULT','COMPANY_ONLY','ONPREM_ONLY'])
 def test_client_may_not_assert_identity(self):
  with self.assertRaises(ValidationError): self.intent(verified_principal_id='attacker')
 def test_client_may_not_assert_classification(self):
  with self.assertRaises(ValidationError):self.intent(classification='E1')
 def test_client_may_not_assert_roles(self):
  with self.assertRaises(ValidationError):self.intent(effective_roles=['MCP_Admin'])
 def test_client_may_not_assert_providers(self):
  with self.assertRaises(ValidationError):self.intent(available_routes=['EXTERNAL_FM'])
 def test_invalid_tool_name(self):
  with self.assertRaises(ValidationError):self.intent(requested_tool='whoami')
 def test_invalid_request_id(self):
  with self.assertRaises(ValidationError):self.intent(request_id='not allowed!')
 def test_invalid_preference(self):
  with self.assertRaises(ValidationError):self.intent(preference='CUSTOM')
 def test_frozen_untrusted_input(self):
  with self.assertRaises(ValidationError):self.intent().capability='change'
 def test_trusted_binding_uses_graph_effective_roles(self):
  req=self.binding();self.assertEqual(req.effective_roles,frozenset({'MCP_Reader'}));self.assertEqual(req.classification,DataClassification.E7)
 def test_rejects_raw_entitlement_dict(self):
  with self.assertRaises(PermissionError):self.binding(entitlement={'effective_roles':['MCP_Admin']})
 def test_rejects_raw_classification_dict(self):
  with self.assertRaises(PermissionError):self.binding(classification={'label':'E1'})
 def test_rejects_raw_provider_dict(self):
  with self.assertRaises(PermissionError):self.binding(providers={'available_routes':['EXTERNAL_FM']})
 def test_empty_fresh_roles(self):
  p=self.principal()
  with self.assertRaises(PermissionError):self.binding(entitlement=FreshEntitlement(p,frozenset(),0.0))
 def test_cannot_escalate_roles_from_snapshot(self):
  p=self.principal()
  with self.assertRaises(PermissionError):self.binding(entitlement=FreshEntitlement(p,frozenset({'MCP_Admin'}),0.0))
 def test_reject_app_only(self):
  p=self.principal(identity_kind='app')
  with self.assertRaises(PermissionError):self.binding(entitlement=FreshEntitlement(p,frozenset({'MCP_Reader'}),0.0))
 def test_reject_invalid_label_authority(self):
  with self.assertRaises(PermissionError):self.binding(classification=TrustedClassification(DataClassification.E7,'random','ref'))
 def test_no_secrets_in_wire(self):
  wire=self.decision();value=canonical_json(wire)
  self.assertNotIn('principal',value);self.assertNotIn('Authorization',value)
  self.assertEqual(wire.schema_version,CONTRACT_VERSION)
 def test_canonical_roundtrip(self):
  wire=self.decision();self.assertEqual(read_decision_wire(canonical_json(wire)),wire)
 def test_policy_digest_deterministic(self):
  original=policy_digest(self.org)
  self.assertEqual(original,policy_digest(OrganizationPolicy.model_validate_json(self.org.model_dump_json())))
  self.assertEqual(len(original),64)
 def test_policy_digest_changes(self):
  payload=self.org.model_dump(mode='json');payload['version']='camcp4-dev-v2'
  self.assertNotEqual(policy_digest(self.org),policy_digest(OrganizationPolicy.model_validate(payload)))
 def test_invalid_wire_version_rejected(self):
  data=self.decision().model_dump();data['schema_version']='camcp.agent-ii.v99'
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_invalid_selected_denied(self):
  data=self.decision().model_dump();data['effect']='DENY'
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_selected_route_in_considered(self):
  data=self.decision().model_dump();data['considered_routes']=()
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_restrict_obligation_required(self):
  data=self.decision().model_dump();data['obligations']=()
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_reject_duplicate_obligations(self):
  data=self.decision().model_dump();data['obligations']=('AUDIT_DECISION','AUDIT_DECISION')
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_wire_extra_rejected(self):
  data=self.decision().model_dump();data['raw_token']='secret'
  with self.assertRaises(ValidationError):DecisionWireV1.model_validate(data)
 def test_wire_immutable(self):
  with self.assertRaises(ValidationError):self.decision().effect=PolicyEffect.ALLOW
 def test_disallow_untrusted_model_encoding(self):
  with self.assertRaises(TypeError):canonical_json(self.intent())
 def test_bad_payload_limit(self):
  with self.assertRaises(ValueError):read_decision_wire('a'*32769)
 def test_snapshot_isolated_from_nested_dict_mutation(self):
  snapshot=ApprovedPolicySnapshot.from_approved_policy(self.org)
  original=snapshot.load().tool_capabilities['CAMCPDemo___whoami']
  self.org.tool_capabilities['CAMCPDemo___whoami']=frozenset({'WRONG'})
  try:
   self.assertEqual(snapshot.load().tool_capabilities['CAMCPDemo___whoami'],original)
  finally:
   self.org.tool_capabilities['CAMCPDemo___whoami']=original
 def test_snapshot_tamper_detected(self):
  snapshot=ApprovedPolicySnapshot.from_approved_policy(self.org)
  changed=ApprovedPolicySnapshot(snapshot.canonical_payload+' ',snapshot.sha256_hex)
  with self.assertRaises(PermissionError):changed.load()
 def test_snapshot_is_frozen(self):
  from dataclasses import FrozenInstanceError
  snapshot=ApprovedPolicySnapshot.from_approved_policy(self.org)
  with self.assertRaises(FrozenInstanceError):snapshot.sha256_hex='bad'
 def test_schema_export_offline(self):
  manifest=generate(ROOT)
  self.assertFalse(manifest['gateway_policy_enforced_live']);self.assertEqual(manifest['execution_mode'],'OFFLINE_SCHEMA_ONLY')
  self.assertIn('decision_wire_v1',manifest['schemas']);self.assertEqual(len(manifest['organization_policy_sha256']),64)
if __name__=='__main__':unittest.main()
