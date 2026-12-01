import unittest
from pathlib import Path
from pydantic import ValidationError
from src.agent_ii.contracts import *
from src.agent_ii.engine import evaluate,enforce

ROOT=Path(__file__).resolve().parents[1]
class AgentIITest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.org=OrganizationPolicy.model_validate_json((ROOT/'config/agent_ii.example.json').read_text())
    def request(self, classification=DataClassification.E6, **changes):
        fields=dict(request_id='camcp4_test_0001',verified_principal_id='trusted-principal',effective_roles={'MCP_Reader'},
          classification=classification,requested_tool='CAMCPDemo___whoami',capability='read_status',
          preferred_route=None,fallback=FallbackStrategy.NONE,preference=UserRoutePreference.ORGANIZATION_DEFAULT,
          available_routes=set(AIRoute))
        fields.update(changes)
        return PolicyRequest(**fields)
    def test_e6_external_with_explicit_selection(self):
        d=evaluate(self.request(preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.selected_route,AIRoute.EXTERNAL_FM)
    def test_e7_external_forbidden(self):
        d=evaluate(self.request(DataClassification.E7,preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_e8_external_forbidden(self):
        d=evaluate(self.request(DataClassification.E8,preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_e9_external_forbidden(self):
        d=evaluate(self.request(DataClassification.E9,preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_e7_company_cloud(self):
        d=evaluate(self.request(DataClassification.E7,preferred_route=AIRoute.COMPANY_CLOUD_LLM),self.org);self.assertEqual(d.selected_route,AIRoute.COMPANY_CLOUD_LLM)
    def test_e8_cloud_forbidden(self):
        d=evaluate(self.request(DataClassification.E8,preferred_route=AIRoute.COMPANY_CLOUD_LLM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_e9_onprem_restrict(self):
        d=evaluate(self.request(DataClassification.E9,preferred_route=AIRoute.COMPANY_ONPREM_LLM),self.org);self.assertEqual(d.effect,PolicyEffect.RESTRICT)
    def test_restrict_not_execution_permit(self):
        d=evaluate(self.request(DataClassification.E9),self.org)
        with self.assertRaises(PermissionError):enforce(d)
    def test_restrict_requires_all_obligations(self):
        d=evaluate(self.request(DataClassification.E9),self.org);self.assertEqual(enforce(d,frozenset(d.obligations)),AIRoute.COMPANY_ONPREM_LLM)
    def test_onprem_user_preference(self):
        d=evaluate(self.request(preference=UserRoutePreference.ONPREM_ONLY),self.org);self.assertEqual(d.selected_route,AIRoute.COMPANY_ONPREM_LLM)
    def test_company_only_preference_blocks_external(self):
        d=evaluate(self.request(preference=UserRoutePreference.COMPANY_ONLY,preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_no_available_provider(self):
        d=evaluate(self.request(available_routes=set()),self.org);self.assertEqual(d.routing_status,RoutingStatus.NO_VIABLE_ROUTE)
    def test_fallback_to_next_viable(self):
        d=evaluate(self.request(DataClassification.E7,preferred_route=AIRoute.EXTERNAL_FM,fallback=FallbackStrategy.NEXT_VIABLE),self.org);self.assertIn(d.selected_route,{AIRoute.COMPANY_CLOUD_LLM,AIRoute.COMPANY_ONPREM_LLM})
    def test_no_fallback_when_disabled(self):
        d=evaluate(self.request(DataClassification.E7,preferred_route=AIRoute.EXTERNAL_FM),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_unknown_tool_denied(self):
        d=evaluate(self.request(requested_tool='github___delete_repository'),self.org);self.assertEqual(d.reason_code,'TOOL_NOT_IN_INVENTORY')
    def test_unknown_capability_denied(self):
        d=evaluate(self.request(capability='write_repository'),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)
    def test_missing_role_tool_mapping(self):
        changed=self.org.model_copy(update={'role_tools': {'MCP_Reader': frozenset()}})
        d=evaluate(self.request(),changed);self.assertEqual(d.reason_code,'ROLE_TOOL_DENIED')
    def test_unknown_role_rejected(self):
        with self.assertRaises(ValidationError):self.request(effective_roles={'SUPER_ADMIN'})
    def test_extra_fields_rejected(self):
        with self.assertRaises(ValidationError):PolicyRequest(**self.request().model_dump(),is_admin=True)
    def test_immutable_principal_contract(self):
        r=self.request()
        with self.assertRaises(ValidationError):r.classification=DataClassification.E9
    def test_invalid_decision_rejected(self):
        with self.assertRaises(ValidationError):PolicyDecision(policy_version='1',request_id='x',effect=PolicyEffect.DENY,routing_status=RoutingStatus.BLOCKED,selected_route=AIRoute.EXTERNAL_FM,reason_code='x')
    def test_org_tool_binding_is_checked(self):
        bad=self.org.model_dump();bad['tool_capabilities']={'unapproved_tool':['read_status']}
        with self.assertRaises(ValidationError):OrganizationPolicy.model_validate(bad)
    def test_restricted_tool_requires_approval(self):
        org=self.org.model_copy(update={'restricted_tools':frozenset({'CAMCPDemo___whoami'})})
        d=evaluate(self.request(),org);self.assertEqual(d.effect,PolicyEffect.RESTRICT);self.assertIn('REQUIRE_APPROVAL',d.obligations)
    def test_e8_requires_onprem_available(self):
        d=evaluate(self.request(DataClassification.E8,available_routes={AIRoute.COMPANY_CLOUD_LLM}),self.org);self.assertEqual(d.routing_status,RoutingStatus.NO_VIABLE_ROUTE)
    def test_e9_requires_onprem_available(self):
        d=evaluate(self.request(DataClassification.E9,available_routes={AIRoute.EXTERNAL_FM}),self.org);self.assertEqual(d.routing_status,RoutingStatus.NO_VIABLE_ROUTE)
    def test_incompatible_restriction_denied(self):
        d=evaluate(self.request(DataClassification.E9,preference=UserRoutePreference.COMPANY_ONLY,available_routes={AIRoute.COMPANY_CLOUD_LLM}),self.org);self.assertEqual(d.effect,PolicyEffect.DENY)

if __name__=='__main__':unittest.main()
