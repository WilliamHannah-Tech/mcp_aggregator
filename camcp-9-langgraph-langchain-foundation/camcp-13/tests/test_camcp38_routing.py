"""CAMCP-38: synthetic routing and failover; no network inference."""
import time
import unittest
from dataclasses import replace
from pathlib import Path
from pydantic import ValidationError

from src.agent_ii.contracts import (AIRoute, DataClassification, FallbackStrategy,
                                    OrganizationPolicy, PolicyEffect, RoutingStatus,
                                    UserRoutePreference)
from src.agent_ii.contract_boundary import (ApprovedPolicySnapshot, ClassificationAuthority,
                                            TrustedProviderSnapshot, UntrustedToolIntent)
from src.agent_ii.classification import ClassificationResolver, ClassificationRecord
from src.agent_ii.intersection import IntersectionDenied, TenantPolicy
from src.agent_ii.routing import (ProviderState, TrustedHealthSnapshot, plan_route,
                                  MAX_HEALTH_AGE_SECONDS)
from src.identity.entitlement_freshness import FreshEntitlement
from src.identity.verified_principal import VerifiedPrincipal

ROOT=Path(__file__).resolve().parents[1]
GUID='00000000-0000-4000-8000-000000000001'

class Catalog:
    def __init__(self,label):self.label=label
    def get_record(self,*,tenant_id,resource_id):
        if (tenant_id,resource_id)==('training','item'):
            return ClassificationRecord(tenant_id='training',resource_id='item',label=self.label,
                authority=ClassificationAuthority.TRUSTED_DATA_CATALOG,
                authority_record_id='authority:fixture',revision=1)

class TestRouting38(unittest.TestCase):
    def setUp(self):
        p=VerifiedPrincipal(tenant_id='training',user_object_id=GUID,client_app_id=GUID,
            subject='synthetic',roles=frozenset({'MCP_Reader'}),scopes=frozenset({'MCP.Access'}),
            issuer='synthetic',audience=GUID,expires_at=9999999999,identity_kind='delegated_user')
        self.entitlement=FreshEntitlement(p,frozenset({'MCP_Reader'}),0)
        self.classification=self.classify(DataClassification.E7)
        self.providers=TrustedProviderSnapshot(available_routes=frozenset(AIRoute),inventory_version='inventory-v1')
        self.org=ApprovedPolicySnapshot.from_approved_policy(OrganizationPolicy.model_validate_json(
            (ROOT/'config/agent_ii.example.json').read_text()))
        self.tenant=TenantPolicy(tenant_id='training',version='tenant-v1',
            allowed_tools=frozenset({'CAMCPDemo___whoami'}),allowed_capabilities=frozenset({'read_status'}),
            allowed_routes=frozenset(AIRoute),role_tools={'MCP_Reader':frozenset({'CAMCPDemo___whoami'})})
        self.intent=UntrustedToolIntent(request_id='camcp38-test-01',requested_tool='CAMCPDemo___whoami',
            capability='read_status',fallback=FallbackStrategy.NEXT_VIABLE)
        self.now=1800000000
        self.health=self.mkhealth()
    def classify(self,label):
        return ClassificationResolver(Catalog(label),allowed_authorities=frozenset({
            ClassificationAuthority.TRUSTED_DATA_CATALOG})).resolve(tenant_id='training',resource_ids=('item',))
    def mkhealth(self,**changes):
        states={r:ProviderState.AVAILABLE for r in AIRoute}
        states.update(changes)
        return TrustedHealthSnapshot(inventory_version='inventory-v1',observed_at_epoch=self.now,states=states)
    def run_plan(self,**overrides):
        args=dict(intent=self.intent,entitlement=self.entitlement,classification=self.classification,
            providers=self.providers,health=self.health,organization=self.org,
            tenant_policy=self.tenant,now_epoch=self.now)
        args.update(overrides)
        return plan_route(**args)
    def test_e7_onprem_default(self):
        p=self.run_plan();self.assertEqual(p.decision.selected_route,AIRoute.COMPANY_ONPREM_LLM)
        self.assertEqual(p.decision.effect,PolicyEffect.RESTRICT)
    def test_e7_no_external_candidate(self):
        self.assertNotIn(AIRoute.EXTERNAL_FM,self.run_plan().eligible_routes)
    def test_e7_cloud_fallback_onprem_outage(self):
        health=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE})
        self.assertEqual(self.run_plan(health=health).decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
    def test_e7_external_only_health_denies(self):
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE,AIRoute.COMPANY_CLOUD_LLM:ProviderState.UNAVAILABLE})
        self.assertEqual(self.run_plan(health=h).decision.routing_status,RoutingStatus.NO_VIABLE_ROUTE)
    def test_e8_onprem_only(self):
        p=self.run_plan(classification=self.classify(DataClassification.E8))
        self.assertEqual(p.eligible_routes,(AIRoute.COMPANY_ONPREM_LLM,))
    def test_e8_onprem_down_denies(self):
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE})
        p=self.run_plan(health=h,classification=self.classify(DataClassification.E8))
        self.assertIsNone(p.decision.selected_route)
    def test_e9_onprem_down_denies(self):
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE})
        p=self.run_plan(health=h,classification=self.classify(DataClassification.E9))
        self.assertEqual(p.decision.effect,PolicyEffect.DENY)
    def test_e9_external_preferred_with_fallback_uses_onprem(self):
        intent=self.intent.model_copy(update={'preferred_route':AIRoute.EXTERNAL_FM})
        self.assertEqual(self.run_plan(intent=intent,classification=self.classify(DataClassification.E9)).decision.selected_route,AIRoute.COMPANY_ONPREM_LLM)
    def test_e9_external_preferred_without_fallback_denied(self):
        intent=self.intent.model_copy(update={'preferred_route':AIRoute.EXTERNAL_FM,'fallback':FallbackStrategy.NONE})
        self.assertEqual(self.run_plan(intent=intent,classification=self.classify(DataClassification.E9)).decision.effect,PolicyEffect.DENY)
    def test_explicit_cloud_preference_e7(self):
        i=self.intent.model_copy(update={'preferred_route':AIRoute.COMPANY_CLOUD_LLM})
        self.assertEqual(self.run_plan(intent=i).decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
    def test_retry_after_onprem_failure_e7_selects_cloud(self):
        p=self.run_plan(failed_routes=frozenset({AIRoute.COMPANY_ONPREM_LLM}))
        self.assertEqual(p.decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
        self.assertEqual(p.failed_routes,(AIRoute.COMPANY_ONPREM_LLM,))
    def test_retry_after_onprem_failure_e9_denies(self):
        p=self.run_plan(failed_routes=frozenset({AIRoute.COMPANY_ONPREM_LLM}),classification=self.classify(DataClassification.E9))
        self.assertEqual(p.decision.reason_code,'NO_SAFE_FALLBACK')
    def test_retry_disabled(self):
        i=self.intent.model_copy(update={'fallback':FallbackStrategy.NONE})
        p=self.run_plan(intent=i,failed_routes=frozenset({AIRoute.COMPANY_ONPREM_LLM}))
        self.assertEqual(p.decision.reason_code,'FALLBACK_DISABLED')
    def test_retry_all_failed_denies(self):
        p=self.run_plan(failed_routes=frozenset(AIRoute))
        self.assertEqual(p.decision.reason_code,'NO_SAFE_FALLBACK')
    def test_unknown_provider_down(self):
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNKNOWN})
        self.assertEqual(self.run_plan(health=h).decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
    def test_degraded_provider_not_eligible(self):
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.DEGRADED})
        self.assertNotIn(AIRoute.COMPANY_ONPREM_LLM,self.run_plan(health=h).eligible_routes)
    def test_stale_health_denied(self):
        h=self.health.model_copy(update={'observed_at_epoch':self.now-MAX_HEALTH_AGE_SECONDS-1})
        with self.assertRaises(IntersectionDenied):self.run_plan(health=h)
    def test_fresh_exact_age_accepted(self):
        h=self.health.model_copy(update={'observed_at_epoch':self.now-MAX_HEALTH_AGE_SECONDS})
        self.assertIsNotNone(self.run_plan(health=h).decision.selected_route)
    def test_future_health_denied(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(health=self.health.model_copy(update={'observed_at_epoch':self.now+1}))
    def test_health_inventory_mismatch_denied(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(health=self.health.model_copy(update={'inventory_version':'other'}))
    def test_missing_route_status_rejected(self):
        with self.assertRaises(ValidationError):TrustedHealthSnapshot(inventory_version='v',observed_at_epoch=1,states={AIRoute.EXTERNAL_FM:ProviderState.AVAILABLE})
    def test_client_cannot_submit_health(self):
        with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({**self.intent.model_dump(),'health':{'onprem':'AVAILABLE'}})
    def test_client_cannot_submit_failed_routes(self):
        with self.assertRaises(ValidationError):UntrustedToolIntent.model_validate({**self.intent.model_dump(),'failed_routes':['COMPANY_CLOUD_LLM']})
    def test_bad_failed_routes_rejected(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(failed_routes=frozenset({'EXTERNAL_FM'}))
    def test_tool_denied_by_tenant(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(tenant_policy=self.tenant.model_copy(update={'allowed_tools':frozenset()}))
    def test_role_revoked_denies(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(entitlement=FreshEntitlement(self.entitlement.principal,frozenset(),0))
    def test_cross_tenant_denies(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(classification=replace(self.classification,tenant_id='other'))
    def test_policy_digest_mismatch_denies(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(organization=ApprovedPolicySnapshot(self.org.canonical_payload,'0'*64))
    def test_user_onprem_only_blocks_cloud_fallback(self):
        i=self.intent.model_copy(update={'preference':UserRoutePreference.ONPREM_ONLY})
        h=self.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE})
        self.assertEqual(self.run_plan(intent=i,health=h).decision.effect,PolicyEffect.DENY)
    def test_tenant_cloud_only_blocks_onprem(self):
        t=self.tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.COMPANY_CLOUD_LLM})})
        self.assertEqual(self.run_plan(tenant_policy=t).decision.selected_route,AIRoute.COMPANY_CLOUD_LLM)
    def test_org_external_only_blocks_e9(self):
        original=self.org.load(); org=original.model_copy(update={'allowed_routes':frozenset({AIRoute.EXTERNAL_FM})})
        p=self.run_plan(organization=ApprovedPolicySnapshot.from_approved_policy(org),classification=self.classify(DataClassification.E9))
        self.assertEqual(p.decision.effect,PolicyEffect.DENY)
    def test_untrusted_health_object_denied(self):
        with self.assertRaises(IntersectionDenied):self.run_plan(health={'states':{'COMPANY_ONPREM_LLM':'AVAILABLE'}})
    def test_stale_health_never_auto_fallback(self):
        h=self.health.model_copy(update={'observed_at_epoch':self.now-1000})
        with self.assertRaises(IntersectionDenied):self.run_plan(health=h,failed_routes=frozenset({AIRoute.COMPANY_ONPREM_LLM}))

if __name__=='__main__':unittest.main()
