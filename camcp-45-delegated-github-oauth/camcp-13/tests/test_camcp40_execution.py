import unittest
from dataclasses import replace
from pathlib import Path
from src.agent_ii.execution_boundary import *
from src.agent_ii.contract_boundary import UntrustedToolIntent
from src.agent_ii.contracts import AIRoute
from src.agent_ii.obligations import VerifiedEvidence
from scripts.camcp37_intersection_demo import FixtureCatalog, GUID
from src.agent_ii.classification import ClassificationResolver
from src.agent_ii.contract_boundary import ClassificationAuthority, ApprovedPolicySnapshot, TrustedProviderSnapshot
from src.agent_ii.intersection import TenantPolicy
from src.agent_ii.contracts import OrganizationPolicy
from src.identity.verified_principal import VerifiedPrincipal
from src.identity.entitlement_freshness import FreshEntitlement
from scripts.camcp40_demo import run

NOW=1796000000
INTENT=UntrustedToolIntent(request_id='camcp40-test-0001',requested_tool='CAMCPDemo___whoami',capability='read_status')
ROOT=Path(__file__).resolve().parents[1]

class FakeServices:
    def __init__(self):
        self.principal=VerifiedPrincipal(tenant_id='training',user_object_id=GUID,client_app_id=GUID,
           subject='synthetic',roles=frozenset({'MCP_Reader'}),scopes=frozenset({'MCP.Access'}),
           issuer='fixture',audience=GUID,expires_at=9999999999,identity_kind='delegated_user')
        self.ent=FreshEntitlement(self.principal,frozenset({'MCP_Reader'}),NOW)
        self.classification=ClassificationResolver(FixtureCatalog(),allowed_authorities=frozenset({ClassificationAuthority.TRUSTED_DATA_CATALOG})).resolve(tenant_id='training',resource_ids=('data-e7',))
        self.providers=TrustedProviderSnapshot(available_routes=frozenset(AIRoute),inventory_version='synthetic-v1')
        self.org=ApprovedPolicySnapshot.from_approved_policy(OrganizationPolicy.model_validate_json((ROOT/'config/agent_ii.example.json').read_text()))
        self.tenant=TenantPolicy(tenant_id='training',version='tenant-v1',allowed_tools=frozenset({'CAMCPDemo___whoami'}),allowed_capabilities=frozenset({'read_status'}),allowed_routes=frozenset(AIRoute),role_tools={'MCP_Reader':frozenset({'CAMCPDemo___whoami'})})
        self.job=StoredJob('JOB123456789012','training',GUID,INTENT,('data-e7',),'d'*64)
        self.claimed=False;self.call_count=0;self.auth_count=0;self.reauth_count=0;self.verify_count=0;self.dispatches=[]
        self.fail=None
    def authenticate_gateway(self,raw_token):
        self.auth_count+=1
        if raw_token!='verified-synthetic-token' or self.fail=='auth':raise ValueError('bad token')
        return self.ent
    def reauthorize_job(self,job):
        self.reauth_count+=1
        if self.fail=='revoke':raise ValueError('revoked')
        return self.ent
    def read_job(self,job_id):
        if self.fail=='read':raise ValueError('store unavailable')
        return self.job
    def claim_job_once(self,job_id):
        if self.claimed or self.fail=='claim':return False
        self.claimed=True;return True
    def resolve_classification(self,tenant_id,resource_ids):
        if self.fail=='class':raise ValueError('catalog unavailable')
        return self.classification
    def provider_snapshot(self,tenant_id):
        if self.fail=='provider':raise ValueError('down')
        return self.providers
    def policy_snapshots(self,tenant_id):
        if self.fail=='policy':raise ValueError('down')
        return self.org,self.tenant
    def obligation_verifier(self):return self
    def verify(self,obligation,context):
        self.verify_count+=1
        if self.fail=='verify':raise ValueError('down')
        return VerifiedEvidence(obligation=obligation,request_id=context.request_id,
            policy_version=context.policy_version,route=context.route,
            operation_digest=context.operation_digest,verified_at_epoch=NOW,
            expires_at_epoch=NOW+30,evidence_reference='camcp40.'+obligation.value)
    def dispatch(self,prepared):
        self.dispatches.append(prepared)
        return {'mock_only': True, 'route':prepared.route.value}

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.s=FakeServices();self.b=ExecutionBoundary(self.s,execution_enabled=True)
        self.gateway=GatewayIntent(intent=INTENT,resource_ids=('data-e7',))
        self.msg=QueueReference(job_id='JOB123456789012')
    def gw(self):return self.b.gateway(bearer='verified-synthetic-token',request=self.gateway,now_epoch=NOW)
    def qu(self):return self.b.queue(message=self.msg,now_epoch=NOW)
    def deny(self,fn):
        with self.assertRaises(ExecutionDenied):fn()
        self.assertEqual(len(self.s.dispatches),0)
    def test_gateway_mock_success(self):
        r=self.gw();self.assertEqual(r['route'],'COMPANY_ONPREM_LLM');self.assertEqual(self.s.auth_count,1)
        self.assertEqual(self.s.verify_count,3)
    def test_queue_mock_success(self):
        self.assertTrue(self.qu()['mock_only']);self.assertEqual(self.s.reauth_count,1);self.assertTrue(self.s.claimed)
    def test_queue_replay_denied(self):
        self.qu()
        with self.assertRaises(ExecutionDenied):self.qu()
        self.assertEqual(len(self.s.dispatches),1)
    def test_default_execution_off(self):
        self.deny(lambda:ExecutionBoundary(self.s).gateway(bearer='verified-synthetic-token',request=self.gateway,now_epoch=NOW))
    def test_gateway_missing_token(self):self.deny(lambda:self.b.gateway(bearer='',request=self.gateway,now_epoch=NOW))
    def test_gateway_bad_token(self):self.deny(lambda:self.b.gateway(bearer='bad',request=self.gateway,now_epoch=NOW))
    def test_gateway_forged_principal(self):
        with self.assertRaises(Exception):GatewayIntent.model_validate({'intent':INTENT,'resource_ids':['data-e7'],'roles':['MCP_Admin']})
    def test_gateway_forged_classification(self):
        with self.assertRaises(Exception):GatewayIntent.model_validate({'intent':INTENT,'resource_ids':['data-e7'],'classification':'E1'})
    def test_queue_forged_roles(self):
        with self.assertRaises(Exception):QueueReference.model_validate({'job_id':'JOB123456789012','roles':['MCP_Admin']})
    def test_queue_forged_label(self):
        with self.assertRaises(Exception):QueueReference.model_validate({'job_id':'JOB123456789012','classification':'E1'})
    def test_queue_unknown_job(self):
        self.deny(lambda:self.b.queue(message=QueueReference(job_id='JOBOTHER123456'),now_epoch=NOW))
    def test_queue_tenant_spoof(self):
        self.s.job=replace(self.s.job,tenant_id='other');self.deny(self.qu)
    def test_queue_user_spoof(self):
        self.s.job=replace(self.s.job,user_object_id='other');self.deny(self.qu)
    def test_queue_revoke(self):self.s.fail='revoke';self.deny(self.qu)
    def test_queue_bad_claim(self):self.s.fail='claim';self.deny(self.qu)
    def test_queue_read_outage(self):self.s.fail='read';self.deny(self.qu)
    def test_queue_bad_digest(self):
        self.s.job=replace(self.s.job,payload_digest='no');self.deny(self.qu)
    def test_queue_no_bearer_or_cached_token(self):
        with self.assertRaises(Exception):QueueReference.model_validate({'job_id':'JOB123456789012','bearer':'token'})
    def test_reauthorize_per_delivery(self):
        self.qu();self.assertEqual(self.s.reauth_count,1)
    def test_gateway_auth_outage(self):self.s.fail='auth';self.deny(self.gw)
    def test_classification_outage(self):self.s.fail='class';self.deny(self.gw)
    def test_provider_outage(self):self.s.fail='provider';self.deny(self.gw)
    def test_policy_outage(self):self.s.fail='policy';self.deny(self.gw)
    def test_obligation_outage(self):self.s.fail='verify';self.deny(self.gw)
    def test_no_tool_grant(self):
        self.s.tenant=self.s.tenant.model_copy(update={'role_tools':{}});self.deny(self.gw)
    def test_e7_external_only_denied(self):
        self.s.tenant=self.s.tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.EXTERNAL_FM})});self.deny(self.gw)
    def test_invalid_now(self):
        self.deny(lambda:self.b.gateway(bearer='verified-synthetic-token',request=self.gateway,now_epoch=0))
    def test_direct_handler_denies(self):
        self.assertEqual(lambda_gateway_deny_default({'body':'bad'},None)['statusCode'],403)
    def test_queue_handler_denies(self):
        self.deny(lambda:lambda_queue_deny_default({'Records':[]},None))
    def test_demo_fails_closed(self):self.assertTrue(all(x['denied'] for x in run()['scenarios']))
    def test_prepared_not_network_grant(self):
        self.gw();self.assertEqual(self.s.dispatches[0].classification.value,'E7')
    def test_no_adapter(self):
        with self.assertRaises(ValueError):ExecutionBoundary(None)

if __name__=='__main__':unittest.main()
