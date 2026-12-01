"""Synthetic CAMCP-37 reference scenarios; not live authorization evidence."""
import argparse
import json
from pathlib import Path
from dataclasses import replace
from src.agent_ii.contracts import AIRoute, DataClassification, OrganizationPolicy
from src.agent_ii.contract_boundary import UntrustedToolIntent, TrustedProviderSnapshot, ApprovedPolicySnapshot, ClassificationAuthority
from src.agent_ii.classification import ClassificationResolver, ClassificationRecord
from src.agent_ii.intersection import TenantPolicy, intersect, IntersectionDenied
from src.identity.verified_principal import VerifiedPrincipal
from src.identity.entitlement_freshness import FreshEntitlement

ROOT=Path(__file__).resolve().parents[1]
GUID='00000000-0000-4000-8000-000000000001'
class FixtureCatalog:
    def get_record(self,*,tenant_id,resource_id):
        if (tenant_id,resource_id)==('training','data-e7'):
            return ClassificationRecord(tenant_id='training',resource_id='data-e7',label=DataClassification.E7,
                authority=ClassificationAuthority.TRUSTED_DATA_CATALOG,authority_record_id='fixture:record-v1',revision=1)

def generate():
    principal=VerifiedPrincipal(tenant_id='training',user_object_id=GUID,client_app_id=GUID,subject='synthetic',
        roles=frozenset({'MCP_Reader'}),scopes=frozenset({'MCP.Access'}),issuer='fixture',audience=GUID,
        expires_at=9999999999,identity_kind='delegated_user')
    entitlement=FreshEntitlement(principal,frozenset({'MCP_Reader'}),0)
    classification=ClassificationResolver(FixtureCatalog(),allowed_authorities=frozenset({ClassificationAuthority.TRUSTED_DATA_CATALOG})).resolve(tenant_id='training',resource_ids=('data-e7',))
    providers=TrustedProviderSnapshot(available_routes=frozenset(AIRoute),inventory_version='synthetic-v1')
    policy=ApprovedPolicySnapshot.from_approved_policy(OrganizationPolicy.model_validate_json((ROOT/'config/agent_ii.example.json').read_text()))
    tenant=TenantPolicy(tenant_id='training',version='tenant-v1',allowed_tools=frozenset({'CAMCPDemo___whoami'}),
        allowed_capabilities=frozenset({'read_status'}),allowed_routes=frozenset(AIRoute),
        role_tools={'MCP_Reader':frozenset({'CAMCPDemo___whoami'})})
    intent=UntrustedToolIntent(request_id='camcp37-demo-001',requested_tool='CAMCPDemo___whoami',capability='read_status')
    cases=[('valid-e7',{}),('tenant-denied-tool',{'tenant_policy':tenant.model_copy(update={'allowed_tools':frozenset()})}),
           ('e7-external-only',{'tenant_policy':tenant.model_copy(update={'allowed_routes':frozenset({AIRoute.EXTERNAL_FM})})}),
           ('cross-tenant',{'classification':replace(classification,tenant_id='other')}),
           ('missing-role',{'entitlement':FreshEntitlement(principal,frozenset(),0)})]
    reports=[]
    for name, overrides in cases:
        params=dict(intent=intent,entitlement=entitlement,classification=classification,providers=providers,organization=policy,tenant_policy=tenant)
        params.update(overrides)
        try:
            result=intersect(**params)
            reports.append({'scenario':name,'effect':result.decision.effect.value,'route':result.decision.selected_route.value if result.decision.selected_route else None,
                            'reason':result.decision.reason_code,'execution_permitted':False})
        except IntersectionDenied:
            reports.append({'scenario':name,'effect':'DENY','route':None,'reason':'TRUST_BOUNDARY_REJECTED','execution_permitted':False})
    return {'execution_mode':'OFFLINE_SIMULATED','live_enforcement_tested':False,
            'trust_sources':'SYNTHETIC_ONLY','scenarios':reports,
            'note':'RESTRICT obligations not fulfilled. No scenario confers execution permission.'}

def main():
    p=argparse.ArgumentParser(description='CAMCP-37 offline intersection demonstration')
    p.add_argument('--out');a=p.parse_args();data=generate()
    if a.out:
        output=Path(a.out);output.parent.mkdir(parents=True,exist_ok=True);output.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print(json.dumps(data,indent=2,sort_keys=True))
    expected={'valid-e7':'RESTRICT','tenant-denied-tool':'DENY','e7-external-only':'DENY','cross-tenant':'DENY','missing-role':'DENY'}
    if any(s['effect']!=expected[s['scenario']] for s in data['scenarios']):raise SystemExit(2)
if __name__=='__main__':main()
