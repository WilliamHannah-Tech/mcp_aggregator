"""CAMCP-52 offline only. Synthetic identifiers, schema and provider receipt."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from tests.test_camcp52_registration import fixtures, GATEWAY, PROVIDER, NOW
from src.mcp_trust.github_registration import review_github_registration
from src.mcp_trust.registry import TrustDenied


def exercise():
    cases=[]
    scenarios=[('approved-coherent-review','REVIEW',{}),
        ('wrong-tenant','DENY',{'tenant_id':'tenant_456'}),
        ('wrong-gateway','DENY',{'expected_gateway_arn':GATEWAY.replace('abc123456','abc999999')}),
        ('provider-substitution','DENY',{'provider_receipt':{'provider_arn':PROVIDER.replace('github-1','github-2')}}),
        ('missing-callback-registration','DENY',{'provider_receipt':{'callback_registered_exactly':False}}),
        ('catalog-drift','DENY',{'approved_catalog':{'registry_revision':2}}),
        ('consent-pending-sync','DENY',{'discovered_catalog':{'status':'CREATE_PENDING_AUTH'}})]
    for label,expected,mods in scenarios:
        data=fixtures()
        for field,delta in mods.items():
            data[field] = data[field].model_copy(update=delta) if isinstance(delta,dict) else delta
        try:
            result=review_github_registration(**data)
            observed='REVIEW' if result.mode=='REVIEW_ONLY' and not result.permitted_to_execute else 'UNEXPECTED'
        except TrustDenied:
            observed='DENY'
        cases.append({'case':label,'expected':expected,'observed':observed,'status':'PASS' if expected==observed else 'FAIL'})
    return {'story':'CAMCP-52','execution_mode':'OFFLINE_SIMULATED','live_aws_tested':False,
        'live_github_tested':False,'github_oauth_consent_verified':False,
        'total':len(cases),'passed':sum(c['status']=='PASS' for c in cases),'cases':cases}


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp52-offline.json');args=p.parse_args()
    out=exercise();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({'mode':out['execution_mode'],'passed':out['passed'],'total':out['total'],'out':str(path)}))
    return 0 if out['passed']==out['total'] else 1
if __name__=='__main__':raise SystemExit(main())
