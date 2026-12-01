"""CAMCP-60 synthetic resource-boundary demo; no AWS/GitHub/Entra invocation."""
import argparse
import json
from pathlib import Path
from tests.test_camcp60_resource_context import (N,Source,claims,grant,make_intent)
from src.agent_ii.cedar_rbac import PolicyDenied,Action
from src.agent_ii.cedar_resource_context import review_resource_context,Sensitivity


def run():
    scenarios=[
        ('exact_reader_resource',make_intent(),Source(),True),
        ('unapproved_repo',make_intent(repo='OtherRepo'),Source(),False),
        ('unapproved_file',make_intent(path='private/secrets.md'),Source(),False),
        ('unapproved_ref',make_intent(ref='refs/heads/dev'),Source(),False),
        ('cross_tenant_grant',make_intent(),Source(g=grant(tenant_id='tenant_other')),False),
        ('restricted_sensitivity',make_intent(),Source(g=grant(sensitivity=Sensitivity.RESTRICTED)),False),
        ('revoked_entitlement',make_intent(),Source(c=claims(revoked=True)),False),
        ('policy_outage',make_intent(),Source(healthy=False),False),
        ('developer_write_only_review',make_intent(action=Action.PUSH_FILES),
          Source(i=make_intent(action=Action.PUSH_FILES),g=grant(allowed_actions=(Action.PUSH_FILES,)),c=claims(app_role_ids=('10000000-0000-4000-8000-000000000002',))),True),
    ]
    results=[]
    for name,intent,src,eligible in scenarios:
        try:
            x=review_resource_context(intent,src,now_epoch=N)
            actual=True
            plan={'review_only':x.decision=='OFFLINE_REVIEW_ONLY','requires_approval':x.requires_human_approval,
                  'invocation_permitted':x.invocation_permitted}
        except PolicyDenied:
            actual=False
            plan={'review_only':False,'invocation_permitted':False}
        results.append({'case':name,'expected':'REVIEW_ONLY' if eligible else 'DENY',
                        'observed':'REVIEW_ONLY' if actual else 'DENY','passed':actual==eligible,**plan})
    return {'story':'CAMCP-60','mode':'OFFLINE_SIMULATED','live_cedar_tested':False,
            'live_aws_tested':False,'live_github_tested':False,'production_certified':False,
            'passing':sum(r['passed'] for r in results),'total':len(results),'cases':results}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp60-offline.json');args=p.parse_args()
    result=run();out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-60 OFFLINE_SIMULATED: {result['passing']}/{result['total']} cases PASS; live=False; {out}")
    if result['passing']!=result['total']:raise SystemExit(1)
