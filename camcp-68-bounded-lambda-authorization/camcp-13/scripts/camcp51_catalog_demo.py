"""CAMCP-51 seven offline security scenarios. No network access or credentials."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.github_catalog import compare_catalog, canonical_schema_hash
from src.mcp_trust.registry import TrustDenied
from tests.test_camcp51_catalog import approved, discovered, tools, NOW


def main():
    p=argparse.ArgumentParser(description='CAMCP-51 OFFLINE_SIMULATED tool catalog checks')
    p.add_argument('--out', default='evidence/camcp51-offline.json')
    args=p.parse_args()
    cases=[
        ('approved_baseline',{}, {},'REVIEW_ONLY'),
        ('added_tool',{}, {'tools':tools()+tools('search_repositories')},'DENY'),
        ('changed_schema',{}, {'tools':tools(schema_hash='f'*64)},'DENY'),
        ('missing_readonly_annotation',{}, {'tools':tools(readonly=False)},'DENY'),
        ('expired_approval',{'expires_epoch':NOW}, {},'DENY'),
        ('wrong_target',{}, {'target_id':'other_mcp'},'DENY'),
        ('missing_tool',{'tools':tools()+tools('search_repositories')}, {},'DENY'),
    ]
    results=[]
    for name,a_kw,d_kw,expected in cases:
        try:
            plan=compare_catalog(approved(**a_kw),discovered(**d_kw),now_epoch=NOW)
            observed=plan.state
        except TrustDenied:
            observed='DENY'
        results.append({'id':name,'expected':expected,'observed':observed,'pass':observed==expected})
    out={'kind':'OFFLINE_SIMULATED','live_github_access_verified':False,
         'live_aws_gateway_verified':False,'execution_permitted':False,
         'cases':results,'passed':sum(x['pass'] for x in results),'total':len(results)}
    target=Path(args.out);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-51 OFFLINE_SIMULATED: {out['passed']}/{out['total']} PASS | live=NOT_RUN | {target}")
    return 0 if out['passed']==out['total'] else 1

if __name__=='__main__':raise SystemExit(main())
