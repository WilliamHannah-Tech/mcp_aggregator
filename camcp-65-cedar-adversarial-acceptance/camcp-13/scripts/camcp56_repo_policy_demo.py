"""CAMCP-56 synthetic per-repository MCP authorization tests, no network access."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.github_repo_policy import prepare_repo_read
from src.mcp_trust.registry import TrustDenied
from tests.test_camcp56_repo_policy import NOW, src, approved_grant, intent
from tests.test_camcp55_consent import association, principal


def main():
    parser=argparse.ArgumentParser(description='CAMCP-56 OFFLINE_SIMULATED repo access')
    parser.add_argument('--out',default='evidence/camcp56-offline.json')
    args=parser.parse_args()
    scenarios=[
        ('approved_repo_file_and_main',src(),intent(),True),
        ('other_repo',src(),intent(repo='other-repository'),False),
        ('other_branch',src(),intent(ref='refs/heads/feature'),False),
        ('unapproved_path',src(),intent(path='src/production.py'),False),
        ('other_user',src(grant=approved_grant(subject_id='employee_B')),intent(),False),
        ('revoked_consent',src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),consent_state='REVOKED')),intent(),False),
        ('removed_entitlement',src(p=principal(actor_current=False)),intent(),False),
        ('policy_disabled',src(grant=approved_grant(enabled=False)),intent(),False),
        ('catalog_changed',src(grant=approved_grant(catalog_version='new_catalog2')),intent(),False),
    ]
    rows=[]
    for name, source, request, expected in scenarios:
        try:
            result=prepare_repo_read(execution_ref='execution_1234',intent=request,source=source,now_epoch=NOW)
            got=result.mode=='REVIEW_ONLY' and not result.execution_permitted_by_this_plan
        except TrustDenied:got=False
        rows.append({'name':name,'expected':'REVIEW_ONLY' if expected else 'DENY',
                     'observed':'REVIEW_ONLY' if got else 'DENY','pass':got==expected})
    report={'mode':'OFFLINE_SIMULATED','actual_github_permission_verified':False,
            'live_github_mcp_invocations':0,'live_enterprise_enforcement':'NOT_RUN',
            'total':len(rows),'passed':sum(x['pass'] for x in rows),'cases':rows}
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-56 OFFLINE_SIMULATED {report['passed']}/{report['total']} PASS; live=NOT_RUN; {out}")
    return 0 if report['passed']==report['total'] else 1

if __name__=='__main__':raise SystemExit(main())
