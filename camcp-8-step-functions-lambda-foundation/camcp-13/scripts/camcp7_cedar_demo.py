"""Offline CAMCP-7 role matrix, never calls AWS or validates Cedar runtime."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from tests.test_camcp7_cedar_rbac import NOW, Source, actor, resource, approval, intent
from src.agent_ii.cedar_rbac import Action,Role,PolicyDenied,evaluate_policy

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp7-offline.json');args=p.parse_args()
    scenarios=[
        ('reader_can_read',False,intent(),Source()),
        ('reader_cannot_push',True,intent(action=Action.PUSH_FILES),Source()),
        ('developer_push_without_approval',True,intent(action=Action.PUSH_FILES),Source(p=actor(roles=(Role.DEVELOPER,)))),
        ('developer_push_with_approval_metadata',False,intent(action=Action.PUSH_FILES),Source(p=actor(roles=(Role.DEVELOPER,)),a=approval(intent(action=Action.PUSH_FILES)))),
        ('admin_delete_without_approval',True,intent(action=Action.DELETE_FILE),Source(p=actor(roles=(Role.ADMIN,)))),
        ('cross_repo_deny',True,intent(repo='OtherRepo'),Source()),
        ('log_only_not_enforcement',True,intent(),Source(mode='LOG_ONLY')),
        ('policy_service_outage',True,intent(),Source(healthy=False)),
        ('revoked_user',True,intent(),Source(p=actor(revoked=True))),
    ]
    outcomes=[]
    for name,should_deny,i,source in scenarios:
        try: r=evaluate_policy(i,source,now_epoch=NOW);actual='REVIEW_ONLY';success=(not should_deny and not r.execution_permitted_by_this_plan)
        except PolicyDenied:actual='DENY';success=should_deny
        outcomes.append({'scenario':name,'expected':'DENY' if should_deny else 'REVIEW_ONLY','observed':actual,'passed':success})
    report={'story':'CAMCP-7','mode':'OFFLINE_SIMULATED','count':len(outcomes),'passed':sum(x['passed'] for x in outcomes),'scenarios':outcomes,'live_cedar_validated':False,'gateway_policy_attached':False,'aws_calls':False,'privileged_approval_consumed':False,'production_certified':False}
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':report['passed'],'count':report['count'],'out':str(out)}))
    if report['passed']!=report['count']:raise SystemExit(1)
if __name__=='__main__':main()
