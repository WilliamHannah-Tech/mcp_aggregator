"""CAMCP-83 self-contained, synthetic authorization rehearsals. No remote calls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from src.delegation_enforcement import TaskDenied, review_task
from tests.test_camcp83_tasks import task,broker,ledger,TaskSource,DIG
from tests.test_camcp10_foundation import intent,plan,principal,Source,NOW


def run():
    scenarios=[]
    def record(name, expected, *, t=None,b=None,l=None,p=None):
        try:
            outcome=review_task(t or task(),intent(),plan(),Source(p or principal()),
                                TaskSource(b or broker(),l or ledger()),now_epoch=NOW)
            actual='REVIEW_ONLY' if not outcome.execution_permitted and not outcome.mcp_dispatched else 'UNSAFE'
        except TaskDenied:
            actual='DENIED'
        scenarios.append({'case':name,'expected':expected,'actual':actual,'pass':actual==expected})
    record('authorized_read_scope','REVIEW_ONLY')
    record('expired_broker','DENIED',b=broker(observed_epoch=NOW-6))
    record('revoked_principal','DENIED',p=principal(revoked=True))
    record('cedar_not_enforcing','DENIED',b=broker(cedar_enforce=False))
    record('expired_consent','DENIED',p=principal(consent_current=False))
    record('forged_agent_claim','DENIED',t=task().model_copy(update={'role_admin':True}))
    record('wrong_branch','DENIED',t=task(repo_revision='Commit_other'))
    record('repository_substitution','DENIED',t=task(repo_ref='Repo_other'))
    record('unapproved_path','DENIED',t=task(path='infra/storage.tf'))
    record('unapproved_tool','DENIED',t=task(tool='repo_tree_read'))
    record('cross_user_broker','DENIED',b=broker(subject_ref='Subject_other'))
    record('cross_tenant_broker','DENIED',b=broker(tenant_ref='Tenant_other'))
    record('digest_substitution','DENIED',t=task(argument_sha256='b'*64))
    record('agent_call_budget_exhausted','DENIED',l=ledger(already_claimed_calls=2))
    record('crew_call_budget_exhausted','DENIED',l=ledger(global_claimed_calls=6))
    record('outcome_unknown_requires_reconciliation','DENIED',l=ledger(uncertain_outcome=True))
    record('cancelled_operation','DENIED',l=ledger(cancelled=True))
    record('broker_outage','DENIED',b=broker(broker_healthy=False))
    return {'story':'CAMCP-83','mode':'OFFLINE_SIMULATED','cloud_calls':0,'llm_calls':0,
      'crewai_calls':0,'mcp_dispatches':0,'live_authorization_verified':False,
      'production_certified':False,'total':len(scenarios),
      'passed':sum(x['pass'] for x in scenarios),'scenarios':scenarios}

def main():
    a=argparse.ArgumentParser();a.add_argument('--out',default='evidence/camcp83-offline.json');args=a.parse_args()
    report=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-83 OFFLINE_SIMULATED {report['passed']}/{report['total']} PASS; live calls 0")
    if report['passed']!=report['total']:raise SystemExit(1)
if __name__=='__main__':main()
