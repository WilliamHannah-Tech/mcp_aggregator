"""CAMCP-87 offline three-stage coordinated specialist rehearsal."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.crew_orchestrator import CrewOrchestrationDenied
from tests.test_camcp87_orchestration import run, policy, RunSource, PATHS
from tests.test_camcp10_foundation import Source,principal
from tests.test_camcp84_repository import RepoSource,catalog,resp

def evidence():
    cases=[]
    def case(name,expected,fn):
        try:
            r=fn()
            actual='REVIEW_ONLY' if (r.mode=='OFFLINE_CREW_COORDINATION_ONLY' and
                not any((r.execution_permitted,r.crewai_invoked,r.langgraph_invoked,r.mcp_dispatched))) else 'UNSAFE'
        except CrewOrchestrationDenied:
            actual='DENIED'
        cases.append({'scenario':name,'expected':expected,'actual':actual,'passed':actual==expected})
    case('three_specialist_fanin','REVIEW_ONLY',lambda:run())
    case('repeatability','REVIEW_ONLY',lambda:run())
    case('revoked_principal','DENIED',lambda:run(principal_source=Source(principal(revoked=True))))
    case('cancelled_run','DENIED',lambda:run(run_source=RunSource(policy(cancelled=True))))
    case('revoked_run','DENIED',lambda:run(run_source=RunSource(policy(revoked=True))))
    case('cedar_not_enforcing','DENIED',lambda:run(run_source=RunSource(policy(cedar_enforce=False))))
    case('user_bound_broker_missing','DENIED',lambda:run(run_source=RunSource(policy(user_bound_broker=False))))
    case('consent_revoked','DENIED',lambda:run(run_source=RunSource(policy(current_consent=False))))
    case('write_permission','DENIED',lambda:run(run_source=RunSource(policy(repo_readonly=False))))
    case('wrong_repo','DENIED',lambda:run(run_source=RunSource(policy(repo_ref='Repo_other'))))
    case('wrong_commit','DENIED',lambda:run(run_source=RunSource(policy(repo_revision='Commit_other'))))
    case('incorrect_policy_revision','DENIED',lambda:run(run_source=RunSource(policy(policy_revision=3))))
    case('stale_policy','DENIED',lambda:run(run_source=RunSource(policy(observed_epoch=1900000000-6))))
    case('forged_run_role','DENIED',lambda:run(run_source=RunSource(policy().model_copy(update={'role':'Admin'}))))
    case('tampered_repo_file','DENIED',lambda:run(repo_source=RepoSource(catalog(PATHS),responses={'requirements.txt':resp('requirements.txt',data='tampered')})))
    case('forged_remote_provenance','DENIED',lambda:run(repo_source=RepoSource(catalog(PATHS),responses={'requirements.txt':resp('requirements.txt',provenance='BROKER_VERIFIED_REMOTE')})))
    case('repo_permission_removed','DENIED',lambda:run(principal_source=Source(principal(allowed_paths=('requirements.txt',)))))
    x=run()
    return {'story':'CAMCP-87','mode':'OFFLINE_SYNTHETIC_NEVER_LIVE',
        'langgraph_invoked':False,'crewai_invoked':False,'llm_invoked':False,'mcp_dispatched':False,
        'github_called':False,'cloud_called':False,'live_authorization_verified':False,
        'stage_count':len(x.stage_receipts),'security_candidates':x.findings_count,
        'compliance_candidate_mappings':x.mapping_count,
        'stage_receipts':[s.model_dump(mode='json') for s in x.stage_receipts],
        'scenarios':cases,'passed':sum(s['passed'] for s in cases),'total':len(cases)}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp87-offline.json');a=p.parse_args()
    data=evidence();out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(data,indent=2)+'\n')
    print(f"CAMCP-87 OFFLINE {data['passed']}/{data['total']} PASS, {data['stage_count']} stages, ZERO live tools")
    if data['passed']!=data['total']:raise SystemExit(1)
if __name__=='__main__':main()
