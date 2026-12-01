"""CAMCP-84 offline synthetic repository analysis; never connects to GitHub/MCP."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
from src.repository_specialist import RepoDenied,review_repository
from tests.test_camcp84_repository import (run,RepoSource,catalog,cfile,resp,
    TaskSources,TaskSource,broker,ledger,task,principal,NOW)


def demo():
    scenarios=[]
    def check(name,expected,call):
        try:
            result=call()
            actual='REVIEW_ONLY' if not result.execution_permitted and not result.mcp_dispatched and not result.repo_read_live else 'UNSAFE'
        except RepoDenied:
            actual='DENIED'
        scenarios.append({'scenario':name,'expected':expected,'observed':actual,'passed':actual==expected})
    check('approved_manifest_observation','REVIEW_ONLY',lambda:run())
    check('approved_workflow_observation','REVIEW_ONLY',lambda:run(paths=('.github/workflows/build.yml',)))
    check('unapproved_file','DENIED',lambda:run(tasks=(task(path='infra/storage.tf'),)))
    check('wrong_revision','DENIED',lambda:run(repo=RepoSource(catalog(revision='Commit_wrong'))))
    check('changed_file_content','DENIED',lambda:run(repo=RepoSource(responses={'requirements.txt':resp(data='different')})))
    check('forged_remote_provenance','DENIED',lambda:run(repo=RepoSource(responses={'requirements.txt':resp(provenance='BROKER_VERIFIED_REMOTE')})))
    check('revoked_original_principal','DENIED',lambda:run(prin=principal(revoked=True)))
    check('cedar_not_enforcing','DENIED',lambda:run(prin=principal(cedar_enforce=False)))
    check('catalog_scope_removed','DENIED',lambda:run(repo=RepoSource(catalog(current_repository_scope=False))))
    check('catalog_readonly_removed','DENIED',lambda:run(repo=RepoSource(catalog(current_readonly=False))))
    check('stale_catalog','DENIED',lambda:run(repo=RepoSource(catalog(observed_epoch=NOW-8))))
    check('forged_catalog_extra','DENIED',lambda:run(repo=RepoSource(catalog().model_copy(update={'permission':'Admin'}))))
    check('broker_revoked','DENIED',lambda:run(tsrc=TaskSources({'Task_100':TaskSource(broker(task_ref='Task_100',revoked=True),ledger(task_ref='Task_100'))})))
    check('invalid_extra_metadata','DENIED',lambda:run(repo=RepoSource(responses={'requirements.txt':resp().model_copy(update={'credential':'bad'})})))
    check('wrong_hash_manifest','DENIED',lambda:run(repo=RepoSource(catalog(entries=(cfile(sha256='f'*64),)))))
    check('wrong_tool','DENIED',lambda:run(tasks=(task(tool='repo_tree_read'),)))
    return {'story':'CAMCP-84','mode':'OFFLINE_SYNTHETIC','live_mcp_invoked':False,
        'live_github_read':False,'crewai_invoked':False,'source_security_attested':False,
        'total':len(scenarios),'passed':sum(s['passed'] for s in scenarios),
        'scenarios':scenarios}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp84-offline.json');a=p.parse_args()
    result=demo();path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-84 offline {result['passed']}/{result['total']} PASS | remote Github calls: 0 | MCP calls: 0")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
