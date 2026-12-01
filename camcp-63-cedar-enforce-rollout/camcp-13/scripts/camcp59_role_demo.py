"""CAMCP-59 synthetic role and target matrix demonstration; no cloud connection."""
import argparse,json
from tests.test_camcp59_roles import N,R,D,A,Source,claims,intent
from src.agent_ii.cedar_role_contract import review_role_action,Action,PolicyDenied

def run():
    scenarios=[('Reader reads',R,Action.READ_FILE,True),('Reader pushes',R,Action.PUSH_FILES,False),
      ('Developer branches',D,Action.CREATE_BRANCH,True),('Developer deletes',D,Action.DELETE_FILE,False),
      ('Admin delete eligible with later approval',A,Action.DELETE_FILE,True),
      ('Admin repo search',A,Action.SEARCH_REPOSITORIES,False),
      ('Reader revoked',R,Action.READ_FILE,False),('User role missing',R,Action.READ_FILE,False)]
    results=[]
    for name,role,action,expected in scenarios:
        s=Source(c=claims(app_role_ids=(role,),revoked=name=='Reader revoked'))
        if name=='User role missing':s.c=claims(app_role_ids=('10000000-0000-4000-8000-000000000099',))
        try:result=review_role_action(intent(action=action),s,now_epoch=N);eligible=True
        except PolicyDenied:result=None;eligible=False
        results.append({'scenario':name,'expected_eligibility':expected,'observed_eligibility':eligible,'passed':eligible==expected,
         'execution_authorized':False,'offline_only':True})
    return {'classification':'OFFLINE_SIMULATED','live_cedar_validated':False,'production_certified':False,
      'passed':sum(x['passed'] for x in results),'total':len(results),'scenarios':results}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--out',required=True);args=parser.parse_args()
    result=run();from pathlib import Path
    f=Path(args.out);f.parent.mkdir(parents=True,exist_ok=True);f.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-59 OFFLINE_SIMULATED: {result['passed']}/{result['total']} PASS; no cloud authorization")
    raise SystemExit(0 if result['passed']==result['total'] else 2)
