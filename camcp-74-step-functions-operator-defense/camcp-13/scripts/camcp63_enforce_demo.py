"""CAMCP-63 offline-only rollout simulation. No AWS credentials or network calls."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.agent_ii.cedar_enforce_rollout import RolloutDenied,compile_enforce_plan,validate_sdk_shape
from tests.test_camcp63_rollout import fixture

def main():
    ap=argparse.ArgumentParser(description='CAMCP-63 offline rollout evidence (no AWS calls)')
    ap.add_argument('--out',default='evidence/camcp63-offline.json');a=ap.parse_args()
    baseline=fixture()
    mutations=[
      ('valid_review_only',None,True),
      ('engine_log_only_not_enforcement', (1,{'policy_mode':'ENFORCE'}),False),
      ('policy_schema_findings',(2,{'schema_finding_count':1}),False),
      ('semantic_findings',(2,{'semantic_finding_count':1}),False),
      ('revoked_release_window',(2,{'expires_epoch':999}),False),
      ('wrong_engine',(0,{'engine_arn':baseline[0].engine_arn[:-1]+'8'}),False),
      ('wrong_gateway',(0,{'gateway_id':'othergateway'}),False),
      ('missing_engine',(1,{'policy_engine_arn':None}),False),
      ('reviewer_evidence_invalid',(2,{'reviewer_ref':'bad?reviewer'}),False),
      ('logonly_canary_missing',(2,{'log_only_deny_ref':''}),False),
      ('stale_gateway_snapshot',(1,{'observed_epoch':900}),False),
      ('inactive_policies',(2,{'engine_policies_active':False}),False)
    ]
    cases=[]
    for label, mutation,expected in mutations:
        values=list(fixture())
        if mutation:
            idx,updates=mutation;values[idx]=values[idx].model_copy(update=updates)
        try:
            plan=compile_enforce_plan(*values,now_epoch=1000)
            passed=expected and validate_sdk_shape(plan.aws_update_request) and plan.state=='REVIEW_ONLY' and not plan.actual_gateway_updated
            observed='REVIEW_ONLY'
        except RolloutDenied:
            passed=not expected;observed='DENY'
        cases.append({'case':label,'expected':'REVIEW_ONLY' if expected else 'DENY','observed':observed,'pass':passed})
    output={'mode':'OFFLINE_SIMULATED','aws_update_performed':False,'cedar_schema_validated_by_aws':False,'live_log_only_evidence_verified':False,'live_enforce_verified':False,'production_certified':False,'results':cases,'pass_count':sum(x['pass'] for x in cases),'total':len(cases)}
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps({'mode':output['mode'],'passed':output['pass_count'],'total':output['total'],'out':str(path)}))
    return 0 if all(x['pass'] for x in cases) else 1
if __name__=='__main__':raise SystemExit(main())
