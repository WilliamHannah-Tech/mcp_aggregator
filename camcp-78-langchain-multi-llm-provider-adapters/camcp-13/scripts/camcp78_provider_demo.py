"""CAMCP-78 adversarial provider routing demonstration; no real SDK clients."""
import argparse,json
from pathlib import Path
from src.orchestration.provider_adapters import ProviderDenied,review_provider
from tests.test_camcp78_provider_adapters import request,second,local
from tests.test_camcp76_model_registry import policy,registry,model,Models,NOW
from tests.test_camcp9_routing import Source,route
from src.orchestration.route_foundation import Classification

def run():
    rows=[]
    def case(name,expected,fn):
        try:
            r=fn()
            observed='REVIEW_ONLY' if not r.execution_permitted and not r.llm_invoked else 'UNSAFE'
        except ProviderDenied: observed='DENIED'
        rows.append({'scenario':name,'expected':expected,'observed':observed,'passed':observed==expected})
    def review(*,i=None,p=None,r=None):
        return review_provider(i if i is not None else request(),Source(route()),Models(p,r),now_epoch=NOW)
    case('review_pinned_bedrock_recipe','REVIEW_ONLY',lambda:review())
    case('direct_mcp_no_provider_read','REVIEW_ONLY',lambda:review(i=request(False)))
    case('review_vertex_fallback','REVIEW_ONLY',lambda:review(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second()))))
    case('review_local_fallback','REVIEW_ONLY',lambda:review(p=policy(fallback_order=('ollama_reviewed',)),r=registry(entries=(model(),local()))))
    case('unlisted_fallback','DENIED',lambda:review(p=policy(fallback_order=('ghost_model',))))
    case('fallback_classification_downgrade','DENIED',lambda:review(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(max_classification=Classification.PUBLIC)))))
    case('fallback_region_downgrade','DENIED',lambda:review(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(deployment_region='us-west-2')))))
    case('fallback_unreviewed','DENIED',lambda:review(p=policy(fallback_order=('vertex_reviewed',)),r=registry(entries=(model(),second(reviewed=False)))))
    case('provider_outage','DENIED',lambda:review(p=policy(policy_service_healthy=False)))
    case('cedar_not_enforcing','DENIED',lambda:review(p=policy(cedar_enforce=False)))
    case('identity_revoked','DENIED',lambda:review(p=policy(revoked=True)))
    case('no_user_bound_broker','DENIED',lambda:review(p=policy(broker_user_bound=False)))
    case('over_budget','DENIED',lambda:review(p=policy(max_cost_microusd=1500000)))
    case('user_forged_model','DENIED',lambda:review(i=request().model_copy(update={'provider':'evil'})))
    case('forged_nested_registry','DENIED',lambda:review(r=registry(entries=(model().model_copy(update={'api_key':'secret'}),))))
    return {'story':'CAMCP-78','mode':'OFFLINE_SIMULATED','cloud_called':False,'langchain_imported':False,
      'model_client_created':False,'llm_called':False,'live_security_verified':False,'scenarios':rows,
      'passed':sum(x['passed'] for x in rows),'total':len(rows)}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='evidence/camcp78-offline.json');a=parser.parse_args()
    result=run();p=Path(a.out);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(result,indent=2)+'\n')
    print('CAMCP-78 OFFLINE %d/%d PASS; MODEL CLIENTS/LLM/AWS/GCP: NONE'%(result['passed'],result['total']))
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
