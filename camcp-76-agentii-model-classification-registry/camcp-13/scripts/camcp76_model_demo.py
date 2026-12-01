"""CAMCP-76 offline model governance demonstrations. No LLM or cloud access."""
import argparse,json
from pathlib import Path
from src.orchestration.model_registry import ModelPolicyDenied, review_model_route, Classification
from tests.test_camcp76_model_registry import intent,policy,registry,model,Models,NOW
from tests.test_camcp9_routing import Source,route

def run():
    results=[]
    def case(name, expected, fn):
        try:
            out=fn()
            observed="REVIEW_ONLY" if not out.execution_permitted else "UNSAFE_EXECUTION"
        except ModelPolicyDenied:
            observed="DENIED"
        results.append({"scenario":name,"expected":expected,"observed":observed,"passed":observed==expected})
    def assess(*, i=None,p=None,r=None,routekw=None):
        return review_model_route(i or intent(),Source(route(**(routekw or {}))),Models(p,r),now_epoch=NOW)
    case("pinned_model_review","REVIEW_ONLY",lambda:assess())
    case("direct_mcp_zero_inference","REVIEW_ONLY",lambda:assess(i=intent(False)))
    case("restricted_classification","DENIED",lambda:assess(p=policy(classification=Classification.RESTRICTED),routekw={"classification":Classification.RESTRICTED}))
    case("wrong_residency_region","DENIED",lambda:assess(p=policy(data_residency_region="us-west-2")))
    case("model_not_reviewed","DENIED",lambda:assess(r=registry(entries=(model(reviewed=False),))))
    case("unsafe_model_logging","DENIED",lambda:assess(r=registry(entries=(model(logging_safe=False),))))
    case("expired_identity_evidence","DENIED",lambda:assess(p=policy(observed_epoch=NOW-10)))
    case("revoked_entitlement","DENIED",lambda:assess(p=policy(revoked=True)))
    case("cedar_not_enforcing","DENIED",lambda:assess(p=policy(cedar_enforce=False)))
    case("cost_budget_exceeded","DENIED",lambda:assess(p=policy(max_cost_microusd=1500000)))
    case("unknown_fallback_model","DENIED",lambda:assess(p=policy(fallback_order=("unknown_model",))))
    case("cross_tenant_policy","DENIED",lambda:assess(p=policy(tenant_id="other_tenant"),r=registry(tenant_id="other_tenant")))
    case("unapproved_prod_environment","DENIED",lambda:assess(p=policy(environment="PROD"),routekw={"environment":"PROD"}))
    case("provider_credential_unavailable","DENIED",lambda:assess(p=policy(broker_user_bound=False)))
    return {"story":"CAMCP-76","mode":"OFFLINE_SIMULATED","llm_called":False,"mcp_called":False,
        "cloud_called":False,"live_security_verified":False,"scenarios":results,
        "passed":sum(x['passed'] for x in results),"total":len(results)}

def main():
    a=argparse.ArgumentParser();a.add_argument('--out',default='evidence/camcp76-offline.json');args=a.parse_args()
    result=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-76 OFFLINE {result['passed']}/{result['total']} PASS; AWS/LLM/MCP calls: NONE")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
