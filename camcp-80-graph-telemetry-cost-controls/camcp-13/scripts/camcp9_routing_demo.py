"""CAMCP-9 deterministic offline demo: no providers/tools are invoked."""
from __future__ import annotations
import argparse, json
from pathlib import Path
from tests.test_camcp9_routing import NOW, route, intent, Source
from src.orchestration.route_foundation import select_route, RouteDenied, Classification

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--out",default="evidence/camcp9-offline.json")
    args=ap.parse_args()
    cases=[]
    examples=[
        ("direct_mcp_zero_inference",False,{},True),
        ("graph_planning_review",True,{},True),
        ("reader_no_graph_entitlement",True,{"allow_graph_planning":False},False),
        ("classification_exceeds_model",True,{"classification":Classification.RESTRICTED},False),
        ("prod_not_model_approved",True,{"environment":"PROD"},False),
        ("cedar_log_only",False,{"cedar_mode":"LOG_ONLY"},False),
        ("revoked_role",False,{"revoked":True},False),
        ("unapproved_repo",False,{"repository_scope_allowed":False},False),
        ("consent_missing",False,{"oauth_user_bound":False},False),
        ("model_registry_mismatch",True,{"selected_model_key":"other_model"},False),
        ("source_unavailable",False,{"dependencies_healthy":False},False),
        ("catalog_not_registered",False,{"tool_exactly_registered":False},False),
    ]
    for name,planning,overrides,expected_review in examples:
        try:
            rec=select_route(intent(planning),Source(route(**overrides)),now_epoch=NOW)
            actual=True
            assert not rec.llm_called and not rec.mcp_called and not rec.execution_permitted
            kind=rec.route.value
        except RouteDenied:
            actual=False;kind="DENIED"
        cases.append({"case":name,"result":"PASS" if actual==expected_review else "FAIL","route":kind})
    result={"schema":"camcp9.routing-offline.v1","mode":"OFFLINE_SIMULATED",
            "aws_called":False,"langgraph_executed":False,"langchain_llm_called":False,"mcp_called":False,
            "scenarios":cases,"passed":sum(x["result"]=="PASS" for x in cases),"total":len(cases)}
    f=Path(args.out);f.parent.mkdir(parents=True,exist_ok=True);f.write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"passed":result["passed"],"total":result["total"],"out":str(f)},indent=2))
    if result["passed"]!=result["total"]:raise SystemExit(1)
if __name__=="__main__":main()
