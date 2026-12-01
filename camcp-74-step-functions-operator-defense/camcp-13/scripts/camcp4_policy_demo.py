"""Offline-only deterministic scenario exercise. No AWS/Entra access."""
import argparse,json
from pathlib import Path
from src.agent_ii.contracts import OrganizationPolicy, PolicyRequest, DataClassification, UserRoutePreference, AIRoute, FallbackStrategy
from src.agent_ii.engine import evaluate

def run():
    ap=argparse.ArgumentParser()
    ap.add_argument("--policy",default="config/agent_ii.example.json")
    ap.add_argument("--out",default="evidence/camcp4-offline.json")
    args=ap.parse_args()
    org=OrganizationPolicy.model_validate_json(Path(args.policy).read_text())
    cases=[
      ("E6_EXPLICIT_EXTERNAL",DataClassification.E6,AIRoute.EXTERNAL_FM,FallbackStrategy.NONE),
      ("E7_EXTERNAL_DENIED",DataClassification.E7,AIRoute.EXTERNAL_FM,FallbackStrategy.NONE),
      ("E8_EXTERNAL_DENIED",DataClassification.E8,AIRoute.EXTERNAL_FM,FallbackStrategy.NONE),
      ("E9_ONPREM",DataClassification.E9,AIRoute.COMPANY_ONPREM_LLM,FallbackStrategy.NONE),
      ("E7_EXTERNAL_FALLBACK",DataClassification.E7,AIRoute.EXTERNAL_FM,FallbackStrategy.NEXT_VIABLE),
    ]
    outputs=[]
    for i,(label,classification,preferred,fallback) in enumerate(cases,1):
      req=PolicyRequest(request_id=f"CAMCP4_case_{i}",verified_principal_id="verified-demo-1",effective_roles=frozenset({"MCP_Reader"}),classification=classification,
       requested_tool="CAMCPDemo___whoami",capability="read_status",preferred_route=preferred,
       fallback=fallback,available_routes=frozenset(AIRoute))
      dec=evaluate(req,org)
      outputs.append({"scenario":label,"effect":dec.effect.value,"routing_status":dec.routing_status.value,
                      "selected_route":dec.selected_route.value if dec.selected_route else None,
                      "reason_code":dec.reason_code,"obligations":list(dec.obligations),"policy_version":dec.policy_version})
    output={"mode":"OFFLINE_SIMULATED","live_aws_tested":False,"live_gateway_enforcement":False,"policy_version":org.version,"decisions":outputs}
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(output,indent=2)+"\n");print(json.dumps(output,indent=2))
if __name__=="__main__":run()
