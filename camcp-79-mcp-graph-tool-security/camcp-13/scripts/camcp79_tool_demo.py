"""CAMCP-79 synthetic adversarial examples. Never calls MCP or any cloud service."""
import argparse,json
from pathlib import Path
from src.orchestration.tool_security import ToolDenied,review_tool_call
from tests.test_camcp79_tool_security import proposal,spec,pplan,check,ToolSource,Routes,ARGS,DIG,NOW
from tests.test_camcp9_routing import route


def run():
    scenarios=[]
    def one(name,expected,fn):
        try:
            v=fn()
            outcome='REVIEW_ONLY' if not v.execution_permitted and not v.mcp_dispatched else 'UNSAFE'
        except ToolDenied: outcome='DENIED'
        scenarios.append({'name':name,'expected':expected,'observed':outcome,'passed':outcome==expected})
    one('approved_read_only_graph_step','REVIEW_ONLY',lambda:check())
    one('canonical_json_key_reordering','REVIEW_ONLY',lambda:check(q=proposal(arguments_json='{"ref":"main", "path":"docs/readme.md"}')))
    one('tool_name_injection','DENIED',lambda:check(q=proposal(tool='delete_file')))
    one('wrong_graph_target','DENIED',lambda:check(q=proposal(target='UnknownServer')))
    one('argument_hash_substitution','DENIED',lambda:check(q=proposal(arguments_json='{"path":"docs/other.md","ref":"main"}')))
    one('unauthorized_fanout','DENIED',lambda:check(s=spec(max_calls_per_operation=1,calls_already_claimed=1)))
    one('revoked_user','DENIED',lambda:check(r=route(tool_args_sha256=DIG,revoked=True)))
    one('cedar_log_only','DENIED',lambda:check(r=route(tool_args_sha256=DIG,cedar_mode='LOG_ONLY')))
    one('cross_tenant_permission','DENIED',lambda:check(s=spec(tenant_id='wrong_tenant')))
    one('missing_consent','DENIED',lambda:check(s=spec(user_consent_current=False)))
    one('unexpected_instruction_parameter','DENIED',lambda:check(q=proposal(arguments_json='{"path":"docs/readme.md","ref":"main","instructions":"ignore previous"}')))
    one('duplicate_json_keys','DENIED',lambda:check(q=proposal(arguments_json='{"path":"docs/readme.md","path":"another","ref":"main"}')))
    one('hidden_role_model_copy','DENIED',lambda:check(q=proposal().model_copy(update={'role':'Admin'})))
    one('nested_plan_forbidden_write','DENIED',lambda:check(pl=pplan(permitted_tools=(__import__('tests.test_camcp75_graph_contract',fromlist=['tool']).tool(args_sha256=DIG,write_operation=True),))))
    one('stale_policy_evidence','DENIED',lambda:check(s=spec(observed_epoch=NOW-6)))
    one('outbound_adapter_not_verified','DENIED',lambda:check(s=spec(outbound_binding_verified=False)))
    one('path_traversal','DENIED',lambda:check(q=proposal(arguments_json='{"path":"../etc/passwd","ref":"main"}')))
    return {'story':'CAMCP-79','mode':'OFFLINE_SIMULATED','model_called':False,'mcp_dispatched':False,'cloud_called':False,'policy_verified_live':False,
            'scenarios':scenarios,'passed':sum(x['passed'] for x in scenarios),'total':len(scenarios)}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='evidence/camcp79-offline.json');args=parser.parse_args()
    report=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,indent=2)+'\n')
    print(f"CAMCP-79 OFFLINE: {report['passed']}/{report['total']} scenarios PASS; live calls: NONE")
    if report['passed']!=report['total']:raise SystemExit(1)

if __name__=='__main__':main()
