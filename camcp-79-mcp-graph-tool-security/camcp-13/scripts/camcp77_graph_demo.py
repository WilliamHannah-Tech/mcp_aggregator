"""CAMCP-77 deterministic offline review-graph demo. No MCP/LLM/AWS calls."""
from __future__ import annotations
import argparse,json,pathlib
from src.orchestration.bounded_graph import BoundedGraphReview,GraphExecutionDenied
from tests.test_camcp77_bounded_graph import StubGraphBuilder
from tests.test_camcp75_graph_contract import req,plan,PlanSource,step,tool
from tests.test_camcp9_routing import Source,route,NOW


def cases():
    scenarios=[]
    def run(name, planning=True, r=None, p=None,deny=False):
        try:
            outcome=BoundedGraphReview(req(planning),Source(r or route()),PlanSource(p or plan()),
              now_epoch=NOW,graph_builder_factory=StubGraphBuilder).review()
            passed=not deny and outcome.execution_permitted is False and outcome.mcp_invoked is False
        except GraphExecutionDenied:
            passed=deny
        scenarios.append({'case':name,'outcome':'PASS' if passed else 'FAIL','mode':'OFFLINE_SIMULATED'})
    run('direct_no_graph',planning=False)
    run('bounded_graph_read')
    run('no_cedar_permit',r=route(cedar_permit=False),deny=True)
    run('log_only_engine',r=route(cedar_mode='LOG_ONLY'),deny=True)
    run('revoked_user',r=route(revoked=True),deny=True)
    run('missing_oauth',r=route(oauth_user_bound=False),deny=True)
    run('model_unapproved',r=route(allow_graph_planning=False),deny=True)
    run('invalid_plan',p=plan(model_output_validated=False),deny=True)
    run('wrong_tool_step',p=plan(steps=(step(tool='delete_file'),)),deny=True)
    run('changed_args',p=plan(steps=(step(args_sha256='b'*64),)),deny=True)
    run('stale_policy',p=plan(policy_revision=99),deny=True)
    run('write_binding',p=plan(permitted_tools=(tool(write_operation=True),)),deny=True)
    run('wrong_dependence',p=plan(steps=(step(depends_on=('Later_123',)),)),deny=True)
    run('classification_escalation',r=route(classification=__import__('src.orchestration.route_foundation',fromlist=['Classification']).Classification.RESTRICTED),deny=True)
    return scenarios

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',required=True);a=ap.parse_args()
    output={'schema':'camcp77.graph-offline.v1','mode':'OFFLINE_SIMULATED',
      'langgraph_installed':False,'real_stategraph_invoked':False,
      'llm_invoked':False,'mcp_invoked':False,'aws_invoked':False,
      'cases':cases()}
    output['passed']=sum(c['outcome']=='PASS' for c in output['cases'])
    output['total']=len(output['cases']);out=pathlib.Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(output,indent=2)+'\n')
    print(f"CAMCP-77 OFFLINE_SIMULATED {output['passed']}/{output['total']} PASS; no real LangGraph, LLM, MCP or AWS calls")
    if output['passed']!=output['total']:raise SystemExit(1)
if __name__=='__main__':main()
