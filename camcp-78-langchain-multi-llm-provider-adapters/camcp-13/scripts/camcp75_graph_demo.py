"""Offline graph-plan attack demonstration; zero LangGraph/MCP/LLM calls."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from tests.test_camcp75_graph_contract import req,plan,step,tool,PlanSource
from tests.test_camcp9_routing import Source,route,NOW
from src.orchestration.graph_contract import review_graph,GraphDenied

def main():
 p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp75-offline.json');args=p.parse_args()
 cases=[
  ('direct_no_llm_or_plan',False,None,None,True),
  ('approved_graph_plan',True,None,None,True),
  ('unapproved_plan_tool',True,{'steps':(step(tool='push_files'),)},None,False),
  ('tampered_arguments',True,{'steps':(step(args_sha256='b'*64),)},None,False),
  ('write_tool',True,{'permitted_tools':(tool(write_operation=True),)},None,False),
  ('missing_consent',True,{'permitted_tools':(tool(user_consent_current=False),)},None,False),
  ('wrong_grant_revision',True,{'permitted_tools':(tool(permission_revision=3),)},None,False),
  ('stale_plan',True,{'observed_epoch':NOW-6},None,False),
  ('wrong_selected_model',True,{'model_key':'other_model'},None,False),
  ('unverified_plan',True,{'model_output_validated':False},None,False),
  ('revoked_role',True,None,{'revoked':True},False),
  ('cedar_log_only',True,None,{'cedar_mode':'LOG_ONLY'},False),
  ('wrong_classification',True,None,{'classification':__import__('src.orchestration.route_foundation',fromlist=['Classification']).Classification.RESTRICTED},False),
  ('graph_entitlement_removed',True,None,{'allow_graph_planning':False},False),
 ]
 results=[]
 for name,planning,patch,route_patch,expected in cases:
  ps=PlanSource(plan(**(patch or {})))
  try:
   rv=review_graph(req(planning),Source(route(**(route_patch or {}))),ps,now_epoch=NOW)
   success=True
   assert not rv.tool_execution_allowed and not rv.llm_called and not rv.mcp_called and not rv.graph_executed
   if not planning:assert ps.calls==0 and rv.max_tokens==0 and rv.max_llm_calls==0
   kind=rv.route.value
  except GraphDenied:success=False;kind='DENIED'
  results.append({'scenario':name,'status':'PASS' if success==expected else 'FAIL','route':kind})
 report={'schema':'camcp75.graph-contract-offline.v1','mode':'OFFLINE_SIMULATED','langgraph_executed':False,'llm_called':False,'mcp_called':False,'aws_called':False,'github_called':False,'live_verified':False,'total':len(results),'passed':sum(x['status']=='PASS' for x in results),'scenarios':results}
 path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'total':report['total'],'passed':report['passed'],'out':str(path)}))
 if report['passed']!=report['total']:raise SystemExit(1)
if __name__=='__main__':main()
