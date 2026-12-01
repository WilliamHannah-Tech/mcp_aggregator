"""CAMCP-40 offline contract demonstration. Never performs live execution."""
import argparse
import json
from pathlib import Path
from src.agent_ii.execution_boundary import GatewayIntent, QueueReference, lambda_gateway_deny_default, lambda_queue_deny_default, ExecutionDenied


def run():
    cases = []
    for label,fn,arg in [
        ('direct_gateway_without_trust', lambda:lambda_gateway_deny_default({},None), None),
        ('queue_without_live_adapter', lambda:lambda_queue_deny_default({},None), None),
        ('forged_queue_principal',lambda:QueueReference.model_validate({'job_id':'JOB123456789012','effective_roles':['MCP_Admin']}),None),
        ('forged_client_label',lambda:GatewayIntent.model_validate({'intent':{'request_id':'REQ123456789','requested_tool':'CAMCPDemo___whoami','capability':'demo'},'resource_ids':['x'],'classification':'E1'}),None)
    ]:
        try:
            val=fn()
            denied=(isinstance(val,dict) and val.get('statusCode')==403)
        except Exception:
            denied=True
        cases.append({'scenario':label,'denied':denied})
    return {'execution_mode':'OFFLINE_SIMULATED','live_aws_tested':False,'live_job_claim_tested':False,
            'live_model_execution_tested':False,'scenarios':cases}


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',required=True);a=p.parse_args()
    result=run();out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'output':str(out),'all_denied':all(x['denied'] for x in result['scenarios'])}))
    if not all(x['denied'] for x in result['scenarios']):raise SystemExit(2)

if __name__=='__main__':main()
