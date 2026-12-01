"""Offline AgentCore Cedar plan inspection; never communicates with AWS."""
import argparse
import json
from pathlib import Path
from src.agent_ii.cedar_compiler import compile_demo_readonly, guard_policy_configuration


def report(gateway_arn: str) -> dict:
    p=compile_demo_readonly(gateway_arn)
    guard_policy_configuration(attach_target=True, interceptor=True, freshness=True,
                               tool_policy=True, mode='LOG_ONLY')
    return {
        'ticket':'CAMCP-41','execution_mode':'OFFLINE_STATIC_POLICY_PLAN',
        'cedar_statement':p.statement, 'statement_sha256':p.sha256,
        'actions':list(p.actions),'gateway_arn':gateway_arn,
        'engine_mode':'LOG_ONLY', 'policy_mode':'ACTIVE',
        'live_schema_validation':False,'aws_deployed':False,
        'live_authorization_verified':False, 'engine_enforcing':False,
        'note':'LOG_ONLY engine never enforces. CAMCP-29/30/32 interceptor must remain enabled.'
    }


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--gateway-arn', required=True)
    ap.add_argument('--out', default='evidence/camcp41-offline.json')
    a=ap.parse_args(); obj=report(a.gateway_arn)
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('OFFLINE_STATIC_POLICY_PLAN',path,'sha256',obj['statement_sha256'])

if __name__=='__main__':main()
