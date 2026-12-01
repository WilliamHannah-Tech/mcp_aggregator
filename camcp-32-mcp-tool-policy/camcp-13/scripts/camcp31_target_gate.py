"""Read-only CAMCP-31 target/role check. No invocation or deployment."""
import argparse
import json
import re
from pathlib import Path

EXPECTED_TARGET = "CAMCPDemo"
EXPECTED_FUNCTION = "camcp-dev-gateway-demo"


def validate_targets(items):
    if not isinstance(items, list) or len(items) != 1:
        raise ValueError("Exactly one demonstration target required")
    target = items[0]
    if target.get("name") != EXPECTED_TARGET:
        raise ValueError("Unexpected MCP target")
    if target.get("status") not in {"READY", "ACTIVE"}:
        raise ValueError("MCP target not ready")
    return True


def _client(region, profile):
    import boto3
    session = boto3.Session(region_name=region, profile_name=profile)
    return session


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--mode', choices=['plan','verify'], default='plan')
    ap.add_argument('--account', required=True)
    ap.add_argument('--region', default='us-east-1')
    ap.add_argument('--profile')
    ap.add_argument('--gateway-id')
    ap.add_argument('--out')
    args=ap.parse_args()
    if not re.fullmatch(r'[0-9]{12}', args.account):
        ap.error('Need 12-digit expected AWS account')
    evidence={'gate':'CAMCP-31','mode':args.mode,'live_aws_verified':False,'tool_invocation_verified':False}
    if args.mode=='verify':
        if not args.gateway_id: ap.error('--gateway-id required in verify mode')
        session=_client(args.region,args.profile)
        observed=session.client('sts').get_caller_identity()['Account']
        if observed != args.account: raise RuntimeError('AWS account mismatch: fail closed')
        c=session.client('bedrock-agentcore-control')
        result=c.list_gateway_targets(gatewayIdentifier=args.gateway_id)
        items=list(result.get('items', []))
        while result.get('nextToken'):
            result=c.list_gateway_targets(gatewayIdentifier=args.gateway_id,nextToken=result['nextToken'])
            items.extend(result.get('items', []))
        validate_targets(items)
        expected_arn=f'arn:aws:lambda:{args.region}:{args.account}:function:{EXPECTED_FUNCTION}'
        details=c.get_gateway_target(gatewayIdentifier=args.gateway_id,targetId=items[0]['targetId'])
        arn=details.get('targetConfiguration',{}).get('mcp',{}).get('lambda',{}).get('lambdaArn')
        if arn!=expected_arn: raise RuntimeError('Unexpected Lambda target ARN')
        evidence.update({'live_aws_verified':True,'target_count':1,'expected_target':EXPECTED_TARGET,
                         'target_status':items[0].get('status'),'target_function_matches':True})
    print(json.dumps(evidence,indent=2,sort_keys=True))
    if args.out:
        dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(json.dumps(evidence,indent=2,sort_keys=True)+'\n')

if __name__=='__main__': main()
