"""CAMCP-53 operator CLI. Safe default: offline preview. Inspect: read-only AWS.

No --apply switch is exposed here: a production IAM-isolated admission controller
must attest real CAMCP-44/45/47/51 records before calling apply_reviewed_create.
"""
from __future__ import annotations
import argparse,json,re
from pathlib import Path
from tests.test_camcp53_deployment import setup
from src.mcp_trust.github_deployment import prepare_github_target_deployment,validate_aws_request_shape


def inspect(*,profile:str,region:str,account:str,gateway_id:str,target_id:str|None=None):
    if not re.fullmatch(r'[0-9]{12}',account) or not re.fullmatch(r'[a-z]{2}-[a-z]+-[0-9]',region) or not re.fullmatch(r'[A-Za-z0-9-]{4,128}',gateway_id):
        raise ValueError('invalid account/region/gateway')
    if not profile or not re.fullmatch(r'[A-Za-z0-9_.-]{2,100}',profile):raise ValueError('invalid profile')
    if target_id and not re.fullmatch(r'[A-Za-z0-9-]{4,128}',target_id):raise ValueError('invalid target ID')
    import boto3
    sess=boto3.Session(profile_name=profile,region_name=region)
    sts=sess.client('sts');actual=sts.get_caller_identity()['Account']
    if actual!=account:raise ValueError('AWS account mismatch; no target inspected')
    control=sess.client('bedrock-agentcore-control')
    if target_id:
        response=control.get_gateway_target(gatewayIdentifier=gateway_id,targetId=target_id)
        # Never print token, authorizationData, arbitrary tool schemas or headers.
        return {'mode':'READ_ONLY_AWS_INSPECTION','account':account,'region':region,'gateway_id':gateway_id,
          'target_id':response.get('targetId'),'target_name':response.get('name'),
          'status':response.get('status'),'status_reasons_present':bool(response.get('statusReasons')),
          'last_synchronized_at_present':bool(response.get('lastSynchronizedAt')),
          'live_auth_verified':False,'deployed_by_camcp53':False}
    gateway=control.get_gateway(gatewayIdentifier=gateway_id)
    return {'mode':'READ_ONLY_AWS_INSPECTION','account':account,'region':region,'gateway_id':gateway_id,
      'gateway_status':gateway.get('status'),'gateway_found':bool(gateway.get('gatewayId')),
      'live_auth_verified':False,'deployed_by_camcp53':False}


def main():
    p=argparse.ArgumentParser(description='CAMCP-53 safe preflight / read-only AWS target inspection')
    p.add_argument('--mode',choices=['offline','inspect'],default='offline')
    p.add_argument('--out',default='evidence/camcp53-deploy-preview.json')
    p.add_argument('--profile');p.add_argument('--account');p.add_argument('--region');p.add_argument('--gateway-id');p.add_argument('--target-id')
    a=p.parse_args()
    if a.mode=='offline':
        plan=prepare_github_target_deployment(**setup())
        validate_aws_request_shape(plan)
        # Only sanitized request-field summary, no synthetic fake plan promoted as live evidence.
        data={'mode':'OFFLINE_SIMULATED','plan_sha256':plan.request_sha256,
            'gateway_arn':'SYNTHETIC-TEST-FIXTURE','target_name':plan.target_name,
            'endpoint':'https://api.githubcopilot.com/mcp/readonly',
            'grant':'AUTHORIZATION_CODE','return_url':'SYNTHETIC-EXAMPLE',
            'sdk_shape_validated':True,'ready_to_apply':False,'aws_mutation':False}
    else:
        if not all([a.profile,a.account,a.region,a.gateway_id]):p.error('inspect requires --profile --account --region --gateway-id')
        data=inspect(profile=a.profile,account=a.account,region=a.region,gateway_id=a.gateway_id,target_id=a.target_id)
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(data,indent=2,default=str)+'\n')
    print(json.dumps({'mode':data['mode'],'out':str(out),'aws_mutation':False}))
    return 0
if __name__=='__main__':raise SystemExit(main())
