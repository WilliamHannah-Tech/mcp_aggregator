"""Offline CAMCP-46 service grant demonstration: never requests/prints credentials."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from src.mcp_trust.service_auth import (ServiceGrant,ServicePrincipal,ServiceIntent,ApprovedServiceBinding,authorize_service)
from src.mcp_trust.registry import (TargetRecord,GrantMode,TrustState,TrustDenied)
from src.mcp_trust.contract_v1 import build_contract

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/camcpServiceDev'
ROLE='arn:aws:iam::123456789012:role/camcp-target-execution'

def run():
    r=TargetRecord(tenant_id='tenant_123',target_id='payments_mcp',endpoint='https://mcp.example.com/mcp',grant=GrantMode.SERVICE_OAUTH,
        state=TrustState.ACTIVE,revision=4,issuer_authority='security_team',credential_provider_arn=ARN,
        scopes=('read:status','write:status'),approved_at_epoch=1000,expires_at_epoch=9000)
    b=ApprovedServiceBinding(tenant_id='tenant_123',target_id='payments_mcp',workload_id='svc_worker_123',grant=ServiceGrant.CLIENT_CREDENTIALS,
        audience=r.endpoint,scopes=('read:status',),provider_arn=ARN,approved_by_ref='security_team',policy_revision=3,registry_revision=4,
        approved_at_epoch=1500,expires_at_epoch=8500,enabled=True)
    p=ServicePrincipal(tenant_id='tenant_123',workload_id='svc_worker_123',session_authority='iam-workload',currently_authorized=True,revoked=False)
    i=ServiceIntent(target_id='payments_mcp',requested_grant=ServiceGrant.CLIENT_CREDENTIALS,requested_scopes=('read:status',))
    cases=[('approved_service',{},'PLAN_ONLY'),('revoked_workload',{'principal':p.model_copy(update={'revoked':True})},'DENY'),
           ('unapproved_scope',{'intent':i.model_copy(update={'requested_scopes':('admin:org',)})},'DENY'),
           ('wrong_tenant',{'principal':p.model_copy(update={'tenant_id':'tenant_999'})},'DENY'),
           ('disabled_target',{'registry':build_contract(r.model_copy(update={'state':TrustState.DISABLED}),approval_ticket='SEC-1046',approval_actor_ref='admin_1234')},'DENY'),
           ('delegated_to_service_fallback',{'registry':build_contract(r.model_copy(update={'grant':GrantMode.DELEGATED_OAUTH,'approved_subjects':('subject_123',)}),approval_ticket='SEC-1046',approval_actor_ref='admin_1234')},'DENY'),
           ('expired_binding',{'now_epoch':8501},'DENY')]
    rows=[]
    for name,changes,expected in cases:
        args={'principal':p,'intent':i,'registry':build_contract(r,approval_ticket='SEC-1046',approval_actor_ref='admin_1234'),
            'binding':b,'approved_authorities':frozenset({'security_team'}),'approved_hosts':frozenset({'mcp.example.com'}),'now_epoch':2000}
        args.update(changes)
        try:
            result=authorize_service(**args)
            outcome='PLAN_ONLY'
            assert result.credentials_acquired is False
        except TrustDenied:
            outcome='DENY'
        rows.append(dict(scenario=name,expected=expected,observed=outcome,passed=expected==outcome))
    return dict(story='CAMCP-46',mode='OFFLINE_SIMULATED',real_aws_tested=False,token_acquired=False,
                sigv4_signed_request_performed=False,live_audience_verified=False,
                security_enforcement_certified=False,scenarios=rows,passed=all(a['passed'] for a in rows))

def main():
    ap=argparse.ArgumentParser(description='CAMCP-46 no-credential offline demo')
    ap.add_argument('--out',default='evidence/camcp46-offline.json')
    args=ap.parse_args()
    out=run();path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(out,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-46 OFFLINE: {sum(x['passed'] for x in out['scenarios'])}/{len(out['scenarios'])} passed; live AWS=false")
    if not out['passed']: raise SystemExit(1)

if __name__=='__main__':main()
