"""Offline CAMCP-47 binding demonstration. Does NOT call AWS or issue tokens."""
from __future__ import annotations
import argparse
import json
from pathlib import Path

from src.mcp_trust.registry import TargetRecord, GrantMode, TrustState, TrustDenied
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding, TargetAttachmentIntent, compile_target

GATEWAY='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/camcp-gateway-1234567890'
ROLE='arn:aws:iam::123456789012:role/camcp-gateway-role'
PROVIDER='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/my-service'
RECORD=dict(tenant_id='tenant_123',target_id='service_mcp',endpoint='https://mcp.example.com/mcp',grant=GrantMode.SERVICE_OAUTH,
 state=TrustState.ACTIVE,revision=3,issuer_authority='security_team',credential_provider_arn=PROVIDER,
 scopes=('read:status','write:status'),approved_at_epoch=1000,expires_at_epoch=9000)
BIND=dict(tenant_id='tenant_123',target_id='service_mcp',gateway_arn=GATEWAY,gateway_role_arn=ROLE,
 gateway_target_name='CAMCPService',approved_endpoint='https://mcp.example.com/mcp',approved_grant=GrantMode.SERVICE_OAUTH,
 approved_provider_arn=PROVIDER,approved_scopes=('read:status',),registry_revision=3,change_ticket='SEC-1047',
 approved_by='security_team',expires_at_epoch=8000)
class MemoryReader:
    def __init__(self,record): self.c=build_contract(record,approval_ticket='SEC-1047',approval_actor_ref='admin_1234')
    def fetch(self,**kw): return self.c

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',default='evidence/camcp47-offline.json')
    args=ap.parse_args()
    checks=[]
    for name,alter,expected in [
        ('approved_service_binding',{},'PLAN'),
        ('cross_tenant',{'tenant_id':'tenant_999'},'DENY'),
        ('wrong_gateway',{'expected_gateway_arn':GATEWAY.replace('1234567890','1111111111')},'DENY'),
        ('scope_escalation',{'approved':ApprovedGatewayBinding(**(BIND|{'approved_scopes':('admin:org',)}))},'DENY'),
        ('expired_approval',{'now_epoch':8001},'DENY'),
        ('disabled_target',{'record':TargetRecord(**(RECORD|{'state':TrustState.DISABLED}))},'DENY'),
        ('provider_substitution',{'record':TargetRecord(**(RECORD|{'credential_provider_arn':PROVIDER.replace('my-service','other-provider')}))},'DENY'),
    ]:
        entry=RECORD.copy();rec=alter.pop('record',TargetRecord(**entry))
        data=dict(tenant_id='tenant_123',intent=TargetAttachmentIntent(target_id='service_mcp'),
                  registry=MemoryReader(rec),approved=ApprovedGatewayBinding(**BIND),
                  expected_gateway_arn=GATEWAY,approved_hosts=frozenset({'mcp.example.com'}),
                  approved_authorities=frozenset({'security_team'}),now_epoch=2000)
        data.update(alter)
        try:
            plan=compile_target(**data)
            result='PLAN';digest=plan.plan_sha256
        except TrustDenied:
            result='DENY';digest=None
        checks.append({'scenario':name,'expected':expected,'actual':result,'passed':result==expected,'plan_digest':digest})
    report={'story':'CAMCP-47','execution_mode':'OFFLINE_SIMULATED','aws_connected':False,
            'gateway_target_deployed':False,'outbound_oauth_tested':False,'live_iam_verified':False,
            'all_passed':all(c['passed'] for c in checks),'scenarios':checks}
    p=Path(args.out);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(report,indent=2)+'\n')
    print(f'CAMCP-47 offline: {sum(x["passed"] for x in checks)}/{len(checks)} scenarios pass; no target created')
    if not report['all_passed']:raise SystemExit(1)
if __name__=='__main__':main()
