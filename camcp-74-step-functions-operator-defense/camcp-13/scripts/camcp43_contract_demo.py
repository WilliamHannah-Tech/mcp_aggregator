"""CAMCP-43 offline schema and negative-case demonstrator; no cloud calls."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.registry import TargetRecord, GrantMode, TrustState, TrustDenied
from src.mcp_trust.contract_v1 import build_contract, read_contract

EXAMPLE = dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
               grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=4,
               issuer_authority='security-team',credential_provider_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo',
               scopes=('synthetic.read',),approved_subjects=('subject_123',),approved_at_epoch=1000,expires_at_epoch=9000)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',default='evidence/camcp43-offline.json');args=p.parse_args()
    c=build_contract(TargetRecord(**EXAMPLE),approval_ticket='SEC-1043',approval_actor_ref='admin_1234')
    data=c.model_dump(mode='json');cases=[]
    def check(name, payload, *, tenant='tenant_123', target='github_mcp', now=2000, expect='DENY'):
        try:
            read_contract(payload,tenant_id=tenant,target_id=target,now_epoch=now,minimum_revision=4,
                          approved_authorities=frozenset({'security-team'}),approved_hosts=frozenset({'mcp.example.com'}))
            actual='ALLOW'
        except TrustDenied:
            actual='DENY'
        cases.append({'case':name,'expected':expect,'actual':actual,'passed':actual==expect})
    check('valid-approved-record',data,expect='ALLOW')
    check('cross-tenant-read',data,tenant='tenant_999')
    check('unknown-target',data,target='not_approved')
    check('expired-approval',data,now=9000)
    x=json.loads(json.dumps(data));x['record']['state']='DISABLED';check('disabled-record',x)
    x=json.loads(json.dumps(data));x['record']['issuer_authority']='forged';check('modified-record-digest',x)
    x=json.loads(json.dumps(data));x['access_token']='never-store-this';check('embedded-secret-field',x)
    result={'story':'CAMCP-43','execution_mode':'OFFLINE_SIMULATED','aws_tested':False,
            'github_oauth_tested':False,'production_registry_attested':False,'total':len(cases),
            'passed':sum(x['passed'] for x in cases),'cases':cases,'schema_version':c.schema_version,
            'record_fingerprint':c.record_digest,'note':'A SHA-256 fingerprint is not an approval signature.'}
    path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-43 offline scenarios: {result['passed']}/{result['total']} -> {path}")
    return 0 if result['passed']==result['total'] else 2
if __name__=='__main__':raise SystemExit(main())
