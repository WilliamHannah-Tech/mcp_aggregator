"""CAMCP-5 deterministic local trust evaluation; no external requests."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.registry import TargetRecord, TrustedActor, OutboundIntent, GrantMode, TrustState, TrustDenied, plan_outbound
from src.mcp_trust.identity_plan import credential_provider_configuration

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo'
TENANT='student_tenant'; USER='student_subject'
RECORD=TargetRecord(tenant_id=TENANT,target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
    grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=1,
    issuer_authority='security-team',credential_provider_arn=ARN,scopes=('demo.read',),
    approved_subjects=(USER,),approved_at_epoch=1000,expires_at_epoch=9000)

class Catalog:
    def __init__(self,record=RECORD):self.record=record
    def fetch(self,*,tenant_id,target_id):return self.record

def evaluate(record=RECORD,*,revoked=False,tenant=TENANT,scopes=('demo.read',),delegated=True):
    try:
        result=plan_outbound(actor=TrustedActor(tenant_id=tenant,subject_id=USER,
                    user_currently_authorized=True,revoked=revoked),
                    intent=OutboundIntent(target_id='github_mcp',requested_scopes=scopes,delegated=delegated),
                    reader=Catalog(record),approved_hosts=frozenset({'mcp.example.com'}),
                    approved_authorities=frozenset({'security-team'}),now_epoch=2000)
        credential_provider_configuration(result,return_url='https://app.example.com/oauth/return' if delegated else None)
        return 'ALLOW_METADATA_ONLY'
    except TrustDenied:
        return 'DENY'

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',default='evidence/camcp5-offline.json')
    args=ap.parse_args()
    cases=[('delegated-allow',evaluate(),'ALLOW_METADATA_ONLY'),
           ('emergency-revoke',evaluate(revoked=True),'DENY'),
           ('cross-tenant',evaluate(tenant='foreign_tenant'),'DENY'),
           ('scope-escalation',evaluate(scopes=('demo.write',)),'DENY'),
           ('no-service-fallback',evaluate(delegated=False),'DENY'),
           ('disabled-target',evaluate(record=RECORD.model_copy(update={'state':TrustState.DISABLED})),'DENY'),
           ('unapproved-target-host',evaluate(record=RECORD.model_copy(update={'endpoint':'https://untrusted.example.com/mcp'})),'DENY')]
    result={'suite':'CAMCP-5','mode':'OFFLINE_SIMULATED','live_oauth_tested':False,
         'live_gateway_tested':False,'credentials_requested':False,'targets_attached':False,
         'passed':sum(actual==expected for _,actual,expected in cases),'total':len(cases),
         'cases':[{'name':n,'result':a,'expected':e,'passed':a==e} for n,a,e in cases]}
    dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'mode':result['mode'],'passed':result['passed'],'total':result['total'],'out':str(dest)}))
    if result['passed']!=result['total']:raise SystemExit(1)

if __name__=='__main__':main()
