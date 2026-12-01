"""CAMCP-48 synthetic regression evidence; never executes downstream requests."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.registry import TrustDenied,GrantMode
from src.mcp_trust.principal_isolation import SubjectKind
from tests.test_camcp48_isolation import Source,INTENT,PRINCIPAL,ASSOC,REC,BIND,GW
from src.mcp_trust.principal_isolation import CurrentPrincipal,CredentialAssociation,plan_isolated_call
from src.mcp_trust.registry import TargetRecord
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding

def run():
    out=[]
    scenarios=['approved_delegated','cross_user_credential','cross_tenant_credential','excessive_scopes',
               'emergency_revocation','expired_credential','service_grant_fallback']
    for scenario in scenarios:
        source=Source()
        if scenario=='cross_user_credential':
            source.association=CredentialAssociation(**(ASSOC|{'principal_id':'subject_other'}))
        elif scenario=='cross_tenant_credential':
            source.association=CredentialAssociation(**(ASSOC|{'tenant_id':'tenant_999'}))
        elif scenario=='emergency_revocation':
            source.principal=CurrentPrincipal(**(PRINCIPAL|{'emergency_revoked':True}))
        elif scenario=='expired_credential':
            source.association=CredentialAssociation(**(ASSOC|{'expires_at':1999}))
        elif scenario=='service_grant_fallback':
            source.association=CredentialAssociation(**(ASSOC|{'grant':GrantMode.SERVICE_OAUTH}))
        intent=INTENT
        if scenario=='excessive_scopes':
            intent=INTENT.model_copy(update={'requested_scopes':('repo',)})
        expected='ELIGIBLE_PLAN' if scenario=='approved_delegated' else 'DENY'
        try:
            plan_isolated_call(execution_ref='execution_1234567',intent=intent,source=source,gateway_arn=GW,
                approved_hosts=frozenset({'github.example.com'}),approved_authorities=frozenset({'security_team'}),now_epoch=2000)
            actual='ELIGIBLE_PLAN'
        except TrustDenied:
            actual='DENY'
        out.append({'scenario':scenario,'expected':expected,'observed':actual,'status':'PASS' if expected==actual else 'FAIL'})
    return {'story':'CAMCP-48','mode':'OFFLINE_SIMULATED','live_aws_tested':False,
            'live_identity_broker_tested':False,'downstream_invocations':0,'execution_enabled':False,
            'total':len(out),'passed':sum(x['status']=='PASS' for x in out),'cases':out}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp48-offline.json');a=p.parse_args()
    result=run();dest=Path(a.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'mode':result['mode'],'passed':result['passed'],'total':result['total'],'out':str(dest)}))
    if result['passed']!=result['total']:raise SystemExit(2)
if __name__=='__main__':main()
