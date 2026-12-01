"""CAMCP-92 local RSA signed-token negative demonstration. Never contacts Azure."""
import argparse
import json
from pathlib import Path
from src.jwt_boundary import JWTDenied
from tests.test_camcp92_jwt import (pair,encode,claims,config,Auth,Keys,key,NOW,AUD_G,AUD_M,ISS)


def run():
    cases=[]
    def run_case(name,expected,func):
        try:
            result=func()
            outcome='REVIEW_ONLY' if result.execution_permitted is False else 'UNSAFE'
        except JWTDenied:
            outcome='DENIED'
        cases.append({'id':name,'expected':expected,'observed':outcome,'pass':expected==outcome})
    run_case('signed_two_audience_tokens','REVIEW_ONLY',lambda:pair())
    run_case('wrong_gateway_audience','DENIED',lambda:pair(g=encode(claims(aud='api://other'))))
    run_case('gateway_token_used_at_mcp','DENIED',lambda:pair(o=encode()))
    run_case('invalid_issuer','DENIED',lambda:pair(g=encode(claims(iss='https://other.example.test'))))
    run_case('expired_access_token','DENIED',lambda:pair(g=encode(claims(exp=NOW))))
    run_case('premature_not_before','DENIED',lambda:pair(g=encode(claims(nbf=NOW+1))))
    run_case('wrong_tenant','DENIED',lambda:pair(g=encode(claims(tid='tenant_other'))))
    run_case('wrong_subject','DENIED',lambda:pair(g=encode(claims(oid='employee_other'))))
    run_case('wrong_client','DENIED',lambda:pair(g=encode(claims(azp='client_other'))))
    run_case('missing_delegated_scope','DENIED',lambda:pair(g=encode(claims(scp='profile'))))
    run_case('revoked_user','DENIED',lambda:pair(source=Auth(g=config(revoked=True))))
    run_case('consent_revoked','DENIED',lambda:pair(source=Auth(g=config(delegated_consent_current=False))))
    run_case('outbound_consent_revoked','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',delegated_consent_current=False))))
    run_case('cedar_not_enforce','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',cedar_enforce=False))))
    run_case('unapproved_tool','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',exact_target_allowed=False))))
    run_case('direct_mcp_bypass','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',direct_bypass_blocked=False))))
    run_case('untrusted_key','DENIED',lambda:pair(keys=Keys(key(trust_anchor_pinned=False))))
    run_case('stale_auth','DENIED',lambda:pair(source=Auth(g=config(observed_epoch=NOW-6))))
    run_case('different_cedar_policy_revisions','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',policy_revision=3))))
    run_case('readonly_required','DENIED',lambda:pair(source=Auth(o=config('OUTBOUND_MCP',readonly_target=False))))
    return {'story':'CAMCP-92','mode':'OFFLINE_LOCAL_RS256_TEST_KEYS','live_entra_verified':False,
        'live_cedar_verified':False,'mcp_dispatched':False,'cloud_calls':0,'credential_exchange_performed':False,
        'cases':cases,'passed':sum(x['pass'] for x in cases),'total':len(cases)}

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp92-offline.json');a=p.parse_args()
    result=run();path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-92 LOCAL RS256: {result['passed']}/{result['total']} PASS; Entra/Cedar/MCP calls: 0")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
