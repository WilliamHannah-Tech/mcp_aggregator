"""CAMCP-26 OFFLINE identity acceptance runner; no real Entra/AWS calls.

Creates temporary locally signed JWT fixtures only. Never persists token material,
private keys, real principal IDs, or authorization headers. NOT a live Gateway test.
"""
import argparse
import json
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt

from src.identity.verified_principal import EntraTokenVerifier, AuthenticationDenied
from src.identity.entitlement_freshness import FreshnessGate, EntitlementDenied

TENANT='11111111-1111-4111-8111-111111111111'
API='22222222-2222-4222-8222-222222222222'
CLIENT='33333333-3333-4333-8333-333333333333'
USER='44444444-4444-4444-8444-444444444444'
OTHER='55555555-5555-4555-8555-555555555555'

class _LocalJWKS:
    def __init__(self, public): self.public=public
    def get_signing_key_from_jwt(self, _):
        class _Key: pass
        k=_Key();k.key=self.public;return k

def scenarios():
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    forged=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    verifier=EntraTokenVerifier(tenant_id=TENANT,api_app_id=API,allowed_client_ids={CLIENT},jwks_client=_LocalJWKS(private.public_key()),leeway_seconds=0)
    now=int(time.time())
    baseline={'iss':f'https://login.microsoftonline.com/{TENANT}/v2.0','aud':API,'iat':now,'nbf':now-1,'exp':now+600,'tid':TENANT,'oid':USER,'azp':CLIENT,'scp':'MCP.Access','roles':['MCP_Developer'],'sub':'local-fixture','ver':'2.0'}
    def issue(overrides=None,key=None):
        claims=dict(baseline)
        claims.update(overrides or {})
        return jwt.encode(claims,key or private,algorithm='RS256',headers={'kid':'offline-fixture'})
    clock=[100.0]; assignments=[frozenset({'MCP_Developer'})]; revoked=[False];reads=[0]
    def read(*_):reads[0]+=1;return assignments[0]
    gate=FreshnessGate(assignment_reader=read,revocation_reader=lambda *_:revoked[0],clock=lambda:clock[0],ttl_seconds=30)
    report=[]
    def check(name,expected_allow,fn,category='offline'):
        try:fn();actual_allow=True
        except (AuthenticationDenied,EntitlementDenied):actual_allow=False
        except Exception:actual_allow=None
        report.append({'scenario':name,'expected':'ALLOW' if expected_allow else 'DENY','observed':'ALLOW' if actual_allow is True else 'DENY' if actual_allow is False else 'ERROR','status':'PASS' if actual_allow is expected_allow else 'FAIL','category':category})
    def authenticate(overrides=None,key=None):return verifier.authenticate(issue(overrides,key))
    check('valid-delegated-identity',True,lambda:gate.authorize(authenticate()))
    for name,updates,key in [
        ('forged-signature',{},forged),('wrong-tenant',{'tid':OTHER},None),
        ('wrong-issuer',{'iss':'https://invalid.example/v2.0'},None),
        ('wrong-audience',{'aud':OTHER},None),('wrong-client-azp',{'azp':OTHER},None),
        ('expired-token',{'exp':now-90},None),('not-yet-valid',{'nbf':now+90},None),
        ('missing-scope',{'scp':'User.Read'},None),('missing-app-role',{'roles':[]},None),
        ('app-only-token',{'idtyp':'app'},None),('wrong-token-version',{'ver':'1.0'},None),
        ('missing-oid',{'oid':None},None),('role-string-not-array',{'roles':'MCP_Developer'},None),
    ]:
        check(name,False,lambda u=updates,k=key:gate.authorize(authenticate(u,k)))
    check('missing-token',False,lambda:verifier.authenticate(''))
    principal=authenticate()
    # Ensure a stale signed token is rejected after the cache expires.
    assignments[0]=frozenset()
    clock[0]+=31
    check('stale-token-role-removed',False,lambda:gate.authorize(principal))
    assignments[0]=frozenset({'MCP_Developer'})
    check('sensitive-force-refresh',True,lambda:gate.authorize(principal,sensitive=True))
    assignments[0]=frozenset()
    check('sensitive-role-revoked',False,lambda:gate.authorize(principal,sensitive=True))
    assignments[0]=frozenset({'MCP_Developer'})
    revoked[0]=True
    check('emergency-revocation',False,lambda:gate.authorize(principal))
    revoked[0]=False
    gate.revocation_reader=lambda *_: (_ for _ in ()).throw(TimeoutError('offline'))
    check('revocation-store-unavailable',False,lambda:gate.authorize(principal))
    gate.revocation_reader=lambda *_:False
    gate.assignment_reader=lambda *_: (_ for _ in ()).throw(TimeoutError('offline'))
    check('assignment-source-unavailable-sensitive',False,lambda:gate.authorize(principal,sensitive=True))
    return report

def main(argv=None):
    p=argparse.ArgumentParser(description='CAMCP-26 offline security acceptance; never sends bearer tokens')
    p.add_argument('--out',default=None,help='Write sanitized JSON evidence to this local path')
    args=p.parse_args(argv)
    checks=scenarios()
    result={'suite':'CAMCP-26','execution_mode':'OFFLINE_SIMULATED','live_gateway_tested':False,
            'live_entra_tested':False,'total':len(checks),'passed':sum(x['status']=='PASS' for x in checks),
            'failed':sum(x['status']!='PASS' for x in checks),'cases':checks}
    print(json.dumps(result,indent=2))
    if args.out:
        dest=Path(args.out)
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return 0 if result['failed']==0 else 1

if __name__=='__main__':raise SystemExit(main())
