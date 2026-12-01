"""CAMCP-100 offline signed JWT demo and live checklist; NEVER connects to cloud."""
import argparse
import json
from pathlib import Path
from src.inbound_gateway import GatewayDenied, review_gateway, gateway_config_preview
from tests.test_camcp100_gateway import Source, inventory, request, check
from tests.test_camcp92_jwt import NOW,encode,claims,Keys,config

GATES=[
 ('G01','IDENTITY','Real Entra browser PKCE login with approved enterprise account'),
 ('G02','IDENTITY','Real Entra issuer, JWT signature and JWKS discovery authenticity'),
 ('G03','IDENTITY','Valid gateway audience, client, tenant, user and delegated scope'),
 ('G04','IDENTITY','Wrong issuer, audience, client and tenant denied at gateway ingress'),
 ('G05','IDENTITY','Expired, not-yet-valid, revoked and changed signing keys denied'),
 ('G06','CLOUD_PLATFORM','Existing actual AgentCore gateway and account/region inventory validated'),
 ('G07','CLOUD_PLATFORM','Gateway CUSTOM_JWT configuration matches trusted discovery and claims'),
 ('G08','CLOUD_PLATFORM','Original CloudTrail and CloudWatch logs for allowed gateway invocation'),
 ('G09','SECURITY','Denied unauthorized user produced no downstream target invocation'),
 ('G10','SECURITY','Cedar and consent checked with live authenticated service at dispatch'),
 ('G11','SECURITY','Gateway bypass and direct GitHub MCP enterprise restriction validated'),
 ('G12','SECURITY','No token, client secret, PII or source content in application logs'),
 ('G13','DATA_GOVERNANCE','Data classification of gateway requests and logs verified'),
 ('G14','RESILIENCE','IdP/JWKS/Gateway outage denied without uncontrolled fallback'),
 ('G15','AUDIT','Independent signer validates original gateway and identity evidence'),
 ('G16','SECURITY','Security, Identity and Cloud Platform signoff; no issue-create grant'),
]

def simulate():
    cases=[]
    def probe(name,req=None,token=None,src=None,keys=None,expected='DENIED'):
        try:observed=check(req,src,token,keys).mode
        except GatewayDenied:observed='DENIED'
        cases.append({'name':name,'expected':expected,'observed':observed,'passed':observed==expected})
    good='LOCAL_GATEWAY_CRYPTOGRAPHIC_REVIEW_ONLY'
    probe('valid_local_rsa_gateway_token',expected=good)
    probe('valid_metadata_review',req=request(action='repo_metadata_read'),expected=good)
    for action in ('create_issue','delete_issue','invoke_mcp'):
        probe('block_'+action,req=request(action=action))
    for field,value in [('aud','api://other'),('iss','https://evil.example.test'),('tid','tenant_other'),
                        ('oid','other_employee'),('azp','other_client'),('scp','wrong.scope'),('exp',NOW),('nbf',NOW+10)]:
        probe('reject_claim_'+field,token=encode(claims(**{field:value})))
    for field in ('cedar_enforce','cedar_permit','delegated_consent_current','actor_verified','user_bound_broker','direct_bypass_blocked'):
        probe('reject_auth_'+field,src=Source(a=config(**{field:False})))
    for field in ('registered','direct_gateway_bypass_blocked','no_direct_mcp_bypass','source_current','target_readonly'):
        probe('reject_gateway_'+field,src=Source(i=inventory(**{field:False})))
    probe('rejected_wrong_target',req=request(target_ref='DifferentTarget'))
    probe('rejected_policy_drift',src=Source(i=inventory(policy_revision=3)))
    probe('rejected_expired_inventory',src=Source(i=inventory(expires_epoch=NOW+1)),expected=good)
    return {'mode':'OFFLINE_LOCAL_RSA_ONLY','total':len(cases),'passed':sum(x['passed'] for x in cases),
        'cases':cases,'live_entra_verified':False,'live_gateway_invoked':False,'mcp_dispatched':False,
        'github_issue_created':False,'production_certified':False,
        'config_preview':gateway_config_preview(Source(),'Operation_123')}

def cli():
    p=argparse.ArgumentParser();s=p.add_subparsers(dest='command',required=True)
    s.add_parser('simulate').add_argument('--out',default='evidence/camcp100-offline.json')
    s.add_parser('init-live').add_argument('--out',default='evidence/camcp100-live-ledger.json')
    v=s.add_parser('review-live');v.add_argument('--ledger',default='evidence/camcp100-live-ledger.json');v.add_argument('--out',default='evidence/camcp100-readiness.json')
    a=p.parse_args()
    if a.command=='simulate':
        obj=simulate();code=0 if obj['passed']==obj['total'] else 1
    elif a.command=='init-live':
        obj={'mode':'LIVE_GATES_NOT_RUN','gate_count':len(GATES),'gates':[{'gate_id':i,'owner':o,'objective':d,'status':'NOT_RUN','evidence_ref':None,'reviewer_ref':None} for i,o,d in GATES]}
        f=Path(a.out)
        if f.exists():
            print('Refusing to overwrite the existing live evidence ledger');return 2
        code=0
    else:
        try:
            raw=json.loads(Path(a.ledger).read_text());g=raw['gates']
            valid=len(g)==len(GATES) and all((item['gate_id'],item['owner'],item['objective'])==tuple(spec) and item['status'] in ('NOT_RUN','PASS','FAIL') for item,spec in zip(g,GATES))
            if not valid:raise ValueError('ledger drift')
            complete=sum(item['status']=='PASS' for item in g)
            obj={'mode':'STRUCTURAL_LIVE_READINESS_ONLY','complete':complete,'total':len(GATES),'live_gateway_verified':False,'original_evidence_authenticated':False,'production_certified':False,'release_ready':False}
        except Exception:obj={'mode':'INVALID_LEDGER','complete':0,'total':len(GATES),'production_certified':False,'release_ready':False}
        code=2
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
    print(f"CAMCP-100 {a.command}: {obj.get('passed',obj.get('complete',0))}/{obj.get('total',obj.get('gate_count',0))}")
    return code
if __name__=='__main__':raise SystemExit(cli())
