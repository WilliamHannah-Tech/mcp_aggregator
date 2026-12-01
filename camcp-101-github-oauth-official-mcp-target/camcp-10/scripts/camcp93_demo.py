"""CAMCP-93 deterministic synthetic egress route negative tests, no networking."""
import argparse
import json
from pathlib import Path
from src.egress_boundary import review_egress, EgressDenied
from tests.test_camcp93_egress import make, NOW

def run():
    results=[]
    for sink in ('MODEL','MCP','STORAGE','LOG','QUEUE','EXPORT','CACHE','TELEMETRY','FALLBACK'):
        for level,zone,expected in (('E7','COMPANY_CLOUD','REVIEW_ONLY'),('E7','EXTERNAL','DENIED'),
            ('E8','ONPREM','REVIEW_ONLY'),('E8','COMPANY_CLOUD','DENIED'),
            ('E9','ONPREM','REVIEW_ONLY'),('E9','EXTERNAL','DENIED')):
            i,p=make(label=level,zone=zone,sink=sink)
            try:
                o=review_egress(i,p,now_epoch=NOW)
                actual='REVIEW_ONLY' if not o.execution_permitted else 'UNSAFE'
            except EgressDenied:actual='DENIED'
            results.append({'id':f'{sink}_{level}_{zone}','expected':expected,'observed':actual,'pass':actual==expected})
    for name,opts in [('inherited_e9_cloud',dict(label='E2',inherited=('E9',))),
        ('inherited_e8_external',dict(label='E1',inherited=('E8',),zone='EXTERNAL')),
        ('authority_missing',dict(classification_authority_valid=False)),
        ('cedar_log_only',dict(cedar_enforce=False)),('broker_failure',dict(broker_user_bound=False)),
        ('stale_policy',dict(observed_epoch=NOW-7))]:
        i,p=make(**opts)
        try:review_egress(i,p,now_epoch=NOW);actual='UNSAFE'
        except EgressDenied:actual='DENIED'
        results.append({'id':name,'expected':'DENIED','observed':actual,'pass':actual=='DENIED'})
    return {'story':'CAMCP-93','mode':'OFFLINE_SYNTHETIC_EGRESS_REVIEW_ONLY',
        'network_calls':0,'real_egress_verified':False,'mcp_dispatched':False,'model_invoked':False,
        'production_certified':False,'cases':results,'passed':sum(x['pass'] for x in results),'total':len(results)}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='evidence/camcp93-offline.json')
    args=parser.parse_args();result=run();out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-93 OFFLINE: {result['passed']}/{result['total']} PASS; network calls: 0")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
