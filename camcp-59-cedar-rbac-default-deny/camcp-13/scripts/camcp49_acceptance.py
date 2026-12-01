"""CAMCP-49 offline regression / template / structural review; no network or credentials."""
import argparse
import json
from src.mcp_trust.adversarial import run_offline
from src.mcp_trust.resilience import template,review,safe_read,safe_write

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=['offline','template','review'],default='offline')
    p.add_argument('--out',default='evidence/camcp49-offline.json')
    p.add_argument('--manifest')
    a=p.parse_args()
    if a.mode=='offline':
        obj=run_offline();safe_write(a.out,obj)
        print(json.dumps({'mode':a.mode,'passed':obj['passed'],'total':obj['count'],'out':a.out}))
        if obj['passed'] != obj['count']:raise SystemExit(2)
    elif a.mode=='template':
        safe_write(a.out,template().model_dump(mode='json'))
        print(json.dumps({'mode':a.mode,'live_gates':18,'state':'NOT_RUN','out':a.out}))
    else:
        if not a.manifest:p.error('--manifest required for review')
        report=review(safe_read(a.manifest))
        safe_write(a.out,report)
        print(json.dumps(report))
        if not report['structurally_complete']:raise SystemExit(2)
if __name__=='__main__':main()
