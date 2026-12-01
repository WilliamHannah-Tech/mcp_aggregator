"""CAMCP-57: offline adversarial checks, LIVE ledger template and structural-only review."""
import argparse
import json
from src.mcp_trust.github_live_acceptance import template,review,safe_read,safe_write,run_offline

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=['offline','template','review'],default='offline')
    p.add_argument('--out',default='evidence/camcp57-offline.json')
    p.add_argument('--manifest',default=None)
    a=p.parse_args()
    if a.mode=='offline':
        result=run_offline();safe_write(a.out,result)
        print(json.dumps({k:result[k] for k in ('story','execution_mode','passed','count')}))
        if result['passed']!=result['count']:raise SystemExit(2)
    elif a.mode=='template':
        value=template();safe_write(a.out,value.model_dump(mode='json'))
        print(json.dumps({'story':'CAMCP-57','live_cases':len(value.cases),'state':'NOT_RUN'}))
    else:
        if not a.manifest:p.error('--manifest is required for --mode review')
        result=review(safe_read(a.manifest));safe_write(a.out,result)
        print(json.dumps(result))
        if not result['structurally_complete']:raise SystemExit(2)
if __name__=='__main__':main()
