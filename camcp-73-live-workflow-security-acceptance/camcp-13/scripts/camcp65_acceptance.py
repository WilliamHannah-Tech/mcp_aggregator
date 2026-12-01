"""CAMCP-65 safe offline simulator and non-executing live evidence template/review."""
import argparse
import json
from src.agent_ii.cedar_acceptance import offline,template,safe_write,safe_read,review

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=['offline','template','review'],required=True)
    p.add_argument('--out',required=True)
    p.add_argument('--manifest')
    p.add_argument('--environment',choices=['DEV','STAGING'],default='DEV')
    a=p.parse_args()
    if a.mode=='offline': data=offline();ok=data['passed']==data['total']
    elif a.mode=='template':data=template(a.environment).model_dump(mode='json');ok=True
    else:
        if not a.manifest:p.error('--manifest required for review')
        data=review(safe_read(a.manifest));ok=data['structurally_complete']
    safe_write(a.out,data)
    print(json.dumps({k:data[k] for k in ('story',) if k in data}|{'mode':a.mode,'complete':ok,'output':a.out}))
    return 0 if ok else 2

if __name__=='__main__':raise SystemExit(main())
