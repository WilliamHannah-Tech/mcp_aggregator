"""CAMCP-73 synthetic adversarial checks and untrusted live evidence-template/review CLI."""
import argparse
import json
from src.workflows.live_acceptance import offline,template,review,safe_write,safe_read

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=['offline','template','review'],required=True)
    p.add_argument('--out',required=True)
    p.add_argument('--manifest')
    p.add_argument('--environment',choices=['DEV','STAGING'],default='DEV')
    a=p.parse_args()
    if a.mode=='offline':
        data=offline();ok=data['passed']==data['total']
    elif a.mode=='template':
        data=template(a.environment).model_dump(mode='json');ok=True
    else:
        if not a.manifest:p.error('--manifest is required for review')
        data=review(safe_read(a.manifest));ok=data['structurally_complete']
    safe_write(a.out,data)
    print(json.dumps({'story':'CAMCP-73','mode':a.mode,'complete':ok,'output':a.out}))
    return 0 if ok else 2

if __name__=='__main__':raise SystemExit(main())
