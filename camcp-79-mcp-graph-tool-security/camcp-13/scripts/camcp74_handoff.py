"""CAMCP-74 non-deploying operator template/review CLI."""
import argparse,json
from src.workflows.workflow_operator import template,review,safe_read,safe_write
from src.workflows.live_acceptance import safe_read as read_live

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',required=True,choices=('template','review'))
    p.add_argument('--environment',default='DEV',choices=('DEV','STAGING'))
    p.add_argument('--out',required=True)
    p.add_argument('--manifest')
    p.add_argument('--live-ledger')
    a=p.parse_args()
    if a.mode=='template':
        result=template(a.environment).model_dump(mode='json');ok=True
    else:
        if not a.manifest or not a.live_ledger:p.error('review requires --manifest and --live-ledger')
        result=review(safe_read(a.manifest),read_live(a.live_ledger));ok=result['structurally_complete']
    safe_write(a.out,result)
    print(json.dumps({'story':'CAMCP-74','mode':a.mode,'complete':ok,'output':a.out}))
    return 0 if ok else 2
if __name__=='__main__':raise SystemExit(main())
