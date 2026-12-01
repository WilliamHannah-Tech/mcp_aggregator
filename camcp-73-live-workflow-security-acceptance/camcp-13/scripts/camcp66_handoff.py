"""CAMCP-66 offline Cedar operator manifest and 100-point defense checker; no AWS calls."""
import argparse
import json
from src.agent_ii.cedar_operator import template,save,load,load_live,review

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=('template','review'),required=True)
    p.add_argument('--out',required=True)
    p.add_argument('--manifest')
    p.add_argument('--live-ledger')
    p.add_argument('--environment',choices=('DEV','STAGING'),default='DEV')
    a=p.parse_args()
    if a.mode=='template':
        result=template(a.environment).model_dump(mode='json');complete=True
    else:
        if not a.manifest or not a.live_ledger:p.error('review requires --manifest and --live-ledger')
        result=review(load(a.manifest),load_live(a.live_ledger));complete=result['handoff_structurally_complete']
    save(a.out,result)
    print(json.dumps({'story':'CAMCP-66','mode':a.mode,'complete':complete,'out':a.out,'production_certified':False}))
    return 0 if complete else 2

if __name__=='__main__':raise SystemExit(main())
