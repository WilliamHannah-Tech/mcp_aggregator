"""CAMCP-82 offline templates, inspection and independent acceptance checklist."""
import argparse
from src.operator_handoff import template_live,template_operator,AcceptanceLedger,HandoffManifest,assess,read_safe,write_safe

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',required=True,choices=('template-live','template-operator','review'))
    p.add_argument('--environment',choices=('DEV','STAGING'),default='DEV')
    p.add_argument('--live-ledger');p.add_argument('--operator-manifest');p.add_argument('--out',required=True)
    a=p.parse_args()
    if a.mode=='template-live':x=template_live(a.environment).model_dump(mode='json');ok=True
    elif a.mode=='template-operator':x=template_operator(a.environment).model_dump(mode='json');ok=True
    else:
        if not a.live_ledger or not a.operator_manifest:p.error('review requires both manifest paths')
        x=assess(read_safe(a.live_ledger,AcceptanceLedger),read_safe(a.operator_manifest,HandoffManifest));ok=x['structurally_complete']
    write_safe(a.out,x)
    print(f'CAMCP-82 {a.mode}: {"STRUCTURALLY COMPLETE (UNVERIFIED)" if ok and a.mode=="review" else "CREATED" if ok else "INCOMPLETE"}; {a.out}')
    return 0 if ok else 2

if __name__=='__main__':raise SystemExit(main())
