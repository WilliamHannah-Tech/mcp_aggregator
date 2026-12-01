"""CAMCP-81 offline rehearsal, metadata inventory and structural acceptance review."""
import argparse
from src.acceptance_runner import simulate, inventory, AcceptanceInventory, review_live_readiness
from src.operator_handoff import write_safe,read_safe,AcceptanceLedger

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mode',choices=('simulate','inventory','review'),required=True)
    p.add_argument('--environment',choices=('DEV','STAGING'),default='DEV')
    p.add_argument('--live-ledger');p.add_argument('--inventory');p.add_argument('--out',required=True)
    a=p.parse_args()
    if a.mode=='simulate':
        result=simulate().model_dump(mode='json')
        ok=result['passed']==result['total']
    elif a.mode=='inventory':
        result=inventory(a.environment).model_dump(mode='json');ok=True
    else:
        if not a.live_ledger or not a.inventory:p.error('review needs --live-ledger and --inventory')
        result=review_live_readiness(read_safe(a.live_ledger,AcceptanceLedger),
                                    read_safe(a.inventory,AcceptanceInventory))
        ok=result['structurally_complete']
    write_safe(a.out,result)
    print(f"CAMCP-81 {a.mode}: {'OFFLINE/STRUCTURAL PASS' if ok else 'INCOMPLETE'}; {a.out}")
    return 0 if ok else 2
if __name__=='__main__':raise SystemExit(main())
