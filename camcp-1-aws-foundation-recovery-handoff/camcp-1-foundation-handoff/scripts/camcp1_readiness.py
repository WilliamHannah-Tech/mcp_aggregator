import argparse
import json
from pathlib import Path
from src.foundation_readiness import initial_ledger, review

def main():
    parser = argparse.ArgumentParser(description='CAMCP-1 inventory/release HOLD: no cloud calls')
    parser.add_argument('action', choices=['init', 'review'])
    parser.add_argument('--ledger', default='evidence/camcp1-live-ledger.json')
    parser.add_argument('--out', default='evidence/camcp1-readiness.json')
    args = parser.parse_args()
    ledger = Path(args.ledger)
    if args.action == 'init':
        if ledger.exists():
            parser.error('ledger already exists; refusing overwrite')
        ledger.parent.mkdir(parents=True,exist_ok=True)
        ledger.write_text(json.dumps(initial_ledger(),indent=2)+'\n')
        print(f'initialized {ledger}')
        return 0
    data = json.loads(ledger.read_text())
    result = review(data)
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))
    return 2

if __name__ == '__main__':
    raise SystemExit(main())
