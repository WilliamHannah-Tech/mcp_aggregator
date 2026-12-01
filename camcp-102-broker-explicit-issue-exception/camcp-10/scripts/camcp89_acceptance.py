"""CAMCP-89 read-only local acceptance runner. Never contacts external systems."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.crew_acceptance import initial_ledger,review_ledger,AcceptanceLedger
from src.crew_adversarial import exercise

def dump(path,value):
    target=Path(path);target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(value.model_dump(mode='json'),indent=2)+'\n',encoding='utf-8')

def main():
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=('simulate','init-live','review-live'))
    p.add_argument('--environment',choices=('DEV','STAGING'),default='STAGING')
    p.add_argument('--ledger',default='evidence/camcp89-live-ledger.json')
    p.add_argument('--out',default='evidence/camcp89-offline.json')
    a=p.parse_args()
    if a.mode=='simulate':
        result=exercise();dump(a.out,result)
        print('CAMCP-89 OFFLINE: %d/%d passed; LIVE calls: 0'%(result.passed,result.total))
        return 0 if result.passed==result.total else 1
    if a.mode=='init-live':
        dump(a.ledger,initial_ledger(a.environment));print('LIVE ledger initialized: 32 NOT_RUN')
        return 0
    record=AcceptanceLedger.model_validate_json(Path(a.ledger).read_text())
    report=review_ledger(record);dump(a.out,report)
    print('CAMCP-89 LIVE LEDGER: %d/32 reported PASS, %d NOT_RUN; security not certified'%(report.passing_records,report.not_run_records))
    return 2

if __name__=='__main__':raise SystemExit(main())
