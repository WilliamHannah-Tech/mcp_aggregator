"""CAMCP-90 operator handoff; no deployment or external actions."""
import argparse,json
from pathlib import Path
from src.crew_acceptance import AcceptanceLedger, initial_ledger
from src.crew_operator_handoff import OperatorManifest,StudentDefense,initial_manifest,initial_defense,review_handoff

def write(path,model):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(model.model_dump(mode='json'),indent=2)+'\n',encoding='utf-8')

def main():
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=('init','review'))
    p.add_argument('--environment',choices=('DEV','STAGING'),default='STAGING')
    p.add_argument('--live',default='evidence/camcp89-live-ledger.json')
    p.add_argument('--operator',default='evidence/camcp90-operator-manifest.json')
    p.add_argument('--defense',default='evidence/camcp90-student-defense.json')
    p.add_argument('--out',default='evidence/camcp90-review.json')
    a=p.parse_args()
    if a.mode=='init':
        for path,obj in ((a.live,initial_ledger(a.environment)),(a.operator,initial_manifest(a.environment)),
                         (a.defense,initial_defense(a.environment))):
            if Path(path).exists():raise SystemExit('Refusing to overwrite existing ledger: '+path)
            write(path,obj)
        print('Initialized 32 live NOT_RUN, 24 operator NOT_RUN, student 0/100')
        return 0
    ledger=AcceptanceLedger.model_validate_json(Path(a.live).read_text())
    operator=OperatorManifest.model_validate_json(Path(a.operator).read_text())
    defense=StudentDefense.model_validate_json(Path(a.defense).read_text())
    report=review_handoff(ledger,operator,defense);write(a.out,report)
    print('CAMCP-90 review: live %d/32 reported PASS, operator %d/24 reported PASS, student %d/100; production_certified=false' %
          (report.live_acceptance_pass_records,report.operator_pass_records,report.student_points))
    return 2

if __name__=='__main__':raise SystemExit(main())
