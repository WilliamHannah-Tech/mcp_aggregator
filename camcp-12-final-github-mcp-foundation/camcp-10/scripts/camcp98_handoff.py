"""CAMCP-98 offline operator/education handoff. Not a release authority."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from src.independent_acceptance import AcceptanceBundle
from src.security_operator_handoff import (initial_manifest,initial_defense,OperatorManifest,
     Defense,review_handoff,HandoffDenied)


def save(path,model,*,overwrite=False):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists() and not overwrite:raise SystemExit(f'Refusing to overwrite recorded evidence: {p}')
    p.write_text(json.dumps(model.model_dump(mode='json'),indent=2,sort_keys=True)+'\n',encoding='utf-8')


def main():
    p=argparse.ArgumentParser(description='CAMCP-98 structural evidence review only. Never certifies production.')
    p.add_argument('command',choices=['init','review'])
    p.add_argument('--environment',choices=['DEV','STAGING'],default='STAGING')
    p.add_argument('--live',default='evidence/camcp97-live-bundle.json')
    p.add_argument('--operator',default='evidence/camcp98-operator-manifest.json')
    p.add_argument('--defense',default='evidence/camcp98-student-defense.json')
    p.add_argument('--out',default='evidence/camcp98-review.json')
    a=p.parse_args()
    if a.command=='init':
        # Explicitly refuse to overwrite both ledgers individually; avoid partial write.
        if Path(a.operator).exists() or Path(a.defense).exists():
            raise SystemExit('Refusing to overwrite existing operator or defense ledger')
        save(a.operator,initial_manifest(a.environment));save(a.defense,initial_defense(a.environment))
        print('CAMCP-98 initialized 24 NOT_RUN operator controls and 0/100 student points; no cloud proof')
        return
    try:
        b=AcceptanceBundle.model_validate_json(Path(a.live).read_text(encoding='utf-8'))
        m=OperatorManifest.model_validate_json(Path(a.operator).read_text(encoding='utf-8'))
        g=Defense.model_validate_json(Path(a.defense).read_text(encoding='utf-8'))
        result=review_handoff(b,m,g)
    except Exception as exc:
        raise SystemExit('DENIED: malformed, missing or inconsistent handoff evidence') from exc
    save(a.out,result,overwrite=True)
    print(f'CAMCP-98: {result.live_gates_self_reported_pass}/32 live self-reports; '
          f'{result.operator_pass}/24 operator self-reports; '
          f'{result.student_points}/100 student points; independent release BLOCKED')
    raise SystemExit(2)

if __name__=='__main__':main()
