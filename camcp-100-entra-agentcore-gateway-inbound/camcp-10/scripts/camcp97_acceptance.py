"""CAMCP-97 independent live-acceptance coordination: offline inventory, no cloud calls."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
from src.independent_acceptance import (initial_bundle,AcceptanceBundle,review_bundle,AcceptanceDenied)

ROOT=Path(__file__).resolve().parents[1]

def source_digest():
    # Only source/test docs shipped in this archive, not evidence/result files.
    records=[]
    for dirname in ('src','tests'):
        for p in sorted((ROOT/dirname).glob('*.py')):
            records.append((p.relative_to(ROOT).as_posix(),hashlib.sha256(p.read_bytes()).hexdigest()))
    return hashlib.sha256(json.dumps(records,separators=(',',':')).encode()).hexdigest()

def write(path, payload, *, overwrite=False):
    p=Path(path)
    p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists() and not overwrite:raise SystemExit(f'Refusing to overwrite existing acceptance ledger: {p}')
    p.write_text(json.dumps(payload,indent=2,sort_keys=True)+'\n',encoding='utf-8')

def main():
    parser=argparse.ArgumentParser(description='CAMCP-97 structural evidence review; never production certification')
    parser.add_argument('command',choices=('init','review','inventory'))
    parser.add_argument('--environment',choices=('DEV','STAGING'),default='STAGING')
    parser.add_argument('--ledger',default='evidence/camcp97-live-bundle.json')
    parser.add_argument('--out',default='evidence/camcp97-readiness.json')
    a=parser.parse_args()
    if a.command=='init':
        b=initial_bundle(a.environment,source_digest())
        write(a.ledger,b.model_dump(mode='json'))
        print('CAMCP-97 initialized 32 NOT_RUN cases; actual original evidence required; no release authority')
        return
    if a.command=='inventory':
        b=initial_bundle(a.environment,source_digest())
        write(a.out,{'story':'CAMCP-97','source_digest':source_digest(),'gates':[
            {'gate':x.gate_id,'owner':x.owner,'source_story':x.source_story,'objective':x.objective,
             'requirement':'independent original service receipt and out-of-band reviewer'} for x in b.catalog],
            'cloud_tests_executed':False,'production_certified':False},overwrite=True)
        print('CAMCP-97 source-to-gate inventory: 32 pinned DEV/STAGING cases')
        return
    b=AcceptanceBundle.model_validate_json(Path(a.ledger).read_text(encoding='utf-8'))
    if b.source_tree_sha256!=source_digest():
        raise SystemExit('DENIED: pinned source tree hash differs from reviewed source')
    r=review_bundle(b)
    write(a.out,r.model_dump(mode='json'),overwrite=True)
    print(f'CAMCP-97 live structural review: {r.passing_self_reports}/32 self-reported PASS; '
          f'{r.evidence_references_matching_pass} matching receipt references; release BLOCKED')
    raise SystemExit(2)
if __name__=='__main__':main()
