"""CAMCP-72 deterministic local-only demo. No AWS/GitHub calls."""
import argparse
import json
from pathlib import Path
from workflows.github_idempotency import review_write,reconcile_unknown,InjectedLedger,WriteDenied
from tests.test_camcp72_idempotency import NOW,intent,protected,remote,Source


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--out',default='evidence/camcp72-offline.json')
    args=ap.parse_args()
    rows=[]
    def case(name,fn,expected):
        try:
            value=fn()
            got=value.disposition if hasattr(value,'disposition') else str(value)
        except WriteDenied:
            got='DENIED'
        rows.append({'case':name,'expected':expected,'observed':got,'passed':got==expected})
    case('new operation review',lambda:review_write(intent(),Source(),now_epoch=NOW),'FIRST_ATTEMPT_REVIEW')
    case('reserved is held',lambda:review_write(intent(),Source(protected(status='RESERVED')),now_epoch=NOW),'HOLD_UNKNOWN')
    case('inflight is held',lambda:review_write(intent(),Source(protected(status='IN_FLIGHT')),now_epoch=NOW),'HOLD_UNKNOWN')
    case('ambiguous outcome is held',lambda:review_write(intent(),Source(protected(status='UNKNOWN_OUTCOME')),now_epoch=NOW),'HOLD_UNKNOWN')
    case('confirmed has no write',lambda:review_write(intent(),Source(protected(status='CONFIRMED')),now_epoch=NOW),'ALREADY_CONFIRMED')
    case('argument change denied',lambda:review_write(intent(args_sha256='f'*64),Source(),now_epoch=NOW),'DENIED')
    case('approval revoked',lambda:review_write(intent(),Source(protected(human_approval_current=False)),now_epoch=NOW),'DENIED')
    case('readonly target denied',lambda:review_write(intent(),Source(protected(readonly_target=True)),now_epoch=NOW),'DENIED')
    case('emergency revoke denied',lambda:review_write(intent(),Source(protected(emergency_revoked=True)),now_epoch=NOW),'DENIED')
    case('exact commit provenance evidence',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(),now_epoch=NOW),'ALREADY_CONFIRMED')
    case('same file contents but marker missing',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(verified_commit_marker=None),now_epoch=NOW),'MANUAL_REVIEW')
    case('provenance unverified',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(commit_provenance_verified=False),now_epoch=NOW),'MANUAL_REVIEW')
    case('wrong repository denied',lambda:reconcile_unknown(protected(status='UNKNOWN_OUTCOME'),remote(owner='WrongOwner'),now_epoch=NOW),'DENIED')
    case('changed current role denied',lambda:review_write(intent(),Source(protected(),protected(actor_current=False)),now_epoch=NOW),'DENIED')
    report={'story':'CAMCP-72','mode':'OFFLINE_SIMULATED','github_writes_performed':False,'aws_calls_performed':False,
        'execution_permitted':False,'live_tests':'NOT_RUN','passed':sum(r['passed'] for r in rows),'total':len(rows),'cases':rows}
    dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(f'CAMCP-72 offline scenarios: {report["passed"]}/{report["total"]} passed; AWS/GitHub calls: NONE')
    if report['passed']!=report['total']:raise SystemExit(1)

if __name__=='__main__':main()
