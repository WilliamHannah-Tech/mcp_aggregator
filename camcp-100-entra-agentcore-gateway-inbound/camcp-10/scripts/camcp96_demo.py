"""Local deterministic failure-injection only: no SQS, providers, Cedar or cloud calls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from src.resilience_replay import RecoveryDenied
from tests.test_camcp96_resilience import NOW, SHA, ledger, delivery, health

CASES=[
 ('first_claim',lambda:ledger().claim(delivery(),health(),now_epoch=NOW).status=='CLAIMED'),
 ('identical_replay',lambda:(lambda l:l.claim(delivery(),health(),now_epoch=NOW).status=='CLAIMED' and l.claim(delivery(),health(),now_epoch=NOW).status=='DUPLICATE' and l.claims==1)(ledger())),
 ('provider_failure_denied',lambda:ledger().claim(delivery(),health(fault='PROVIDER_DOWN'),now_epoch=NOW)),
 ('mcp_failure_denied',lambda:ledger().claim(delivery(),health(fault='MCP_DOWN'),now_epoch=NOW)),
 ('cedar_failure_denied',lambda:ledger().claim(delivery(),health(fault='CEDAR_DOWN'),now_epoch=NOW)),
 ('broker_failure_denied',lambda:ledger().claim(delivery(),health(fault='BROKER_DOWN'),now_epoch=NOW)),
 ('timeout_denied',lambda:ledger().claim(delivery(),health(fault='TIMEOUT'),now_epoch=NOW)),
 ('network_partition_denied',lambda:ledger().claim(delivery(),health(fault='NETWORK_PARTITION'),now_epoch=NOW)),
 ('user_revoked_denied',lambda:ledger(revoked=True)),
 ('consent_revoked_denied',lambda:ledger(consent_current=False)),
 ('cedar_log_only_denied',lambda:ledger(cedar_enforce=False)),
 ('audit_outage_denied',lambda:ledger().claim(delivery(),health(audit_healthy=False),now_epoch=NOW)),
 ('forbidden_target_denied',lambda:ledger().claim(delivery(target_ref='DirectMCP_123'),health(),now_epoch=NOW)),
 ('wrong_operation_denied',lambda:ledger().claim(delivery(operation_ref='OtherOperation'),health(),now_epoch=NOW)),
 ('budget_exhausted_denied',lambda:(lambda l:(l.claim(delivery(),health(),now_epoch=NOW),l.claim(delivery(effect_ref='Effect_002',message_ref='Message_002',idempotency_ref='Idempotency_002'),health(),now_epoch=NOW)))(ledger(max_messages=1,max_effects=1))),
 ('max_attempts_denied',lambda:ledger().claim(delivery(attempt=4),health(),now_epoch=NOW)),
 ('replay_argument_tamper_denied',lambda:(lambda l:(l.claim(delivery(),health(),now_epoch=NOW),l.claim(delivery(payload_sha256='f'*64),health(),now_epoch=NOW)))(ledger())),
 ('unknown_outcome_quarantined',lambda:(lambda l,q:l.claim(q,health(),now_epoch=NOW).status=='CLAIMED' and l.unknown(q).status=='UNKNOWN_QUARANTINED')(ledger(),delivery())),
 ('cancellation_denied',lambda:(lambda l:(l.cancel(),l.claim(delivery(),health(),now_epoch=NOW)))(ledger())),
 ('audit_chain_valid',lambda:(lambda l:l.claim(delivery(),health(),now_epoch=NOW).status=='CLAIMED' and l.verify_audit())(ledger())),
]
DENY={name for name,_ in CASES if name.endswith('_denied')}

def parallel_probes():
    l=ledger();h=health();q=delivery()
    with ThreadPoolExecutor(max_workers=12) as pool:
        states=list(pool.map(lambda _:l.claim(q,h,now_epoch=NOW).status,range(32)))
    return states.count('CLAIMED')==1 and states.count('DUPLICATE')==31 and l.claims==1 and l.verify_audit()

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp96-offline.json');args=p.parse_args()
    results=[]
    for name,func in CASES:
        try:
            result=func()
            ok=(name not in DENY and result is True)
            observed='OFFLINE_PASS' if ok else 'UNEXPECTED_RESULT'
        except RecoveryDenied:
            ok=name in DENY;observed='DENIED'
        except Exception:
            ok=False;observed='UNEXPECTED_ERROR'
        results.append({'scenario':name,'expected':'DENIED' if name in DENY else 'OFFLINE_PASS','observed':observed,'passed':ok})
    ok=parallel_probes()
    results.append({'scenario':'concurrent_duplicate_claims','expected':'OFFLINE_PASS','observed':'OFFLINE_PASS' if ok else 'UNEXPECTED','passed':ok})
    data={'story':'CAMCP-96','mode':'OFFLINE_IN_PROCESS_SIMULATION_ONLY','cases':results,
          'passed':sum(r['passed'] for r in results),'total':len(results),'failed':sum(not r['passed'] for r in results),
          'real_sqs_verified':False,'cross_worker_idempotency_verified':False,'real_cedar_verified':False,
          'real_provider_failure_tested':False,'durable_budget_verified':False,'live_rollback_verified':False,
          'original_cloud_audit_verified':False,'production_certified':False}
    path=Path(args.out);path.parent.mkdir(exist_ok=True,parents=True);path.write_text(json.dumps(data,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-96 offline probes: {data['passed']}/{data['total']} PASS; cloud tests NOT_RUN")
    if data['failed']:raise SystemExit(1)
if __name__=='__main__':main()
