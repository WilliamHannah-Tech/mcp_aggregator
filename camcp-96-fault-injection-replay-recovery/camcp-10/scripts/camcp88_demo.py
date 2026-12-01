"""CAMCP-88: deterministic offline budget/replay/cancellation adversarial demo."""
from __future__ import annotations
import argparse
import concurrent.futures
import json
from pathlib import Path
from src.crew_metering import MeteringDenied
from tests.test_camcp88_metering import ledger,req,usage,NOW,policy


def evidence():
    cases=[]
    def case(name,expected,fn):
        try:fn();actual='REVIEW_ONLY'
        except MeteringDenied:actual='DENIED'
        cases.append({'scenario':name,'expected':expected,'actual':actual,'passed':actual==expected})
    case('first_bounded_reservation','REVIEW_ONLY',lambda:ledger().reserve(req(),now_epoch=NOW))
    case('same_id_retry_is_idempotent','REVIEW_ONLY',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.reserve(req(),now_epoch=NOW)))(ledger()))
    case('altered_retry_denied','DENIED',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.reserve(req(reserve_tokens=200),now_epoch=NOW)))(ledger()))
    case('role_token_cap','DENIED',lambda:(lambda a:(a.reserve(req(reserve_tokens=350),now_epoch=NOW),a.reserve(req(invocation_ref='Invoke_456',reserve_tokens=100),now_epoch=NOW)))(ledger()))
    case('per_user_cost_cap','DENIED',lambda:(lambda a:(a.reserve(req(reserve_microusd=5000),now_epoch=NOW),a.reserve(req(invocation_ref='Invoke_456',agent_role='security',reserve_microusd=700),now_epoch=NOW)))(ledger(user_microusd_cap=5500)))
    case('no_unbounded_fanout','DENIED',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.reserve(req(invocation_ref='Invoke_456'),now_epoch=NOW)))(ledger(max_calls=1)))
    case('provider_token_overage','DENIED',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.settle('Invoke_123',usage(input_tokens=99,output_tokens=2,total_tokens=101),now_epoch=NOW)))(ledger()))
    case('provider_cost_overage','DENIED',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.settle('Invoke_123',usage(billed_microusd=1001),now_epoch=NOW)))(ledger()))
    case('unknown_response_locked','DENIED',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.unknown('Invoke_123'),a.settle('Invoke_123',usage(),now_epoch=NOW)))(ledger()))
    case('cancel_denies_new_call','DENIED',lambda:(lambda a:(a.cancel(),a.reserve(req(),now_epoch=NOW)))(ledger()))
    case('cancel_preserves_usage_settlement','REVIEW_ONLY',lambda:(lambda a:(a.reserve(req(),now_epoch=NOW),a.cancel(),a.settle('Invoke_123',usage(),now_epoch=NOW)))(ledger()))
    case('revoked_identity','DENIED',lambda:ledger(revoked=True))
    case('cedar_not_enforcing','DENIED',lambda:ledger(cedar_enforce=False))
    case('user_consent_lost','DENIED',lambda:ledger(consent_current=False))
    case('unreviewed_write_tools','DENIED',lambda:ledger(no_write_tools=False))
    case('wrong_run','DENIED',lambda:ledger().reserve(req(run_ref='CrewRun_456'),now_epoch=NOW))
    case('wrong_trace','DENIED',lambda:ledger().reserve(req(trace_sha256='b'*64),now_epoch=NOW))
    case('expired_run','DENIED',lambda:ledger().reserve(req(),now_epoch=NOW+30))
    a=ledger(max_calls=3,max_agent_calls=3)
    def compete(i):
        try:a.reserve(req(invocation_ref=f'Invoke_{i+100}'),now_epoch=NOW);return True
        except MeteringDenied:return False
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        results=list(pool.map(compete,range(32)))
    atomic_ok=sum(results)==3 and a.snapshot()['claims']==3
    cases.append({'scenario':'in_process_atomic_contention','expected':'EXACTLY_3','actual':'EXACTLY_3' if atomic_ok else 'WRONG','passed':atomic_ok})
    b=ledger();b.reserve(req(),now_epoch=NOW);b.settle('Invoke_123',usage(),now_epoch=NOW)
    return {'story':'CAMCP-88','mode':'OFFLINE_IN_PROCESS_SIMULATION','cloud_called':False,
        'crewai_invoked':False,'langgraph_invoked':False,'model_called':False,'mcp_dispatched':False,
        'production_certified':False,'durable_ledger':False,'shared_cross_run_user_budget':False,
        'sample_snapshot':b.snapshot(),'sample_audit':[e.model_dump(mode='json') for e in b.audit()],
        'scenarios':cases,'passed':sum(x['passed'] for x in cases),'total':len(cases)}


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp88-offline.json');a=p.parse_args()
    result=evidence();out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(f"CAMCP-88 OFFLINE: {result['passed']}/{result['total']} cases PASS; LIVE calls: 0")
    if result['passed']!=result['total']:raise SystemExit(1)
if __name__=='__main__':main()
