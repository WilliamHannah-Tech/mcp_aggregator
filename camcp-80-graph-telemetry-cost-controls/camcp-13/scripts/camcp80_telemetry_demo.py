"""CAMCP-80: simulated budget-review and metadata-only audit, no AWS/LLM calls."""
import argparse
import json
from pathlib import Path
from src.orchestration.telemetry_budget import TelemetryDenied, metadata_event
from tests.test_camcp80_telemetry import budget, intent, review, usage, Source, NOW


def run():
    scenarios=[]
    def check(label,expected,fn):
        try:
            out=fn()
            observed='REVIEW_ONLY' if (not out.execution_permitted and not out.budget_reserved_live and not out.llm_invoked) else 'UNSAFE'
        except TelemetryDenied:
            observed='DENIED'
        scenarios.append({'name':label,'expected':expected,'observed':observed,'passed':expected==observed})
    check('valid_reserved_budget_review','REVIEW_ONLY',lambda:review())
    check('repeated_review_is_still_not_a_reservation','REVIEW_ONLY',lambda:review())
    check('revoked_employee','DENIED',lambda:review(b=budget(user_revoked=True)))
    check('operation_cancelled','DENIED',lambda:review(b=budget(cancelled=True)))
    check('cedar_not_enforcing','DENIED',lambda:review(b=budget(cedar_enforce=False)))
    check('consent_revoked','DENIED',lambda:review(b=budget(consent_current=False)))
    check('budget_source_stale','DENIED',lambda:review(b=budget(observed_epoch=NOW-6)))
    check('wall_deadline_insufficient','DENIED',lambda:review(b=budget(deadline_epoch=NOW+10)))
    check('operation_token_budget_exceeded','DENIED',lambda:review(t=19001))
    check('per_user_token_budget_exceeded','DENIED',lambda:review(b=budget(user_spent_tokens=99999)))
    check('operation_spend_budget_exceeded','DENIED',lambda:review(b=budget(spent_microusd=999999)))
    check('per_user_spend_budget_exceeded','DENIED',lambda:review(b=budget(user_spent_microusd=1999999)))
    check('node_call_budget_exceeded','DENIED',lambda:review(b=budget(node_calls=8)))
    check('provider_logging_review_missing','DENIED',lambda:review(b=budget(provider_invocation_logging_reviewed=False)))
    check('forged_admin_in_intent','DENIED',lambda:review(i=intent().model_copy(update={'role':'Admin'})))
    check('policy_read_outage','DENIED',lambda:review(s=type('Down',(),{'current_budget':lambda self,op: (_ for _ in ()).throw(RuntimeError('secret'))})()))
    audit=metadata_event(review(),node='model_invoke',result='OK',usage=usage()).model_dump()
    report={'story':'CAMCP-80','mode':'OFFLINE_SIMULATED','live_model_calls':False,'aws_calls':False,
        'budget_reserved_live':False,'provider_logging_verified_live':False,
        'scenarios':scenarios,'passed':sum(s['passed'] for s in scenarios),'total':len(scenarios),
        'sample_safe_audit':audit}
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp80-offline.json');args=p.parse_args()
    result=run();out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(f"CAMCP-80 OFFLINE {result['passed']}/{result['total']} PASS; AWS/LLM calls NONE")
    if result['passed']!=result['total']:raise SystemExit(1)
