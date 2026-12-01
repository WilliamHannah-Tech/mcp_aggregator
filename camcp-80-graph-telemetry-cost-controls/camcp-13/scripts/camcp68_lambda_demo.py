"""CAMCP-68 OFFLINE_SIMULATED Lambda trust-boundary checks. No AWS calls."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from pydantic import ValidationError
from src.workflows.lambda_tasks import ContractDenied, assess_task, lambda_handler
from tests.test_camcp68_lambda_tasks import event, auth, Source, NOW


def run() -> dict:
    tests = []
    def trial(name, fn, expect_deny):
        try:
            result = fn()
            denied = getattr(result, 'decision', None) == 'DENIED' if not expect_deny else False
            valid = (not expect_deny and denied)
        except (ContractDenied, ValidationError):
            valid = expect_deny
        tests.append({'scenario': name, 'outcome': 'PASS' if valid else 'FAIL',
                      'mode': 'OFFLINE_SIMULATED'})
    trial('read contract review cannot permit execution', lambda: assess_task(event(), Source(), stage='reauthorize', now_epoch=NOW), False)
    trial('write tool unavailable', lambda: assess_task(event(), Source(auth(write_tool=True)), stage='reauthorize', now_epoch=NOW), True)
    trial('Cedar LOG_ONLY rejected', lambda: assess_task(event(), Source(auth(cedar_enforce=False)), stage='reauthorize', now_epoch=NOW), True)
    trial('revoked entitlement rejected', lambda: assess_task(event(), Source(auth(emergency_revoked=True)), stage='reauthorize', now_epoch=NOW), True)
    trial('expired source observation rejected', lambda: assess_task(event(), Source(auth(observed_at_epoch=NOW-7)), stage='reauthorize', now_epoch=NOW), True)
    trial('changed args rejected', lambda: assess_task(event(), Source(auth(tool_args_sha256='c'*64)), stage='reauthorize', now_epoch=NOW), True)
    trial('missing approval rejected', lambda: assess_task(event(), Source(auth(approval_required=True,independent_approval_current=False)), stage='reauthorize', now_epoch=NOW), True)
    trial('broker outage rejected', lambda: assess_task(event(), Source(auth(authorization_services_healthy=False)), stage='reauthorize', now_epoch=NOW), True)
    trial('cross-principal unexpected field rejected', lambda: assess_task(event().model_copy(update={'subject_id':'Admin_123'}), Source(), stage='validate', now_epoch=NOW), True)
    trial('checkpoint is contract-only', lambda: assess_task(event(), Source(), stage='checkpoint', now_epoch=NOW), False)
    handler = lambda_handler({'decision':'CURRENTLY_PERMITTED','access_token':'NO_REAL_TOKEN'})
    return {'schema': 'camcp68.offline-lambda.v1', 'classification': 'OFFLINE_SIMULATED',
            'cases': tests, 'passed': sum(x['outcome']=='PASS' for x in tests),
            'total': len(tests), 'handler_remains_denied': handler['decision']=='DENIED',
            'lambda_deployed': False, 'jwt_verified_with_provider': False,
            'cedar_aws_executed': False, 'github_dispatched': False,
            'approval_claimed': False, 'checkpoint_written': False,
            'production_ready': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', default='evidence/camcp68-offline.json')
    args = p.parse_args()
    report = run()
    dest = Path(args.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n', encoding='utf-8')
    print(f"CAMCP-68 offline cases: {report['passed']}/{report['total']}; live Lambda calls: 0")
    return 0 if report['passed']==report['total'] and report['handler_remains_denied'] else 2

if __name__ == '__main__':
    raise SystemExit(main())
