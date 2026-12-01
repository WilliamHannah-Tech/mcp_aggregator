"""CAMCP-67: local-only ASL export and twelve adversarial structural checks."""
import argparse
import json
from pathlib import Path
from scripts.camcp8_workflow_demo import demo
from src.workflows.bounded_standard import (
    BoundedConfig, TrustedOperation, build_bounded_standard,
    inspect_bounded_standard, review_bounded_standard,
)


def run():
    b=demo()
    cfg=BoundedConfig(base=b,reserve_lambda_arn=(
        f'arn:aws:lambda:{b.region}:{b.account_id}:function:CAMCPReserve'))
    operation=TrustedOperation(operation_ref='Operation_123',
        tool_args_sha256='b'*64, checkpoint_ref='Checkpoint_123')
    asl=build_bounded_standard(cfg)
    review=review_bounded_standard(cfg,operation)
    cases=[]
    def one(name, mutate):
        d=json.loads(json.dumps(asl));mutate(d)
        findings=inspect_bounded_standard(d)
        cases.append({'name':name,'outcome':'PASS' if findings else 'FAIL',
                      'expected':'LOCAL_DENIAL','observed':'LOCAL_DENIAL' if findings else 'UNSAFE_ACCEPT',
                      'reason_count':len(findings)})
    one('wrong_start',lambda d:d.update(StartAt='Succeeded'))
    one('injected_github_write',lambda d:d['States'].update(GitHubDispatch={'Type':'Succeed'}))
    one('caller_controls_approval',lambda d:d['States']['NeedsApproval']['Choices'][0].update(Variable='$.approval_required'))
    one('approval_bypass',lambda d:d['States']['VerifyApproval']['Choices'][0].update(Next='Succeeded'))
    one('permit_bypass',lambda d:d['States']['VerifyCurrentPermit'].update(Default='Succeeded'))
    one('reservation_retry',lambda d:d['States']['ReserveOperation'].update(Retry=[{'MaxAttempts':9}]))
    one('checkpoint_retry',lambda d:d['States']['Checkpoint'].update(Retry=[{'MaxAttempts':9}]))
    one('callback_wrong_token',lambda d:d['States']['WaitForApproval']['Parameters']['Payload'].update({'TaskToken.$':'$.clientToken'}))
    one('callback_no_timeout',lambda d:d['States']['WaitForApproval'].update(TimeoutSeconds=999999))
    one('missing_denial',lambda d:d['States']['Denied'].update(Type='Succeed'))
    one('lambda_catch_bypass',lambda d:d['States']['Reauthorize']['Catch'][0].update(Next='Succeeded'))
    one('token_in_payload',lambda d:d['States']['Checkpoint']['Parameters']['Payload'].update(access_token='pretend-secret'))
    return cfg,asl,review,cases


def main():
    p=argparse.ArgumentParser(description='CAMCP-67 local-only blueprint and negative tests')
    p.add_argument('--out',default='evidence/camcp67-offline.json')
    p.add_argument('--asl',default='evidence/camcp67-standard.asl.json')
    args=p.parse_args()
    cfg,asl,review,cases=run()
    report={'story':'CAMCP-67','mode':'OFFLINE_SIMULATED','structural_checks':list(inspect_bounded_standard(asl)),
        'workflow_states':len(asl['States']),'passed':sum(x['outcome']=='PASS' for x in cases),
        'total':len(cases),'scenarios':cases,'review':review.model_dump(),
        'aws_validate_state_machine':'NOT_RUN','aws_executions':'NOT_RUN',
        'callback_credentials_issued':False,'github_calls_performed':False,
        'production_certified':False}
    for filename,obj in [(args.out,report),(args.asl,asl)]:
        f=Path(filename);f.parent.mkdir(parents=True,exist_ok=True)
        f.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'story':report['story'],'offline_scenarios_passed':report['passed'],
        'offline_scenarios_total':report['total'],'aws_validation':'NOT_RUN',
        'production_certified':False},indent=2))
    return 0 if report['passed']==report['total'] and not report['structural_checks'] else 2
if __name__=='__main__':raise SystemExit(main())
