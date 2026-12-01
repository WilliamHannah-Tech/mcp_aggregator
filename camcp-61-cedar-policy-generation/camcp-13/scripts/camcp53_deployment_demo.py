"""CAMCP-53 offline demonstration only, never sends a request to AWS."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from tests.test_camcp53_deployment import setup, NOW
from src.mcp_trust.github_deployment import prepare_github_target_deployment,validate_aws_request_shape
from src.mcp_trust.registry import TrustDenied


def exercise():
    cases=[]
    for label,expected,field,change in [
        ('approved-request-preview','REVIEW',None,{}),
        ('wrong-security-ticket','DENY','approval',{'change_ticket':'SEC-9876'}),
        ('expired-approval','DENY','approval',{'expires_at_epoch':NOW}),
        ('callback-not-registered','DENY','provider_receipt',{'callback_registered_exactly':False}),
        ('unauthorized-redirect','DENY','approval',{'approved_return_url':'https://evil.example.com/oauth/callback'}),
        ('tool-catalog-drift','DENY','approved_catalog',{'registry_revision':2}),
        ('authorization-pending','DENY','discovered_catalog',{'status':'CREATE_PENDING_AUTH'}),
    ]:
        args=setup()
        if field:args[field]=args[field].model_copy(update=change)
        try:
            result=prepare_github_target_deployment(**args)
            validate_aws_request_shape(result)
            observed='REVIEW' if result.mode=='REVIEW_ONLY' and not result.ready_to_apply else 'UNEXPECTED'
        except TrustDenied:observed='DENY'
        cases.append(dict(case=label,expected=expected,observed=observed,status='PASS' if expected==observed else 'FAIL'))
    return dict(story='CAMCP-53',execution_mode='OFFLINE_SIMULATED',live_target_created=False,
        live_aws_tested=False,github_consent_verified=False,total=len(cases),
        passed=sum(c['status']=='PASS' for c in cases),cases=cases)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='evidence/camcp53-offline.json');a=parser.parse_args()
    result=exercise();path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({'execution_mode':result['execution_mode'],'passed':result['passed'],'total':result['total'],'out':str(path)}))
    return 0 if result['passed']==result['total'] else 1
if __name__=='__main__':raise SystemExit(main())
