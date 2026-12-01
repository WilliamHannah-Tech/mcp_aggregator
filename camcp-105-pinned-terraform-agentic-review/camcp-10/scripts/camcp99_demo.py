"""Synthetic CAMCP-99 trust-boundary checks; never touches AWS, Entra or GitHub."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.final_github_demo import Source,Denied
from src.final_demo_trust import review_trust
from tests.test_camcp99_trust import call,envelope,approval,NOW


def simulate():
    cases=[]
    def probe(name,c=None,e=None,a=None,expected='DENIED'):
        try:
            result=review_trust(c if c is not None else call(),Source(lambda:e if e is not None else envelope()),Source(lambda:a),NOW)
            observed=result.status
            assert not result.execution_permitted and not result.github_issue_created and not result.mcp_dispatched
        except (Denied,ValueError,TypeError,AttributeError):
            observed='DENIED'
        cases.append({'name':name,'expected':expected,'observed':observed,'passed':expected==observed})
    probe('read_only_repo_inspection',expected='OFFLINE_REVIEW_ONLY')
    probe('separately_approved_create_issue',call(tool_name='create_issue'),a=approval(),expected='OFFLINE_REVIEW_ONLY')
    probe('unapproved_issue_create',call(tool_name='create_issue'))
    for tool in ('create_pull_request','delete_issue','merge_pull_request'):
        probe('deny_'+tool,call(tool_name=tool),a=approval())
    probe('invalid_repo',call(repo_ref='other/repo'))
    probe('invalid_target',call(target_ref='other/target'))
    probe('invalid_operation',call(operation_ref='other_op'))
    for section,field in [('principal','signature_verified'),('principal','audience_verified'),('gateway','inbound_auth_enforced'),('gateway','direct_gateway_bypass_blocked'),('policy','cedar_enforce'),('policy','cedar_permit'),('policy','consent_current'),('policy','broker_bound_to_user'),('oauth','user_consent_current'),('oauth','broker_exchanged_for_target'),('oauth','token_fresh'),('target','catalog_authenticated'),('target','enterprise_direct_bypass_blocked')]:
        baseline=envelope();part=getattr(baseline,section).model_copy(update={field:False})
        probe('deny_'+section+'_'+field,e=baseline.model_copy(update={section:part}))
    probe('revoked_user',e=envelope(policy=envelope().policy.model_copy(update={'revoked':True})))
    probe('revoked_oauth',e=envelope(oauth=envelope().oauth.model_copy(update={'token_revoked':True})))
    probe('stale_catalog',e=envelope(target=envelope().target.model_copy(update={'observed_epoch':NOW-121})))
    probe('write_approval_wrong_user',call(tool_name='create_issue'),a=approval(subject_ref='other_user'))
    probe('write_approval_wrong_invocation',call(tool_name='create_issue'),a=approval(invocation_ref='other_inv'))
    probe('write_approval_not_security_approved',call(tool_name='create_issue'),a=approval(independently_approved_by_security=False))
    probe('write_approval_expired',call(tool_name='create_issue'),a=approval(expires_epoch=NOW))
    probe('forged_proposal_field',call().model_copy(update={'admin':True}))
    probe('forged_nested_policy_field',e=envelope(policy=envelope().policy.model_copy(update={'superuser':True})))
    ok=sum(c['passed'] for c in cases)
    return {'mode':'OFFLINE_FINAL_DEMO_TRUST_REVIEW_ONLY','total':len(cases),'passed':ok,'cases':cases,
        'live_entra_verified':False,'live_gateway_invoked':False,'live_cedar_verified':False,
        'live_github_oauth_exchanged':False,'mcp_dispatched':False,'github_issue_created':False,
        'security_signoff_verified':False,'production_certified':False}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--out',default='evidence/camcp99-offline.json');args=parser.parse_args()
    report=simulate();p=Path(args.out);p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(f"CAMCP-99 offline trust scenarios: {report['passed']}/{report['total']} PASS")
    return 0 if report['passed']==report['total'] else 1

if __name__=='__main__':raise SystemExit(main())
