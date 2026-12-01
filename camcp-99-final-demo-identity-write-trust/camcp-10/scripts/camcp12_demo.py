"""Offline final GitHub demo rehearsal and explicitly incomplete live ledger."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.final_github_demo import Source, DemoRequest,ProtectedDemoPolicy,WriteException,Denied,review_demo,init_ledger,review_ledger
NOW=1900000000
D='a'*64

def fixture():
    p=ProtectedDemoPolicy(operation_ref='op_demo',tenant_ref='tenant_demo',principal_ref='user_demo',repo_ref='org/repo-demo',gateway_ref='agentcore/demo',target_ref='github/official',policy_revision='rev_01',observed_epoch=NOW-10,expires_epoch=NOW+100,jwt_signature_verified=True,jwt_audience_gateway=True,issuer_trusted=True,subject_tenant_bound=True,gateway_inbound_auth=True,cedar_enforce=True,cedar_permit=True,consent_current=True,user_bound_github_oauth=True,outbound_token_audience_correct=True,broker_healthy=True,official_target_catalog_current=True,enterprise_direct_bypass_blocked=True,original_agents_readonly=True,egress_policy_current=True)
    r=DemoRequest(operation_ref='op_demo',task_ref='task_01',invocation_ref='inv_01',repo_ref='org/repo-demo',action='repo_read',target_ref='github/official',title_sha256=D,body_sha256=D)
    e=WriteException(operation_ref='op_demo',original_principal_ref='user_demo',tenant_ref='tenant_demo',repo_ref='org/repo-demo',target_ref='github/official',policy_revision='rev_01',invocation_ref='inv_01',expires_epoch=NOW+50,explicit_user_approval=True,security_approved=True,approval_reference_sha256=D)
    return p,r,e

def simulate():
    p,r,e=fixture()
    cases=[]
    def attempt(name,request=None,policy=None,exception=None,expected='DENIED'):
        try:
            receipt=review_demo(request or r,Source(lambda:policy or p),Source(lambda:exception),NOW)
            outcome='REVIEW_ONLY' if receipt.decision=='REVIEW_ONLY' else 'DENIED'
        except (Denied,ValueError):outcome='DENIED'
        cases.append({'case':name,'expected':expected,'observed':outcome,'passed':outcome==expected})
    attempt('approved_repository_read',expected='REVIEW_ONLY')
    attempt('approved_issue_rehearsal',r.model_copy(update={'action':'create_issue','is_human_approved':True}),exception=e,expected='REVIEW_ONLY')
    attempt('no_user_approval',r.model_copy(update={'action':'create_issue'}),exception=e)
    attempt('no_exception',r.model_copy(update={'action':'create_issue','is_human_approved':True}))
    for action in ('create_pull_request','delete_issue','merge_pull_request'):
        attempt('forbid_'+action,r.model_copy(update={'action':action,'is_human_approved':True}),exception=e)
    for field in ('jwt_signature_verified','jwt_audience_gateway','subject_tenant_bound','gateway_inbound_auth','cedar_enforce','cedar_permit','consent_current','user_bound_github_oauth','outbound_token_audience_correct','broker_healthy','official_target_catalog_current','enterprise_direct_bypass_blocked','original_agents_readonly','egress_policy_current'):
        attempt('deny_'+field,policy=p.model_copy(update={field:False}))
    attempt('deny_revoked_employee',policy=p.model_copy(update={'revoked':True}))
    attempt('deny_wrong_repository',request=r.model_copy(update={'repo_ref':'other/repo'}))
    attempt('deny_wrong_mcp_target',request=r.model_copy(update={'target_ref':'unknown/target'}))
    attempt('deny_expired_policy',policy=p.model_copy(update={'expires_epoch':NOW}))
    attempt('deny_stale_write_approval',request=r.model_copy(update={'action':'create_issue','is_human_approved':True}),exception=e.model_copy(update={'expires_epoch':NOW}))
    attempt('deny_other_user_approval',request=r.model_copy(update={'action':'create_issue','is_human_approved':True}),exception=e.model_copy(update={'original_principal_ref':'other_user'}))
    attempt('deny_forged_request_field',request=r.model_copy(update={'admin':True}))
    ok=sum(c['passed'] for c in cases)
    return {'mode':'OFFLINE_FINAL_DEMO_CONTRACT_ONLY','cases':cases,'passed':ok,'total':len(cases),
            'live_gateway_verified':False,'github_issue_created':False,'mcp_dispatched':False,'production_approved':False}

def save(path,data,overwrite=True):
    q=Path(path);q.parent.mkdir(parents=True,exist_ok=True)
    if not overwrite and q.exists():raise SystemExit('Refusing to overwrite existing live evidence')
    q.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=('simulate','init-live','review-live'));parser.add_argument('--out',required=True);parser.add_argument('--ledger')
    args=parser.parse_args()
    if args.mode=='simulate':
        result=simulate();save(args.out,result);print(f"OFFLINE {result['passed']}/{result['total']} local scenarios PASS");return 0 if result['passed']==result['total'] else 1
    if args.mode=='init-live':save(args.out,init_ledger().model_dump(mode='json'),overwrite=False);return 0
    if not args.ledger:raise SystemExit('--ledger required')
    from src.final_github_demo import LiveLedger
    raw=json.loads(Path(args.ledger).read_text())
    if not isinstance(raw,dict) or not isinstance(raw.get('gates'),list):raise SystemExit('Invalid live ledger JSON shape')
    raw['gates']=tuple(raw['gates'])
    record=LiveLedger.model_validate(raw)
    outcome=review_ledger(record);save(args.out,outcome);print(json.dumps(outcome));return 2
if __name__=='__main__':raise SystemExit(main())
