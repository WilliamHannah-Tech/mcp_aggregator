"""CAMCP-69 OFFLINE_SIMULATED human callback checks. No Step Functions calls."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.workflows.approval_callback import CallbackDenied,review_human_callback
from tests.test_camcp69_callback import intent,approval,Source,NOW

def run():
    cases=[]
    def check(label,make,denied):
        try:
            x=make();correct=not denied and x.decision=='REVIEW_ONLY' and not x.callback_authorized_to_execute
        except CallbackDenied:
            correct=denied
        cases.append({'case':label,'outcome':'PASS' if correct else 'FAIL','classification':'OFFLINE_SIMULATED'})
    check('approved independent reviewer produces review-only',lambda:review_human_callback(intent(),Source(),now_epoch=NOW),False)
    check('explicit rejection is not approval',lambda:review_human_callback(intent(decision='REJECT'),Source(),now_epoch=NOW),False)
    for name,changes in [
        ('self approval',{'reviewer_subject':'Subject_123'}),
        ('missing verified MFA',{'reviewer_mfa_verified':False}),
        ('cross-tenant reviewer',{'reviewer_tenant_id':'Tenant_999'}),
        ('expired approval',{'expires_epoch':NOW}),
        ('revoked approval',{'status':'REVOKED'}),
        ('Cedar LOG_ONLY',{'cedar_enforce':False}),
        ('consent revoked',{'consent_current':False}),
        ('emergency revocation',{'emergency_revoked':True}),
        ('authorization source down',{'services_healthy':False}),
        ('stale reviewer evidence',{'observed_epoch':NOW-8}),
    ]:
        check(name,lambda change=changes:review_human_callback(intent(),Source(before=approval(**change)),now_epoch=NOW),True)
    check('callback generation swapped after claim',lambda:review_human_callback(intent(),Source(after=approval(status='CLAIMED',task_generation=2)),now_epoch=NOW),True)
    check('permission removed after claim',lambda:review_human_callback(intent(),Source(after=approval(status='CLAIMED',resource_grant_current=False)),now_epoch=NOW),True)
    s=Source();review_human_callback(intent(),s,now_epoch=NOW)
    check('duplicate one-time claim',lambda:review_human_callback(intent(),s,now_epoch=NOW),True)
    return {'schema':'camcp69.offline-callback.v1','classification':'OFFLINE_SIMULATED',
        'cases':cases,'passed':sum(c['outcome']=='PASS' for c in cases),'total':len(cases),
        'step_functions_callback_executed':False,'task_token_created':False,'token_vault_provisioned':False,
        'jwt_or_mfa_verified_live':False,'dynamodb_atomic_race_verified':False,'live_enforce_verified':False,
        'production_ready':False}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',default='evidence/camcp69-offline.json')
    a=p.parse_args();r=run()
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"CAMCP-69 offline scenarios: {r['passed']}/{r['total']}; real callbacks: 0")
    return 0 if r['passed']==r['total'] else 2
if __name__=='__main__':raise SystemExit(main())
