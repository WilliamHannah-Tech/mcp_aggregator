"""CAMCP-55 synthetic per-user GitHub consent and isolation, never live AWS."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.github_user_consent import plan_user_consent
from src.mcp_trust.registry import TrustDenied
from tests.test_camcp55_consent import Source,NOW,association,principal,target,intent

def main():
    p=argparse.ArgumentParser(description='CAMCP-55 OFFLINE_SIMULATED OAuth isolation cases')
    p.add_argument('--out',default='evidence/camcp55-offline.json')
    args=p.parse_args()
    cases=[
      ('approved_user_a',Source(),True),
      ('user_b_tries_user_a_grant',Source(p=principal(subject_id='employee_B',jwt_subject='employee_B')),False),
      ('cross_tenant_connection',Source(a=association().model_copy(update={'tenant_id':'tenant_999'})),False),
      ('consent_pending',Source(a=association(consent_state='PENDING')),False),
      ('consent_revoked',Source(a=association(consent_state='REVOKED')),False),
      ('target_not_ready',Source(t=target(target_ready=False)),False),
      ('entitlement_revoked',Source(p=principal(emergency_revoked=True)),False),
      ('broker_unavailable',Source(),False),
    ]
    rows=[]
    for name,source,expect in cases:
        if name=='broker_unavailable':
            def fail(**kw):raise TimeoutError('no broker')
            source.current_user_association=fail
        try:
            result=plan_user_consent(execution_ref='execution_1234',intent=intent(),source=source,now_epoch=NOW)
            got=result.decision=='REVIEW_ONLY'
        except TrustDenied:got=False
        rows.append({'case':name,'expected':'REVIEW_ONLY' if expect else 'DENY',
                     'observed':'REVIEW_ONLY' if got else 'DENY','pass':got==expect})
    report={'mode':'OFFLINE_SIMULATED','live_agentcore_verified':False,'live_github_consent_verified':False,
            'live_two_user_isolation':'NOT_RUN','live_credential_exchanges':0,'total':len(rows),
            'passed':sum(r['pass'] for r in rows),'cases':rows}
    path=Path(args.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-55 OFFLINE_SIMULATED: {report['passed']}/{report['total']} PASS | live=NOT_RUN | {path}")
    return 0 if report['passed']==report['total'] else 1
if __name__=='__main__':raise SystemExit(main())
