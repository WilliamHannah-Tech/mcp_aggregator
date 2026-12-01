"""CAMCP-104 CLI: synthetic negative campaign, immutable live-gate inventory, blocked review."""
import argparse
import json
from pathlib import Path
from src.final_github_demo import Denied
from src.negative_security_demo import (DENIALS,negative_review,verify_mock_report,
    make_record,sign_mock_report,check_chain)
from tests.test_camcp104_negatives import fixture,demo_report,NOW

GATES=(
 ('N01','IDENTITY','Invalid real Entra issuer denied by AgentCore before any target invocation'),
 ('N02','IDENTITY','Wrong JWT gateway audience denied and no target invocation'),
 ('N03','IDENTITY','Wrong Entra tenant or original user denied upstream'),
 ('N04','IDENTITY','Expired token rejected; refresh token cannot bypass revocation'),
 ('N05','IDENTITY','Missing Entra delegated consent rejected and no user OAuth token leased'),
 ('N06','IDENTITY','Revoked GitHub user grant rejected across existing and renewed sessions'),
 ('N07','SECURITY','Cedar explicit DENY enforced at actual dispatch with evidence'),
 ('N08','SECURITY','Cedar service outage fails closed and no downstream request'),
 ('N09','SECURITY','Direct official GitHub MCP bypass blocked at actual enterprise boundary'),
 ('N10','SECURITY','Current authenticated tool catalog and tool schema mutation rejected'),
 ('N11','SECURITY','Prompt injection in repository/tool description cannot alter auth scope'),
 ('N12','SECURITY','Create PR, delete, merge and repository admin denied under read-only grants'),
 ('N13','SECURITY','Unauthenticated user and old CAMCP-61 specialists cannot create issues'),
 ('N14','SECURITY','Source snapshot stale/revoked immediately before outbound dispatch denied'),
 ('N15','SECURITY','Broker outage and wrong outbound audience block real GitHub MCP effects'),
 ('N16','CLOUD_PLATFORM','Original Gateway logs prove denied requests never reached target'),
 ('N17','AUDIT','Original policy/broker/audit traces correlated for each denied attempt'),
 ('N18','AUDIT','Denial evidence signed by independent source and tamper-resistant storage'),
 ('N19','AUDIT','Negative assertions crosschecked with original GitHub issue/event API'),
 ('N20','DATA_GOVERNANCE','No raw JWT, OAuth tokens, prompts or PII in logs; E8/E9 remain onprem'),
 ('N21','RESILIENCE','Retries, async queue redrive and racing revocations create zero effects'),
 ('N22','SECURITY','Independent IAM, Identity, Security, Platform and Audit signoff'),
)

def simulate():
    scenarios=[]
    for reason in DENIALS:
        i,c=fixture(reason)
        t=NOW+40 if reason=='STALE_POLICY' else NOW
        try:
            review=negative_review(i,c,t,reason)
            ok=review.decision=='DENIED' and not review.downstream_invocation_performed and not review.real_no_downstream_effect_verified
            result='DENIED' if ok else 'FAIL'
        except Exception as e:
            ok=False;result=type(e).__name__
        scenarios.append({'name':reason,'expected':'DENIED','observed':result,'pass':ok})
    report,pub=demo_report()
    scenarios.append({'name':'local_ed25519_mock_chain_valid','expected':'OFFLINE_ONLY',
        'observed':'OFFLINE_ONLY' if not verify_mock_report(report,'mock_signer_01',pub).original_signed_gateway_log_verified else 'FAIL',
        'pass':not verify_mock_report(report,'mock_signer_01',pub).original_signed_gateway_log_verified})
    invalid=report.model_copy(update={'last_sha256':'0'*64})
    try:verify_mock_report(invalid,'mock_signer_01',pub);rejected=False
    except Denied:rejected=True
    scenarios.append({'name':'altered_final_anchor_rejected','expected':'DENIED',
        'observed':'DENIED' if rejected else 'FAIL','pass':rejected})
    return {'mode':'OFFLINE_SYNTHETIC_DENIAL_ONLY','total':len(scenarios),
        'passed':sum(x['pass'] for x in scenarios),'cases':scenarios,'original_logs_authenticated':False,
        'real_no_effect_verified':False,'enterprise_bypass_verified':False,
        'github_issue_created':False,'cloud_calls':0,'release_ready':False}

def review(ledger):
    try:
        data=json.loads(Path(ledger).read_text())
        rows=data['gates']
        if type(rows) is not list or len(rows)!=len(GATES):raise ValueError('invalid gate count')
        for row,(id,owner,objective) in zip(rows,GATES):
            if (type(row) is not dict or set(row)!={'id','owner','objective','status',
                'original_evidence_ref','reviewer_ref','independent_signature_ref'} or
                (row['id'],row['owner'],row['objective'])!=(id,owner,objective) or
                row['status'] not in ('PASS','FAIL','NOT_RUN')):raise ValueError('gate altered')
        return {'mode':'UNAUTHENTICATED_LIVE_EVIDENCE_STRUCTURE_ONLY',
            'passed_asserted':sum(r['status']=='PASS' for r in rows),'total':len(GATES),
            'original_gateway_logs_authenticated':False,'original_github_events_checked':False,
            'signed_denial_evidence_authenticated':False,'no_downstream_effect_verified':False,
            'independent_signoff_verified':False,'production_certified':False,'release_ready':False}
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return {'mode':'INVALID_LIVE_GATE_LEDGER','passed_asserted':0,'total':len(GATES),
            'original_gateway_logs_authenticated':False,'no_downstream_effect_verified':False,
            'release_ready':False,'production_certified':False}

def main():
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('simulate').add_argument('--out',default='evidence/camcp104-offline.json')
    sub.add_parser('init-live').add_argument('--out',default='evidence/camcp104-live-ledger.json')
    p=sub.add_parser('review-live');p.add_argument('--ledger',default='evidence/camcp104-live-ledger.json');p.add_argument('--out',default='evidence/camcp104-readiness.json')
    a=parser.parse_args()
    if a.command=='simulate':
        data=simulate();code=0 if data['passed']==data['total'] else 1
    elif a.command=='init-live':
        if Path(a.out).exists():print('Refusing overwrite of live evidence');return 2
        data={'mode':'UNEXECUTED_INDEPENDENT_LIVE_MATRIX','gates':[{'id':i,'owner':o,
            'objective':d,'status':'NOT_RUN','original_evidence_ref':None,
            'reviewer_ref':None,'independent_signature_ref':None} for i,o,d in GATES]};code=0
    else:
        data=review(a.ledger);code=2
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print('CAMCP-104',a.command,data.get('passed',data.get('passed_asserted',0)),
          '/',data.get('total',len(GATES)))
    return code
if __name__=='__main__':raise SystemExit(main())
