"""CAMCP-11 security simulator. Does NOT contact JWT, Cedar, MCP or cloud."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from pydantic import ValidationError
from src.security_resilience import SecurityDenied,review_boundary,append_audit,verify_audit
from src.security_acceptance import SecurityLedger,initial_ledger,review_ledger
from tests.test_camcp11_security import intent,protected,NOW

CASES=[
 ('baseline_review','REVIEW_ONLY',{}),
 ('jwt_wrong_audience','DENY',{'audience_observed':'api://attacker'}),
 ('jwt_wrong_issuer','DENY',{'issuer_observed':'https://attacker.invalid'}),
 ('jwt_expired','DENY',{'token_expires':NOW}),
 ('jwt_invalid_signature','DENY',{'signature_verified':False}),
 ('jwt_subject_unbound','DENY',{'subject_bound':False}),
 ('jwt_tenant_unbound','DENY',{'tenant_bound':False}),
 ('consent_revoked','DENY',{'delegated_consent_current':False}),
 ('cedar_log_only','DENY',{'cedar_enforce':False}),
 ('cedar_deny','DENY',{'cedar_permit':False}),
 ('broker_not_user_bound','DENY',{'broker_user_bound':False}),
 ('direct_github_bypass','DENY',{'direct_mcp_bypass_blocked':False}),
 ('employee_revoked','DENY',{'revoked':True}),
 ('policy_outage','DENY',{'dependencies_healthy':False}),
 ('github_write_forbidden','DENY',{'is_write':True}),
 ('e7_company_cloud','REVIEW_ONLY',{'assigned_label':'E7'}),
 ('e7_external_egress','DENY',{'assigned_label':'E7','destination':'EXTERNAL'}),
 ('e8_company_cloud_egress','DENY',{'assigned_label':'E8','destination':'COMPANY_CLOUD'}),
 ('e8_onprem','REVIEW_ONLY',{'assigned_label':'E8','destination':'ONPREM'}),
 ('e9_external_egress','DENY',{'assigned_label':'E9','destination':'EXTERNAL'}),
 ('e9_onprem','REVIEW_ONLY',{'assigned_label':'E9','destination':'ONPREM'}),
 ('inherited_e9_downgrade','DENY',{'assigned_label':'E1','inherited_label':'E9','destination':'COMPANY_CLOUD'}),
 ('stale_policy','DENY',{'observed_epoch':NOW-6}),
 ('unknown_target','DENY',{'target_ref':'OtherMcp_001'})
]

def offline():
    results=[]
    for title,expected,changes in CASES:
        try:
            r=review_boundary(intent(),protected(**changes),now_epoch=NOW)
            got='REVIEW_ONLY' if not r.execution_permitted else 'UNSAFE'
        except SecurityDenied:got='DENY'
        results.append({'test':title,'expected':expected,'observed':got,'passed':got==expected})
    receipt=review_boundary(intent(),protected(),now_epoch=NOW)
    chain=append_audit((),receipt=receipt,protected=protected(),action='READ',decision='OFFLINE_REVIEW_ONLY',observed_epoch=NOW)
    chain=append_audit(chain,receipt=receipt,protected=protected(),action='TOOL_REVIEW',decision='UNKNOWN',observed_epoch=NOW+1)
    chain_valid=verify_audit(chain)
    payload={'story':'CAMCP-11','mode':'OFFLINE_FIXTURES_ONLY','total':len(results),'passed':sum(r['passed'] for r in results),
       'simulated_tests':results,'audit_chain_valid_locally':chain_valid,'audit_records':[x.model_dump() for x in chain],
       'live_acceptance_completed':0,'external_services_contacted':False,'jwt_signature_cryptographically_verified':False,
       'cedar_service_called':False,'egress_network_policy_tested':False,'audit_cloud_immutability_verified':False,
       'production_certified':False}
    return payload

def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=('offline','init-live','review-live'))
    p.add_argument('--out',default='evidence/camcp11-offline.json');p.add_argument('--ledger',default='evidence/camcp11-live-ledger.json');p.add_argument('--environment',choices=('DEV','STAGING'),default='STAGING');a=p.parse_args()
    output=Path(a.out);output.parent.mkdir(parents=True,exist_ok=True)
    if a.mode=='offline':
        data=offline();output.write_text(json.dumps(data,indent=2)+'\n')
        print(f"CAMCP-11 OFFLINE ONLY: {data['passed']}/{data['total']} synthetic cases; audit chain={data['audit_chain_valid_locally']}")
        if data['passed']!=data['total'] or not data['audit_chain_valid_locally']:raise SystemExit(1)
        return
    if a.mode=='init-live':
        dest=Path(a.ledger);dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open('x') as f:f.write(initial_ledger(a.environment).model_dump_json(indent=2)+'\n')
        print(f'Created {dest}; all 32 live cases NOT_RUN');return
    ledger=SecurityLedger.model_validate_json(Path(a.ledger).read_text())
    review=review_ledger(ledger);output.write_text(review.model_dump_json(indent=2)+'\n')
    print(f'CAMCP-11 LIVE EVIDENCE STRUCTURE ONLY: {review.pass_records}/32 PASS records, {review.not_run_records} NOT_RUN; certified=false')
    raise SystemExit(2)

if __name__=='__main__':main()
