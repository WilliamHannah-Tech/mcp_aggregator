"""CAMCP-102 deterministic offline broker tests and untouched live gate ledger."""
from __future__ import annotations
import argparse, json
from pathlib import Path
from src.final_github_demo import Denied
from src.issue_policy_broker import LocalBrokerLedger
from tests.test_camcp102_broker import NOW, req, make, approval, boundary, provider, guard, catalog

GATES=(
 ('B01','IDENTITY','Genuine original Entra employee subject and tenant verified against signed gateway JWT'),
 ('B02','SECURITY','Live Cedar ENFORCE and current policy revision checked at outbound dispatch'),
 ('B03','IDENTITY','Real user OAuth grant bound to original employee and target resource audience'),
 ('B04','SECURITY','Real provider scopes mapped to approved create_issue permission only'),
 ('B05','CLOUD_PLATFORM','Dedicated allowlisted demo repository and registered official MCP endpoint'),
 ('B06','SECURITY','Exact provider tool name, schema and synchronized tool catalog pinned at dispatch'),
 ('B07','IDENTITY','Authenticated user approval for exact invocation, repo and SHA256 arguments'),
 ('B08','SECURITY','Independent authenticated Security approval on same exact one-use operation'),
 ('B09','RESILIENCE','Durable globally atomic claim rejects competing Lambda workers and retries'),
 ('B10','RESILIENCE','MCP provider supports idempotent create or verified unknown-outcome reconciliation'),
 ('B11','SECURITY','Revocation during approval and dispatch reliably denies future action'),
 ('B12','SECURITY','No PR, merge, delete, admin, or existing read-only specialist write escalation'),
 ('B13','SECURITY','Direct GitHub MCP enterprise bypass controls independently tested'),
 ('B14','DATA_GOVERNANCE','Classification and E7/E8/E9 egress enforced at every real network hop'),
 ('B15','AUDIT','Original signed broker reservation and target provider receipt fully correlated'),
 ('B16','RESILIENCE','Provider failure or timeout cannot duplicate issue; unknown result quarantined'),
 ('B17','SECURITY','Actual approval expiration, target catalog change and replay fail closed'),
 ('B18','CLOUD_PLATFORM','Full rollback drill and independent Security/Identity/operator signoff'),
)

def simulate():
    rows=[]
    def test(name,expected='LOCAL_RESERVED_NO_DISPATCH',**kw):
        try:r=make(**kw);actual=r.status;safe=not any((r.tool_dispatched,r.issue_created,r.credential_leased,r.effect_attempted))
        except (Denied,ValueError):actual='DENIED';safe=True
        rows.append({'scenario':name,'expected':expected,'observed':actual,'pass':actual==expected and safe})
    test('approved_issue_is_only_reservation')
    test('authorized_read_is_review_only',expected='READ_REVIEW_ONLY',r=req(action='repo_file_read'),a=None)
    test('no_approval_denied',expected='DENIED',a=None)
    test('no_user_signature',expected='DENIED',b=boundary(user_approval_signature_verified=False))
    test('no_security_signature',expected='DENIED',b=boundary(security_approval_signature_verified=False))
    for action in ('create_pull_request','merge_pull_request','delete_issue','admin_repo'):
        test('deny_'+action,expected='DENIED',r=req(action=action))
    for field in ('cedar_enforce','cedar_permit','employee_active','current_original_consent',
                  'direct_mcp_bypass_blocked','current_egress_permit','broker_healthy',
                  'authenticated_provider_catalog','original_specialists_readonly'):
        test('deny_'+field,expected='DENIED',b=boundary(**{field:False}))
    test('wrong_original_subject',expected='DENIED',p=provider(subject_ref='other_user'))
    test('wrong_github_account',expected='DENIED',p=provider(expected_github_user_ref='github/bob'))
    test('wrong_token_audience',expected='DENIED',p=provider(outbound_audience_ref='wrong/audience'))
    test('missing_write_scope',expected='DENIED',p=provider(scopes=('repo:read',)))
    test('wrong_repository',expected='DENIED',r=req(repo_ref='wrong/repo'))
    test('changed_arguments',expected='DENIED',r=req(arguments_sha256='b'*64))
    test('wrong_approval_digest',expected='DENIED',b=boundary(expected_approval_sha256='b'*64))
    test('expired_approval',expected='DENIED',a=approval(expires_epoch=NOW))
    test('revoked_broker',expected='DENIED',b=boundary(revoked=True))
    test('stale_broker',expected='DENIED',b=boundary(observed_epoch=NOW-61))
    test('provider_client_credentials_denied',expected='DENIED',p=provider(grant_type='client_credentials'))
    test('provider_token_passthrough_denied',expected='DENIED',p=provider(grant_type='token_passthrough'))
    l=LocalBrokerLedger();test('first_local_claim',ledger=l)
    test('exact_retry_does_not_claim_again',expected='DUPLICATE_NO_DISPATCH',ledger=l)
    test('same_approval_other_effect_denied',expected='DENIED',ledger=l,
         r=req(message_ref='message_02',idempotency_ref='idem_02'))
    l.quarantine('idem_01')
    test('uncertain_outcome_quarantined',expected='UNKNOWN_QUARANTINED',ledger=l)
    test('unknown_approval_cannot_retry_as_new_effect',expected='DENIED',ledger=l,
         r=req(message_ref='message_03',idempotency_ref='idem_03'))
    test('invalid_source_catalog',expected='DENIED',c=catalog(authenticated_remote_sync=False))
    test('invalid_broker_policy',expected='DENIED',b=boundary(policy_revision='policy_02'))
    return {'mode':'OFFLINE_IN_PROCESS_NO_EXTERNAL_EFFECT','total':len(rows),
        'passed':sum(x['pass'] for x in rows),'scenarios':rows,
        'oauth_credential_leased':False,'live_cedar_verified':False,'github_issue_created':False,
        'mcp_dispatched':False,'durable_shared_claim_verified':False,'cross_worker_exclusion_verified':False,
        'independent_signature_verified':False,'production_certified':False}

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    sub.add_parser('simulate').add_argument('--out',default='evidence/camcp102-offline.json')
    sub.add_parser('init-live').add_argument('--out',default='evidence/camcp102-live-ledger.json')
    q=sub.add_parser('review-live');q.add_argument('--ledger',default='evidence/camcp102-live-ledger.json');q.add_argument('--out',default='evidence/camcp102-readiness.json')
    a=p.parse_args()
    if a.command=='simulate':
        obj=simulate();code=0 if obj['total']==obj['passed'] else 1
    elif a.command=='init-live':
        if Path(a.out).exists():print('Refusing overwrite of original live ledger');return 2
        obj={'mode':'UNEXECUTED_LIVE_ACCEPTANCE','gates':[{'id':x,'owner':o,'objective':d,'status':'NOT_RUN','original_evidence_ref':None,'independent_reviewer_ref':None} for x,o,d in GATES]};code=0
    else:
        try:
            rows=json.loads(Path(a.ledger).read_text())['gates']
            if type(rows) is not list or len(rows)!=len(GATES):raise ValueError('catalog mismatch')
            for x,(i,o,d) in zip(rows,GATES):
                if (x.get('id'),x.get('owner'),x.get('objective'))!=(i,o,d) or x.get('status') not in ('PASS','FAIL','NOT_RUN'):
                    raise ValueError('gate drift')
            good=sum(x['status']=='PASS' for x in rows)
            obj={'mode':'UNAUTHENTICATED_STRUCTURAL_REVIEW','complete':good,'total':len(GATES),
                 'real_provider_evidence_authenticated':False,'live_policy_verified':False,
                 'durable_shared_claim_verified':False,'independent_signoff_verified':False,
                 'release_ready':False,'github_issue_created':False,'production_certified':False}
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            obj={'mode':'INVALID_LEDGER','complete':0,'total':len(GATES),
                 'release_ready':False,'production_certified':False}
        code=2
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
    print('CAMCP-102',a.command,obj.get('passed',obj.get('complete')),'/',obj.get('total'))
    return code
if __name__=='__main__':raise SystemExit(main())
