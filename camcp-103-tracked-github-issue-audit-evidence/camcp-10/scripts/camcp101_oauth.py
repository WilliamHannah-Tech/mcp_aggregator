"""CAMCP-101 local OAuth/MCP rehearsal and untouched live evidence ledger."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.final_github_demo import Source,Denied
from src.github_oauth_target import review_oauth
from tests.test_camcp101_oauth import NOW,intent,provider,catalog,guard,approval

GATES=(
 ('O01','IDENTITY','Approved tenant, subject and GitHub user account consent shown in provider portal'),
 ('O02','IDENTITY','Real user-delegated authorization code or OBO grant verified, not application-only'),
 ('O03','IDENTITY','Real inbound and outbound resource tokens differ and audiences match targets'),
 ('O04','CLOUD_PLATFORM','AgentCore Identity credential provider configured and independently inventoried'),
 ('O05','CLOUD_PLATFORM','Official GitHub remote MCP endpoint registered in approved AWS account and Region'),
 ('O06','SECURITY','Outbound MCP endpoint pinned, redirect and alternate-endpoint bypass denied'),
 ('O07','SECURITY','Authenticated tools/list synchronized and exact provider tool schema digests pinned'),
 ('O08','SECURITY','Read-only GitHub metadata/file/tree operations authorized for allowlisted demo repo'),
 ('O09','SECURITY','No original employee consent or grant triggers denial before downstream call'),
 ('O10','IDENTITY','GitHub user grant revoked and retry/token refresh fail closed'),
 ('O11','SECURITY','Untrusted changed tool descriptions/schema rejected without synchronization'),
 ('O12','SECURITY','Official GitHub MCP direct access outside broker blocked or residual risk documented'),
 ('O13','SECURITY','Read-only specialists prohibited from issue-create, PR, merge and delete'),
 ('O14','SECURITY','Explicit user and Security-approved create_issue scope bound and consumed atomically only at live dispatch'),
 ('O15','AUDIT','Real original user, policy revision, trace, MCP target and action correlated in signed logs'),
 ('O16','CLOUD_PLATFORM','Independent live reviewer validates evidence/rollback and no secrets in logs')
)

def simulate():
    rows=[]
    def case(name, expected='READ',i=None,p=None,c=None,g=None,a=None):
        try:
            r=review_oauth(i or intent(),Source(lambda:p or provider()),Source(lambda:c or catalog()),Source(lambda:g or guard()),Source(lambda:a),NOW)
            actual=r.proposed_kind
            good=actual==expected and not (r.tool_dispatched or r.credential_leased or r.issue_created or r.execution_permitted)
        except (Denied,ValueError) as exc:
            actual='DENIED';good=expected=='DENIED'
        rows.append(dict(name=name,expected=expected,observed=actual,passed=good))
    case('read_repo')
    case('read_metadata',i=intent(logical_tool='repo_metadata_read'))
    case('read_tree',i=intent(logical_tool='repo_tree_read'))
    case('review_approved_issue',expected='SEPARATE_APPROVED_CREATE_ISSUE',i=intent(logical_tool='create_issue'),a=approval())
    case('reject_unapproved_issue',expected='DENIED',i=intent(logical_tool='create_issue'))
    case('reject_create_pr',expected='DENIED',i=intent(logical_tool='create_pull_request'),a=approval())
    case('reject_merge',expected='DENIED',i=intent(logical_tool='merge_pull_request'))
    case('reject_delete',expected='DENIED',i=intent(logical_tool='delete_issue'))
    for grant in ('client_credentials','token_passthrough'):
        case('reject_'+grant,expected='DENIED',p=provider(grant_type=grant))
    case('reject_unconsented_user',expected='DENIED',p=provider(github_oauth_consent_current=False))
    case('reject_revoked_token',expected='DENIED',p=provider(token_revoked=True))
    case('reject_same_token',expected='DENIED',p=provider(token_sha256='a'*64))
    case('reject_same_audience',expected='DENIED',p=provider(outbound_audience_ref='agentii/api'))
    case('reject_wrong_tenant',expected='DENIED',p=provider(tenant_ref='other_tenant'))
    case('reject_wrong_original_user',expected='DENIED',p=provider(subject_ref='other_user'))
    case('reject_missing_read_scope',expected='DENIED',p=provider(scopes=('issues:write',)))
    case('reject_missing_write_scope',expected='DENIED',p=provider(scopes=('repo:read',)),i=intent(logical_tool='create_issue'),a=approval())
    case('reject_cedar_log_only',expected='DENIED',g=guard(cedar_enforce=False))
    case('reject_cedar_deny',expected='DENIED',g=guard(cedar_permit=False))
    case('reject_broker_down',expected='DENIED',p=provider(provider_healthy=False))
    case('reject_catalog_not_synced',expected='DENIED',c=catalog(authenticated_remote_sync=False))
    case('reject_catalog_revision_drift',expected='DENIED',c=catalog(catalog_revision='new_catalog'))
    case('reject_redirect',expected='DENIED',c=catalog(redirects_forbidden=False))
    case('reject_enterprise_bypass',expected='DENIED',g=guard(direct_bypass_blocked=False))
    case('reject_approval_missing_security',expected='DENIED',i=intent(logical_tool='create_issue'),a=approval(independently_approved_by_security=False))
    case('reject_stale_provider',expected='DENIED',p=provider(observed_epoch=NOW-121))
    case('reject_old_specialist_write',expected='DENIED',g=guard(older_specialists_readonly=False))
    return {'mode':'OFFLINE_OAUTH_MCP_REHEARSAL_ONLY','total':len(rows),'passed':sum(x['passed'] for x in rows),'cases':rows,
        'live_oauth_grant_verified':False,'actual_gateway_target_verified':False,'actual_catalog_sync_verified':False,
        'real_identity_verified':False,'credentials_leased':False,'mcp_dispatched':False,'github_issue_created':False,
        'production_certified':False}

def cli():
    parser=argparse.ArgumentParser();subs=parser.add_subparsers(dest='command',required=True)
    subs.add_parser('simulate').add_argument('--out',default='evidence/camcp101-offline.json')
    subs.add_parser('init-live').add_argument('--out',default='evidence/camcp101-live-ledger.json')
    p=subs.add_parser('review-live');p.add_argument('--ledger',default='evidence/camcp101-live-ledger.json');p.add_argument('--out',default='evidence/camcp101-readiness.json')
    args=parser.parse_args()
    if args.command=='simulate':obj=simulate();code=0 if obj['total']==obj['passed'] else 1
    elif args.command=='init-live':
        if Path(args.out).exists():print('Refusing to overwrite existing live ledger');return 2
        obj={'mode':'LIVE_GATES_NOT_RUN','gates':[{'gate_id':i,'owner':o,'objective':d,'status':'NOT_RUN','evidence_ref':None,'reviewer_ref':None} for i,o,d in GATES]};code=0
    else:
        try:
            raw=json.loads(Path(args.ledger).read_text());rec=raw['gates']
            if len(rec)!=len(GATES):raise ValueError('wrong gate count')
            for item,spec in zip(rec,GATES):
                if (item['gate_id'],item['owner'],item['objective'])!=spec or item['status'] not in ('NOT_RUN','PASS','FAIL'):
                    raise ValueError('gate drift')
            successes=sum(x['status']=='PASS' for x in rec)
            obj={'mode':'STRUCTURAL_LIVE_READINESS_ONLY','complete':successes,'total':len(GATES),'release_ready':False,
                 'authenticated_original_evidence':False,'real_github_oauth_verified':False,
                 'real_catalog_sync_verified':False,'github_issue_created':False,'production_certified':False}
        except (OSError,ValueError,KeyError,TypeError):
            obj={'mode':'INVALID_LIVE_LEDGER','complete':0,'total':len(GATES),'release_ready':False,'production_certified':False}
        code=2
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
    print('CAMCP-101',args.command,obj.get('passed',obj.get('complete',0)),'/',obj.get('total',len(GATES)))
    return code
if __name__=='__main__':raise SystemExit(cli())
