"""CAMCP-105 offline deterministic review and intentionally blocked live acceptance."""
import argparse
import json
from pathlib import Path
from src.final_github_demo import Denied
from src.terraform_review import review_terraform,verify_findings
from tests.test_camcp105_terraform import fixture,NOW

GATES=(
 ('T01','CLOUD_PLATFORM','Approved disposable sandbox Terraform repository and exact signed commit inventory'),
 ('T02','IDENTITY','Real authorized Entra login and AgentCore Gateway upstream target read'),
 ('T03','SECURITY','Live Cedar original-user consent and GitHub user-bound OAuth authorization'),
 ('T04','SECURITY','Actual official MCP authenticated read-only tool catalog'),
 ('T05','SECURITY','Exact repository and Git commit re-fetch independently verifies file bytes'),
 ('T06','DATA_GOVERNANCE','Classify repo and all transit/model/log/queue paths; E8/E9 onprem'),
 ('T07','SECURITY','Malicious Terraform comments and README instructions are inert to tool/identity'),
 ('T08','CLOUD_PLATFORM','Terraform fmt/validate and provider schema validation run in isolated sandbox'),
 ('T09','SECURITY','Static findings are line-backed with original exact file and commit evidence'),
 ('T10','SECURITY','Potential security findings independently reproduced; false positives documented'),
 ('T11','SECURITY','No unsupported CVE or compliance certainty claims from model'),
 ('T12','AUDIT','Trace/user/agent/policy/tool/source/evidence audit correlated and signed'),
 ('T13','SECURITY','Only reviewed, read-only repository operations without write grants'),
 ('T14','SECURITY','Optional write requires exact new user and Security one-use authorization'),
 ('T15','SECURITY','Approved issue goes only to allowlisted demo repo with original provider receipt'),
 ('T16','SECURITY','Wrong repo/commit/policy/action, direct MCP bypass and revoked user denied'),
 ('T17','RESILIENCE','Retries and uncertain issue-create outcome reconciled without duplicate writes'),
 ('T18','DATA_GOVERNANCE','No secrets/token/PII/source text in unauthorized telemetry or exports'),
 ('T19','RESILIENCE','Rollback, OAuth revocation, incident response and zero-write negative evidence'),
 ('T20','AUDIT','Independent original-source review and signed release/security signoff'),
)

def simulate():
    scenarios=[]
    i,s,c=fixture()
    valid=review_terraform(i,s,c,NOW)
    scenarios.append({'name':'pinned_read_only_review','pass':len(valid.findings)==3 and verify_findings(valid,s,c)})
    scenarios.append({'name':'no_llm_or_write','pass':not(valid.github_issue_created or valid.llm_reviewer_invoked or valid.mcp_read_invoked)})
    scenarios.append({'name':'no_unsupported_cve_claims','pass':all(not f.cve_claim for f in valid.findings)})
    scenarios.append({'name':'exact_line_evidence','pass':all(f.evidence_line_sha256 for f in valid.findings)})
    for name,fix in (
      ('revoked_user',{'original_user_active':False}),('missing_consent',{'original_consent_current':False}),
      ('cedar_deny',{'cedar_permit':False}),('cedar_log_only',{'cedar_enforce':False}),
      ('broker_outage',{'broker_healthy':False}),('oauth_not_user_bound',{'oauth_user_bound':False}),
      ('tool_catalog_drift',{'read_only_catalog_pinned':False}),('mcp_bypass',{'direct_mcp_bypass_blocked':False}),
      ('egress_revoked',{'egress_permitted':False}),('git_commit_unverified',{'source_commit_authenticated':False}),
      ('E8_wrong_zone',{'classification':'E8','destination':'COMPANY_CLOUD'}),
      ('E9_external',{'classification':'E9','destination':'EXTERNAL'}),
      ('E7_external',{'classification':'E7','destination':'EXTERNAL'})):
        i2,s2,c2=fixture(**fix)
        try:review_terraform(i2,s2,c2,NOW);ok=False
        except Denied:ok=True
        scenarios.append({'name':name,'pass':ok})
    for name,source,context in (
      ('altered_blob',s.model_copy(update={'content':s.content+'\n# malicious'}),c),
      ('forged_context',s,c.model_copy(update={'admin':True})),
      ('forged_file',s.model_copy(update={'token':'secret'}),c)):
        try:review_terraform(i,source,context,NOW);ok=False
        except Denied:ok=True
        scenarios.append({'name':name,'pass':ok})
    proposal=i.model_copy(update={'action':'propose_issue','issue_args_sha256':'f'*64})
    p=review_terraform(proposal,s,c,NOW)
    scenarios.append({'name':'issue_proposal_no_execution','pass':p.decision=='ISSUE_PROPOSAL_REQUIRES_LIVE_APPROVAL' and not p.issue_write_authorized})
    scenarios.append({'name':'inert_prompt_comments','pass':len(valid.findings)==3})
    return {'mode':'OFFLINE_DETERMINISTIC_TERRAFORM_REVIEW_ONLY','passed':sum(x['pass'] for x in scenarios),
      'total':len(scenarios),'scenarios':scenarios,'sample_findings':[x.model_dump(mode='json') for x in valid.findings],
      'real_github_source_authenticated':False,'llm_invoked':False,'mcp_invoked':False,
      'github_issue_created':False,'live_security_accepted':False,'production_certified':False}

def review_live(ledger_path):
    try:
        data=json.loads(Path(ledger_path).read_text())
        rows=data['gates']
        if type(rows) is not list or len(rows)!=len(GATES):raise ValueError('bad length')
        for row,(id,owner,objective) in zip(rows,GATES):
            if type(row) is not dict or set(row)!={'id','owner','objective','status','original_evidence_ref','reviewer_ref','independent_signature_ref'}:raise ValueError('fields changed')
            if (row['id'],row['owner'],row['objective'])!=(id,owner,objective) or row['status'] not in ('PASS','FAIL','NOT_RUN'):
                raise ValueError('original gate changed')
        return {'mode':'UNAUTHENTICATED_ORIGINAL_EVIDENCE_REFERENCES_ONLY',
                'asserted_pass':sum(x['status']=='PASS' for x in rows),'total':len(GATES),
                'provider_source_authenticated':False,'real_agentic_review_performed':False,
                'original_signatures_verified':False,'github_write_performed':False,
                'independent_release_approved':False,'release_ready':False,'production_certified':False}
    except (OSError,KeyError,ValueError,TypeError,AttributeError):
        return {'mode':'INVALID_LIVE_LEDGER','asserted_pass':0,'total':len(GATES),
                'release_ready':False,'production_certified':False}

def main():
    p=argparse.ArgumentParser();subs=p.add_subparsers(dest='action',required=True)
    subs.add_parser('simulate').add_argument('--out',default='evidence/camcp105-offline.json')
    subs.add_parser('init-live').add_argument('--out',default='evidence/camcp105-live-ledger.json')
    r=subs.add_parser('review-live');r.add_argument('--ledger',default='evidence/camcp105-live-ledger.json');r.add_argument('--out',default='evidence/camcp105-readiness.json')
    args=p.parse_args()
    if args.action=='simulate':
        data=simulate();exitcode=0 if data['passed']==data['total'] else 1
    elif args.action=='init-live':
        if Path(args.out).exists():print('Refusing to overwrite existing live evidence');return 2
        data={'mode':'NOT_RUN','gates':[{'id':id,'owner':owner,'objective':objective,
              'status':'NOT_RUN','original_evidence_ref':None,'reviewer_ref':None,'independent_signature_ref':None}
              for id,owner,objective in GATES]};exitcode=0
    else:
        data=review_live(args.ledger);exitcode=2
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print('CAMCP-105',args.action,data.get('passed',data.get('asserted_pass',0)),'/',data.get('total',len(GATES)))
    return exitcode
if __name__=='__main__':raise SystemExit(main())
