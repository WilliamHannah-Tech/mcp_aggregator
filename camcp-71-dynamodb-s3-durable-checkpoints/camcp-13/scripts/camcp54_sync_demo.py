"""CAMCP-54 seven synthetic catalog reconciliation cases, no AWS call."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.github_sync import reconcile_github_catalog, validate_sync_request_shape
from tests.test_camcp51_catalog import approved,tools,NOW
from tests.test_camcp54_sync import obs

def main():
    p=argparse.ArgumentParser(description='CAMCP-54 OFFLINE_SIMULATED GitHub tool synchronization')
    p.add_argument('--out',default='evidence/camcp54-offline.json')
    a=p.parse_args()
    cases=[
        ('approved_ready',{},'REVIEW_REQUIRED'),
        ('create_pending_auth',{'status':'CREATE_PENDING_AUTH'},'OAUTH_AUTHORIZATION_PENDING'),
        ('static_schema',{'has_static_mcp_tool_schema':True},'STATIC_SCHEMA_NOT_SYNCHRONIZABLE'),
        ('dynamic_three_legged_oauth',{'listing_mode':'DYNAMIC'},'DYNAMIC_NOT_SUPPORTED_FOR_3LO'),
        ('new_unapproved_tool',{'observed_tool_schemas':tools()+tools('search_repositories')},'CATALOG_DRIFT_QUARANTINED'),
        ('oauth_admin_incomplete',{'consent_admin_complete':False},'AUTHORIZATION_NOT_COMPLETE'),
        ('provider_substitution',{'approved_provider_arn':'arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/wrong'},'TRUST_CONTEXT_MISMATCH'),
    ]
    out=[]
    for name,kw,expect in cases:
        x=reconcile_github_catalog(approved=approved(),observed=obs(**kw),now_epoch=NOW)
        observed_result='REVIEW_REQUIRED' if x.decision=='REVIEW_REQUIRED' else x.reason
        if x.synchronize_request:validate_sync_request_shape(x.synchronize_request)
        out.append({'case':name,'expected':expect,'observed':observed_result,'pass':expect==observed_result,
            'actual_sync_performed':x.actual_synchronization_performed})
    report={'mode':'OFFLINE_SIMULATED','live_aws_verified':False,'live_github_verified':False,
        'tools_authorized':False,'live_sync_status':'NOT_RUN','total':len(out),
        'passed':sum(x['pass'] for x in out),'cases':out}
    path=Path(a.out);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f"CAMCP-54 OFFLINE_SIMULATED: {report['passed']}/{report['total']} PASS | live_sync=NOT_RUN | {path}")
    return 0 if report['passed']==report['total'] else 1
if __name__=='__main__':raise SystemExit(main())
