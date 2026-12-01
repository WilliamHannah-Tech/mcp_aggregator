"""Offline-only CAMCP-6 GitHub Remote MCP plan demo; never fetches OAuth tokens."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from tests.test_camcp6_remote_github import fixture, intent, NOW
from src.mcp_trust.github_remote import prepare_readonly_plan, TargetSyncState
from src.mcp_trust.registry import TrustDenied


def main():
    p=argparse.ArgumentParser(description='CAMCP-6 offline GitHub remote MCP checks')
    p.add_argument('--out',default='evidence/camcp6-offline.json')
    args=p.parse_args()
    scenarios=[
        ('approved_readonly_metadata_plan',{},True),
        ('consent_revoked',{'consent_current':False},False),
        ('wrong_user_credential',{'credential_owner_id':'person_456'},False),
        ('emergency_revocation',{'emergency_revoked':True},False),
        ('sync_pending',{'sync_state':TargetSyncState.PENDING_AUTH},False),
        ('tool_inventory_drift',{'catalog_version':'catalog-v4'},False),
        ('unapproved_repository',{'approved_repositories':('otherorg/otherrepo',)},False),
    ]
    output=[]
    for name,kw,expected in scenarios:
        try:
            plan=prepare_readonly_plan(intent(),fixture(**kw),now_epoch=NOW)
            eligible=plan.mode=='REVIEW_ONLY'
        except TrustDenied:
            eligible=False
        output.append({'case':name,'expected_plan_eligible':expected,'observed_plan_eligible':eligible,'passed':eligible==expected})
    report={'story':'CAMCP-6','mode':'OFFLINE_SIMULATED','official_endpoint':'https://api.githubcopilot.com/mcp/readonly',
        'aws_live_tested':False,'github_live_tested':False,'oauth_consent_performed':False,'gateway_target_attached':False,
        'model_or_tool_invocation_permitted':False,'cases':output}
    dest=Path(args.out)
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(f'{sum(v["passed"] for v in output)}/{len(output)} offline checks passed; live integration NOT_RUN. {dest}')
    if not all(c['passed'] for c in output):raise SystemExit(1)
if __name__=='__main__':main()
