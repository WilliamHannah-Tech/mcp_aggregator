"""Offline GitHub delegated OAuth metadata plan; never exchanges credentials."""
import argparse
import json
from pathlib import Path
from src.mcp_trust.github_delegation import GithubProviderSpec, provider_creation_metadata

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--out',default='evidence/camcp45-offline.json')
    a=p.parse_args()
    spec=GithubProviderSpec(provider_name='camcpGithubDev',github_client_id='Iv1DemoClientID12345',
                            tenant_id='tenant_123',target_id='github_mcp',requested_scopes=('read:user',))
    report={'execution_mode':'OFFLINE_SIMULATED','aws_provider_created':False,'github_app_created':False,
            'callback_registered':False,'user_consent_completed':False,'gateway_target_attached':False,
            'inbound_token_passed_to_github':False,'provider_plan':provider_creation_metadata(spec),
            'manual_gates':['Register GitHub OAuth App','Create AgentCore Identity provider with protected client secret',
                            'Register exact AgentCore callback at GitHub','Security approve trust-record revision',
                            'Obtain real user consent with session binding','Verify delegated user isolation']}
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(f'OFFLINE_SIMULATED: wrote {out}; no OAuth tokens or cloud changes')
if __name__=='__main__': main()
