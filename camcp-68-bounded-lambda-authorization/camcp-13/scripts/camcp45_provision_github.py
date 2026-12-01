"""Administrator-only optional GitHub AgentCore Identity provider creation.

Default mode is safe preview. Apply mode is an intentional live AWS action; reads
client secret via no-echo prompt and never prints it. GitHub callback and user
consent are separate human steps. Never run apply from student test suite.
"""
import argparse
import getpass
import json
from pathlib import Path

from src.mcp_trust.github_delegation import (GithubProviderSpec,
    provider_creation_metadata, validate_provider_result)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--provider-name', default='camcpGithubDev')
    p.add_argument('--client-id', default='Iv1DemoClientID12345')
    p.add_argument('--tenant-id', default='tenant_123')
    p.add_argument('--target-id', default='github_mcp')
    p.add_argument('--account', default='123456789012')
    p.add_argument('--region', default='us-east-1')
    p.add_argument('--scope', action='append', default=[])
    p.add_argument('--allow-broad-repo-scope', action='store_true')
    p.add_argument('--apply', action='store_true')
    p.add_argument('--confirm', default='')
    p.add_argument('--profile')
    p.add_argument('--out', default='evidence/camcp45-provider-plan.json')
    a = p.parse_args()
    spec = GithubProviderSpec(provider_name=a.provider_name,github_client_id=a.client_id,
        tenant_id=a.tenant_id,target_id=a.target_id,
        requested_scopes=tuple(a.scope or ['read:user']), broad_repo_scope_reviewed=a.allow_broad_repo_scope)
    report={'mode':'OFFLINE_PREVIEW','provider_metadata':provider_creation_metadata(spec),
            'aws_provider_created_by_this_run':False,'github_callback_registered':False,
            'user_consent_completed':False,'registry_approval_complete':False}
    if a.apply:
        if a.confirm != 'CAMCP-45-CREATE-GITHUB-PROVIDER':
            p.error('Explicit --confirm CAMCP-45-CREATE-GITHUB-PROVIDER required')
        import boto3
        session=boto3.Session(profile_name=a.profile,region_name=a.region)
        caller=session.client('sts').get_caller_identity()
        if caller['Account'] != a.account:
            p.error('AWS account mismatch; no provider created')
        secret=getpass.getpass('GitHub OAuth client secret (not logged): ')
        if not secret or '\n' in secret or '\r' in secret:
            p.error('Empty or invalid secret')
        try:
            response=session.client('bedrock-agentcore-control').create_oauth2_credential_provider(
                name=spec.provider_name,credentialProviderVendor='GithubOauth2',
                oauth2ProviderConfigInput={'githubOauth2ProviderConfig':{
                    'clientId':spec.github_client_id,'clientSecret':secret}})
        finally:
            # Python cannot guarantee zeroization, but secrets are never serialized or logged.
            del secret
        receipt=validate_provider_result(aws_response=response,provider_name=spec.provider_name,
            account=a.account,region=a.region,github_client_id=spec.github_client_id)
        report.update(mode='AWS_PROVIDER_CREATED_PENDING_CALLBACK',
            aws_provider_created_by_this_run=True,
            provider_arn=receipt.provider_arn, callback_url=receipt.callback_url)
    out=Path(a.out)
    if out.exists():
        p.error('Refusing to overwrite prior evidence file')
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print('Provisioning state: '+report['mode']+'; evidence: '+str(out))
    if a.apply:
        print('NEXT: register exact provider callback with GitHub OAuth App; obtain reviewer approval, user consent and registry update separately.')

if __name__=='__main__':main()
