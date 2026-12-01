"""Offline CAMCP-44 smoke tests; no AWS calls or credentials."""
import argparse
import json
from pathlib import Path
from unittest.mock import MagicMock
from src.mcp_trust.protected_registry import ProtectedRegistryWriter, RegistryAuthority, iam_permissions
from src.mcp_trust.registry import TargetRecord,GrantMode,TrustState,TrustDenied

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',default='evidence/camcp44-offline.json');args=p.parse_args()
    authority=RegistryAuthority('admin_1234',frozenset({'security-team'}),'SEC-1044',True)
    r=TargetRecord(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
      grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=1,
      issuer_authority='security-team',credential_provider_arn='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo',
      scopes=('repo:read',),approved_subjects=('subject_123',),approved_at_epoch=1000,expires_at_epoch=9000)
    client=MagicMock();writer=ProtectedRegistryWriter(client,table_name='camcp-dev-trust',
               approved_authorities=frozenset({'security-team'}),clock=lambda:2000)
    writer.create(r,authority=authority)
    call=client.transact_write_items.call_args.kwargs
    tx=call['TransactItems']
    checks=dict(two_atomic_puts=len(tx)==2,create_condition_present='attribute_not_exists' in tx[0]['Put']['ConditionExpression'],
       audit_condition_present='attribute_not_exists' in tx[1]['Put']['ConditionExpression'],
       no_secrets_in_payload='secret' not in json.dumps(tx).lower(),
       reader_cannot_put=iam_permissions(table_arn='arn:aws:dynamodb:us-east-1:123456789012:table/camcp-dev-trust',tenant_id='tenant_123')['runtime_reader']['Action']==['dynamodb:GetItem'])
    output=dict(mode='OFFLINE_SIMULATED',live_dynamodb_tested=False,iam_deployed=False,
                audit_immutability_verified_in_aws=False,checks=checks,passed=all(checks.values()))
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps(output,indent=2))
    if not output['passed']:raise SystemExit(1)
if __name__=='__main__':main()
