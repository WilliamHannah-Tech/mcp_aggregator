"""CAMCP-61 offline Cedar pack demonstration. Never deploys or validates with AWS."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from pydantic import ValidationError
from src.agent_ii.cedar_policy_pack import CedarRepoPermit,CedarPolicyManifest,compile_cedar_pack,export_review_files
from src.agent_ii.cedar_rbac import Role, PolicyDenied

GATEWAY='arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/SYNTHETIC'

def fixture():
    return CedarPolicyManifest(gateway_arn=GATEWAY,target_name='GitHubRemote',
        approved_tool_input_fields=('owner','repo','path','ref'),catalog_sha256='a'*64,
        catalog_revision=3,grant_revision=2,approval_ticket='SYNTHETIC_REVIEW_ONLY',
        grants=(CedarRepoPermit(principal_subject='synthetic_user_123',role=Role.READER,
            owner='BalericaAI',repo='SEIR-Foundations',path='module3/README.md',
            ref='refs/heads/main',active=True,revision=2),),active=True)

def run():
    f=fixture();p=compile_cedar_pack(f)
    checks=[('exact_read_permit',p.permit_count==1 and 'GitHubRemote___get_file_contents' in p.policies[0]),
      ('principal_bound','AgentCore::OAuthUser::"synthetic_user_123"' in p.policies[0]),
      ('repo_bound','context.input.repo == "SEIR-Foundations"' in p.policies[0]),
      ('write_tools_forbidden',p.forbid_count==4),
      ('never_execution',not p.execution_permitted and not p.gateway_enforced),
      ('never_aws_validation',not p.aws_schema_validated),
      ('no_wildcards',not any('AgentCore::Action::"*"' in s for s in p.policies))]
    try:compile_cedar_pack(f.model_copy(update={'active':False}));checks.append(('disabled_denied',False))
    except PolicyDenied:checks.append(('disabled_denied',True))
    return p,{'schema':'camcp61.offline.v1','evidence_type':'OFFLINE_SIMULATED',
        'aws_validation':'NOT_RUN','aws_deployment':'NOT_RUN',
        'checks':[{'case':name,'passed':bool(ok)} for name,ok in checks],
        'pass_count':sum(ok for _,ok in checks),'total':len(checks),
        'source_sha256':p.source_sha256,'production_certified':False}

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',default='evidence/camcp61-offline.json')
    ap.add_argument('--export-dir',default='evidence/camcp61-policies')
    args=ap.parse_args();p,report=run()
    dest=Path(args.export_dir);dest.mkdir(parents=True,exist_ok=True)
    for filename,statement in export_review_files(p).items():(dest/filename).write_text(statement+'\n',encoding='utf8')
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    print(json.dumps(report,indent=2))
    return 0 if report['pass_count']==report['total'] else 2
if __name__=='__main__':raise SystemExit(main())
