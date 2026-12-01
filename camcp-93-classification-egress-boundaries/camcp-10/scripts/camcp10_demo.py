"""CAMCP-10 synthetic source-only specialist demonstration; no CrewAI/network."""
from __future__ import annotations
import argparse,hashlib,json
from pathlib import Path
from src.crew_contracts import RepoSnapshot,RepoDocument,validate_findings,offline_specialists,review_delegation,crew_blueprint,SpecialistDenied
from tests.test_camcp10_foundation import NOW,principal,intent,plan,Source

def run(repo_dir:Path):
    expected=('requirements.txt','infra/storage.tf','.github/workflows/build.yml')
    docs=[]
    for name in expected:
        p=repo_dir/name
        if not p.is_file() or p.is_symlink() or len(p.read_bytes())>12000:
            raise SpecialistDenied('unapproved synthetic fixture')
        docs.append(RepoDocument(path=name,contents=p.read_text('utf-8')))
    snap=RepoSnapshot(repo_ref='Repo_123',revision='Commit_123',documents=tuple(docs))
    policy=principal();rev=review_delegation(intent(),plan(),Source(policy),now_epoch=NOW)
    bp=crew_blueprint(rev,plan())
    findings=offline_specialists(snap)
    proof=validate_findings(snap,findings,policy)
    return {'story':'CAMCP-10','mode':'OFFLINE_SYNTHETIC_CREW_REHEARSAL',
      'real_crewai_invoked':False,'langgraph_invoked':False,'github_accessed':False,
      'mcp_dispatched':False,'live_authorization_verified':False,'compliance_certified':False,
      'specialists':[{'role':r.role,'allow_delegation':r.allow_delegation,
                      'tools_attached':len(r.tools)} for r in bp],
      'delegation_fingerprint':rev.operation_fingerprint,
      'findings':[{'role':f.role,'code':f.finding_code,'severity':f.severity,
                   'path':f.anchor.file_path,'line':f.anchor.line,
                   'file_sha256':f.anchor.file_sha256,'control_ref':f.control_ref} for f in findings],
      'validated_evidence_count':proof.finding_count}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--repo',default='demo_repo')
    parser.add_argument('--out',default='evidence/camcp10-offline.json')
    args=parser.parse_args()
    r=run(Path(args.repo));dest=Path(args.out);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(json.dumps(r,indent=2)+'\n','utf-8')
    print(f"CAMCP-10 synthetic findings={r['validated_evidence_count']} specialists={len(r['specialists'])}; live calls=0")
if __name__=='__main__':main()
