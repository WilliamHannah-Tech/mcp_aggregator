"""CAMCP-106 final handoff: safe initial ledgers and non-certifying review."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.final_demo_acceptance import initial_manifest, initial_defense, review_final, DemoManifest, FinalDefense, Denied
from src.independent_acceptance import AcceptanceBundle
from src.security_operator_handoff import OperatorManifest


def save(path,data,overwrite=False):
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
 if p.exists() and not overwrite:raise ValueError('Refusing to overwrite existing acceptance evidence')
 p.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n',encoding='utf-8')


def load(m,d,s,o):
 return (DemoManifest.model_validate_json(Path(m).read_text()),
         FinalDefense.model_validate_json(Path(d).read_text()),
         AcceptanceBundle.model_validate_json(Path(s).read_text()),
         OperatorManifest.model_validate_json(Path(o).read_text()))


def simulate():
 from tests.test_camcp106_final import fixture
 m,d,s,o=fixture();cases=[]
 def check(name,test):cases.append({'scenario':name,'pass':bool(test)})
 r=review_final(m,d,s,o)
 check('all_28_not_run',r.final_not_run==28)
 check('prior_32_retained',r.prior_security_not_run==32)
 check('operator_24_retained',r.prior_operator_not_run==24)
 check('release_hold',not r.release_ready)
 check('no_github_issue',not r.real_github_issue_created)
 check('no_cloud_auth',not r.real_entra_gateway_executed)
 check('no_original_signatures',not r.reviewer_signatures_cryptographically_verified)
 check('no_cloud_immutability',not r.immutable_audit_verified)
 check('no_enterprise_bypass',not r.enterprise_mcp_bypass_verified)
 check('no_cross_worker_claim',not r.cross_worker_broker_verified)
 check('initial_zero_student_points',r.student_points==0)
 check('not_academic_pass',not r.student_academic_pass)
 check('ten_release_blockers',len(r.release_blockers)==10)
 perfect=d.model_copy(update={'sections':tuple(x.model_copy(update={'awarded':x.maximum}) for x in d.sections)})
 rp=review_final(m,perfect,s,o)
 check('perfect_grade_not_cloud_proof',rp.student_points==100 and not rp.production_certified)
 with_critical=perfect.model_copy(update={'critical_failures':('UNAUTHORIZED_GITHUB_WRITE',)})
 check('critical_grade_override',not review_final(m,with_critical,s,o).student_academic_pass)
 from src.final_demo_acceptance import Gate
 for name,transform in (
   ('gate_owner_substitution',lambda m:m.model_copy(update={'gates':(m.gates[0].model_copy(update={'owner':'AUDIT'}),)+m.gates[1:]})),
   ('gate_story_substitution',lambda m:m.model_copy(update={'gates':(m.gates[0].model_copy(update={'source_story':'CAMCP-98'}),)+m.gates[1:]})),
   ('gate_objective_substitution',lambda m:m.model_copy(update={'gates':(m.gates[0].model_copy(update={'objective':'fake'}),)+m.gates[1:]})),
   ('gate_reorder',lambda m:m.model_copy(update={'gates':m.gates[::-1]})),
   ('gate_missing',lambda m:m.model_copy(update={'gates':m.gates[1:]})),
   ('hidden_extra_permission',lambda m:m.model_copy(update={'gates':(m.gates[0].model_copy(update={'admin':True}),)+m.gates[1:]})),
  ):
  try:review_final(transform(m),d,s,o);deny=False
  except Denied:deny=True
  check(name,deny)
 try:review_final(m,d,s.model_copy(update={'environment':'DEV'}),o);denied=False
 except Denied:denied=True
 check('cross_environment_rejected',denied)
 try:review_final(m,d,s,o.model_copy(update={'production_approved':True}));denied=False
 except Denied:denied=True
 check('operator_forgery_rejected',denied)
 populated=tuple(g.model_copy(update={'status':'PASS','evidence_ref':'receipts/original','evidence_sha256':'a'*64,
  'producer_ref':'producer/one','reviewer_ref':'reviewer/two','signer_ref':'signer/three','observed_epoch':42}) for g in m.gates)
 fake=review_final(m.model_copy(update={'gates':populated}),perfect,s,o)
 check('all_self_reported_pass_not_live',fake.final_self_reported_pass==28 and not fake.release_ready)
 check('fake_github_issue_not_authenticated',not fake.real_github_issue_created)
 check('missing_original_evidence_still_28',fake.missing_original_final_gate_evidence==28)
 return {'mode':'CAMCP106_SYNTHETIC_NO_NETWORK','passed':sum(v['pass'] for v in cases),
  'total':len(cases),'cases':cases,'real_cloud_test_executed':False,'github_issue_created':False,
  'independent_evidence_authenticated':False,'production_certified':False}


def main():
 p=argparse.ArgumentParser(description='CAMCP-106 non-certifying final-demo acceptance tools')
 sub=p.add_subparsers(dest='cmd',required=True)
 a=sub.add_parser('simulate');a.add_argument('--out',default='evidence/camcp106-offline.json')
 a=sub.add_parser('init');a.add_argument('--environment',choices=['DEV','STAGING'],default='STAGING')
 a.add_argument('--manifest',default='evidence/camcp106-final-ledger.json')
 a.add_argument('--defense',default='evidence/camcp106-student-defense.json')
 a=sub.add_parser('review');a.add_argument('--manifest',default='evidence/camcp106-final-ledger.json')
 a.add_argument('--defense',default='evidence/camcp106-student-defense.json')
 a.add_argument('--security',default='evidence/camcp97-live-bundle.json')
 a.add_argument('--operator',default='evidence/camcp98-operator-manifest.json')
 a.add_argument('--out',default='evidence/camcp106-readiness.json')
 args=p.parse_args()
 if args.cmd=='simulate':
  obj=simulate();save(args.out,obj,overwrite=True);print('CAMCP-106 simulated',obj['passed'],'/',obj['total']);return int(obj['passed']!=obj['total'])
 if args.cmd=='init':
  if Path(args.manifest).exists() or Path(args.defense).exists():
   print('Refusing to overwrite original manifest or student assessment');return 2
  save(args.manifest,initial_manifest(args.environment).model_dump(mode='json'))
  save(args.defense,initial_defense(args.environment).model_dump(mode='json'))
  print('CAMCP-106 initialized: 28 NOT_RUN, student 0/100, release BLOCKED');return 0
 try:
  obj=review_final(*load(args.manifest,args.defense,args.security,args.operator))
  data=obj.model_dump(mode='json')
 except Exception:
  data={'mode':'CAMCP106_INVALID_INPUT_DENIED','release_ready':False,'production_certified':False}
 save(args.out,data,overwrite=True)
 print('CAMCP-106 review:',data.get('final_self_reported_pass',0),'/28 gate PASS self-reports;',
       data.get('prior_security_self_reported_pass',0),'/32 prior security;',
       data.get('prior_operator_self_reported_pass',0),'/24 prior operator; release BLOCKED')
 return 2
if __name__=='__main__':raise SystemExit(main())
