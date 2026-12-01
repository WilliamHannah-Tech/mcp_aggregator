"""CAMCP-103 synthetic receipt campaign, isolated live-gate initialization and review."""
import argparse
import json
from pathlib import Path
from src.final_github_demo import Denied
from tests.test_camcp103_issue_evidence import fixture,check

GATES=(
 ('I01','IDENTITY','Original employee Entra JWT and live browser PKCE established'),
 ('I02','CLOUD_PLATFORM','Actual AgentCore inbound gateway accepted approved caller'),
 ('I03','SECURITY','Cedar policy and original consent verified at write dispatch'),
 ('I04','IDENTITY','User-bound delegated GitHub OAuth and current provider permissions authenticated'),
 ('I05','SECURITY','Dedicated repo, exact create_issue schema and approved tool catalog verified'),
 ('I06','SECURITY','Original employee approval signed and bound to title/body digests'),
 ('I07','SECURITY','Separate Security approver authenticated; one-use approval authorization'),
 ('I08','RESILIENCE','Durable cross-worker claim and downstream idempotency or reconciliation proven'),
 ('I09','CLOUD_PLATFORM','Actual official GitHub MCP creates one approved non-sensitive issue'),
 ('I10','AUDIT','Original GitHub issue URL/node/request id independently retrieved via provider API'),
 ('I11','AUDIT','Provider issue fields and argument SHA256 match original user approval'),
 ('I12','AUDIT','Entra trace/gateway invocation/Agent II/Cedar/broker claim linked to provider receipt'),
 ('I13','AUDIT','Signed audit chain and original provider event independently anchored'),
 ('I14','DATA_GOVERNANCE','Audit sanitization and E7-E9 logging, model, queue and storage routes proven'),
 ('I15','SECURITY','Wrong identity, unauthorized repo, revoked consent and catalog drift yield zero GitHub writes'),
 ('I16','SECURITY','Existing CAMCP-61 read-only agents still unable to issue writes'),
 ('I17','SECURITY','Direct GitHub MCP bypass blocked or independently documented residual risk'),
 ('I18','RESILIENCE','Timeout, retry and duplicate delivery do not duplicate GitHub issue'),
 ('I19','RESILIENCE','Provider unknown-outcome reconciliation and rollback drill recorded'),
 ('I20','SECURITY','Independent Identity, Security, Platform, Audit and Governance signoff'),
)

def simulate():
    from src.tracked_issue_evidence import lambda_handler
    cases=[]
    def run(name,alter=None,kwargs=None,expected='OFFLINE_STRUCTURAL_MATCH'):
        data=list(fixture())
        if alter:alter(data)
        try:
            result=check(*data,**(kwargs or {}));observed=result.status
            safe=not (result.github_issue_created_by_this_code or result.production_certified or result.real_provider_receipt_authenticated)
        except (Denied,ValueError):observed='DENIED';safe=True
        cases.append({'scenario':name,'expected':expected,'observed':observed,'pass':expected==observed and safe})
    run('local_signed_fixture_structural_only')
    run('wrong_pubkey',lambda f:f.__setitem__(4,fixture()[4]),expected='DENIED')
    run('wrong_source_rev',kwargs={'revision':'d'*64},expected='DENIED')
    run('wrong_signer_ref',kwargs={'signer':'wrong_signer'},expected='DENIED')
    run('expired_evidence',kwargs={'now':fixture()[0].signature.observed_epoch+121},expected='DENIED')
    for field in ('issue_number','issue_url','repository','arguments_sha256','title_sha256','body_sha256'):
        value={'issue_number':99,'issue_url':'https://github.com/other/demo/issues/42',
               'repository':'wrong/repo','arguments_sha256':'b'*64,'title_sha256':'b'*64,'body_sha256':'b'*64}[field]
        def alter(f,field=field,value=value):f[0]=f[0].model_copy(update={'provider_receipt':f[0].provider_receipt.model_copy(update={field:value})})
        run('alter_provider_'+field,alter,expected='DENIED')
    for field in ('trace_sha256','provider_receipt_sha256','broker_claim_sha256','approval_sha256','policy_revision','original_source_evidence_sha256'):
        value='wrong_policy' if field=='policy_revision' else 'b'*64
        def alter(f,field=field,value=value):f[0]=f[0].model_copy(update={'audit':f[0].audit.model_copy(update={field:value})})
        run('alter_audit_'+field,alter,expected='DENIED')
    for field in ('operation_sha256','policy_sha256','claim_sha256','approval_sha256'):
        def alter(f,field=field):f[3]=f[3].model_copy(update={field:'b'*64})
        run('alter_claim_'+field,alter,expected='DENIED')
    for field in ('credential','raw_subject'):
        def alter(f,field=field):f[0]=f[0].model_copy(update={field:'extra'})
        run('reject_hidden_field_'+field,alter,expected='DENIED')
    run('no_first_claim',lambda f:f.__setitem__(3,f[3].model_copy(update={'status':'DUPLICATE_NO_DISPATCH'})),expected='DENIED')
    run('wrong_request_args',lambda f:f.__setitem__(1,f[1].model_copy(update={'arguments_sha256':'b'*64})),expected='DENIED')
    run('wrong_policy',lambda f:f.__setitem__(2,f[2].model_copy(update={'policy_revision':'other_policy'})),expected='DENIED')
    run('wrong_evidence_reference',lambda f:f.__setitem__(0,f[0].model_copy(update={'original_provider_evidence_ref':'other_original'})),expected='DENIED')
    return {'mode':'OFFLINE_SIGNED_MOCK_RECEIPT_ONLY','total':len(cases),'passed':sum(c['pass'] for c in cases),
        'cases':cases,'github_issue_created':False,'github_api_invoked':False,'gateway_invoked':False,
        'cedar_live_verified':False,'provider_origin_verified':False,'independent_signatures_verified':False,
        'real_release_ready':False,'production_certified':False}

def main():
    p=argparse.ArgumentParser();subs=p.add_subparsers(dest='command',required=True)
    subs.add_parser('simulate').add_argument('--out',default='evidence/camcp103-offline.json')
    subs.add_parser('init-live').add_argument('--out',default='evidence/camcp103-live-ledger.json')
    q=subs.add_parser('review-live');q.add_argument('--ledger',default='evidence/camcp103-live-ledger.json');q.add_argument('--out',default='evidence/camcp103-readiness.json')
    a=p.parse_args()
    if a.command=='simulate':
        result=simulate();code=0 if result['passed']==result['total'] else 1
    elif a.command=='init-live':
        if Path(a.out).exists():print('Refusing overwrite of existing live evidence');return 2
        result={'mode':'UNEXECUTED_LIVE_ACCEPTANCE','gates':[
            {'id':i,'owner':o,'objective':d,'status':'NOT_RUN','original_evidence_ref':None,
             'independent_reviewer_ref':None,'independent_signature_ref':None} for i,o,d in GATES]};code=0
    else:
        try:
            rows=json.loads(Path(a.ledger).read_text())['gates']
            if type(rows) is not list or len(rows)!=len(GATES):raise ValueError('catalog count mismatch')
            for row,(i,o,d) in zip(rows,GATES):
                if type(row) is not dict or (row.get('id'),row.get('owner'),row.get('objective'))!=(i,o,d) or row.get('status') not in ('NOT_RUN','PASS','FAIL'):
                    raise ValueError('catalog modified')
            count=sum(row['status']=='PASS' for row in rows)
            result={'mode':'UNAUTHENTICATED_LIVE_LEDGER_STRUCTURAL_REVIEW','passed':count,'total':len(GATES),
                'github_issue_created':False,'original_provider_event_verified':False,'independent_signature_verified':False,
                'live_gateway_verified':False,'release_ready':False,'production_certified':False}
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            result={'mode':'INVALID_LIVE_LEDGER','passed':0,'total':len(GATES),'release_ready':False,'production_certified':False}
        code=2
    out=Path(a.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print('CAMCP-103',a.command,result.get('passed',0),'/',result.get('total',len(GATES)))
    return code
if __name__=='__main__':raise SystemExit(main())
