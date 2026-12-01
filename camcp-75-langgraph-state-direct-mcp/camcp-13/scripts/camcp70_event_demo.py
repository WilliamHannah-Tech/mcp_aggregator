"""CAMCP-70 synthetic event-ingress adversarial demonstration. Never calls AWS."""
from __future__ import annotations
import argparse,json
from pathlib import Path
from src.workflows.event_ingress import review_ingress,review_infrastructure,IngressDenied,sqs_lambda_handler
from tests.test_camcp70_event_ingress import NOW,Q,DLQ,BUS,MID,Source,Outage,intent,protected

def run():
    cases=[]
    def check(name,callback,expect_deny):
        try:
            value=callback()
            ok=not expect_deny and value.decision=='REVIEW_ONLY' and not value.execution_permitted
        except IngressDenied:ok=expect_deny
        cases.append({'name':name,'status':'PASS' if ok else 'FAIL','classification':'OFFLINE_SIMULATED'})
    check('approved reference is review only',lambda:review_ingress(intent(),Source(),now_epoch=NOW),False)
    for name,delta in [
        ('event from unapproved source',{'source_authorized':False}),
        ('queue IAM binding failed',{'queue_authorized':False}),
        ('forged EventBridge rule',{'event_rule_authorized':False}),
        ('out-of-order sequence',{'is_current_sequence':False}),
        ('revoked requester',{'principal_current':False}),
        ('Cedar LOG_ONLY',{'cedar_enforce':False}),
        ('revoked GitHub consent',{'consent_current':False}),
        ('trust registry unavailable',{'services_healthy':False}),
        ('stale observation',{'observed_epoch':NOW-9}),
        ('already completed event',{'status':'COMPLETED'})]:
        check(name,lambda kw=delta:review_ingress(intent(),Source(before=protected(**kw)),now_epoch=NOW),True)
    check('cross-user substitution after admission',lambda:review_ingress(intent(),Source(after=protected(status='CLAIMED',subject_id='Subject_456')),now_epoch=NOW),True)
    s=Source();review_ingress(intent(),s,now_epoch=NOW)
    check('duplicate delivery attempt',lambda:review_ingress(intent(),s,now_epoch=NOW),True)
    check('dependency outage sanitized',lambda:review_ingress(intent(),Outage(),now_epoch=NOW),True)
    infrastructure=review_infrastructure(queue_arn=Q,dlq_arn=DLQ,bus_arn=BUS)
    response=sqs_lambda_handler({'Records':[{'messageId':MID,'body':'sensitive body not logged'}]})
    return {'schema':'camcp70.offline-event-ingress.v1','classification':'OFFLINE_SIMULATED',
        'cases':cases,'passed':sum(x['status']=='PASS' for x in cases),'total':len(cases),
        'infrastructure_review':infrastructure,'sqs_acknowledged':False,
        'sqs_batch_response_safely_failed':response=={'batchItemFailures':[{'itemIdentifier':MID}]},
        'eventbridge_published':False,'sqs_delivered_live':False,'durable_claim_executed_live':False,
        'step_functions_execution_started':False,'aws_calls':False,'production_ready':False}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',default='evidence/camcp70-offline.json')
    a=p.parse_args();result=run()
    file=Path(a.out);file.parent.mkdir(parents=True,exist_ok=True)
    file.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(f"CAMCP-70 offline event security: {result['passed']}/{result['total']}; AWS calls: 0")
    return 0 if result['passed']==result['total'] and result['sqs_batch_response_safely_failed'] else 2
if __name__=='__main__':raise SystemExit(main())
