"""CAMCP-70 unit tests: no real AWS, no durable claims, no SQS ACKs."""
import unittest
from pydantic import ValidationError
from src.workflows.event_ingress import (EventIntent,ProtectedEvent,IngressDenied,
    review_ingress,sqs_lambda_handler,review_infrastructure)
NOW=1900000000
Q='arn:aws:sqs:us-east-1:123456789012:camcp-events'
DLQ='arn:aws:sqs:us-east-1:123456789012:camcp-events-dlq'
BUS='arn:aws:events:us-east-1:123456789012:event-bus/camcp-dev'
MID='00000000-0000-0000-0000-000000000001'
def intent(**kw):
    d=dict(event_id='Event_123',operation_ref='Operation_123',args_sha256='a'*64,sequence=1,version=1)
    d.update(kw);return EventIntent(**d)
def protected(**kw):
    d=dict(event_id='Event_123',operation_ref='Operation_123',args_sha256='a'*64,sequence=1,
        tenant_id='Tenant_123',subject_id='Subject_123',account_id='123456789012',region='us-east-1',
        queue_arn=Q,bus_arn=BUS,event_source='camcp.workflow',detail_type='CamcpOperationRequested',
        source_authorized=True,queue_authorized=True,event_rule_authorized=True,
        workflow_revision=2,policy_revision=4,catalog_sha256='b'*64,is_current_sequence=True,
        registry_active=True,principal_current=True,cedar_enforce=True,consent_current=True,
        services_healthy=True,emergency_revoked=False,observed_epoch=NOW,status='PENDING')
    d.update(kw);return ProtectedEvent(**d)
class Source:
    def __init__(self,before=None,after=None,claimed=False):
        self.before=before or protected();self.after=after;self.claimed=claimed
    def current(self,ref):return self.before
    def claim_once(self,ref,event_id,sequence,now):
        if self.claimed:return False
        self.claimed=True;return True
    def after_claim(self,ref):
        return self.after if self.after is not None else self.before.model_copy(update={'status':'CLAIMED'})
class Outage:
    def current(self,ref):raise RuntimeError('Authorization secret: private')
class Tests(unittest.TestCase):
    def denied(self,**kw):
        with self.assertRaisesRegex(IngressDenied,'^Access denied$'):
            review_ingress(intent(),Source(before=protected(**kw)),now_epoch=NOW)
    def test_positive_offline_only(self):
        x=review_ingress(intent(),Source(),now_epoch=NOW)
        self.assertEqual(x.decision,'REVIEW_ONLY')
        self.assertFalse(x.execution_permitted or x.sqs_message_acknowledged or x.step_functions_started or x.live_cloud_verified)
    def test_deterministic(self):
        self.assertEqual(review_ingress(intent(),Source(),now_epoch=NOW).fingerprint,review_ingress(intent(),Source(),now_epoch=NOW).fingerprint)
    def test_replay(self):
        s=Source();review_ingress(intent(),s,now_epoch=NOW)
        with self.assertRaises(IngressDenied):review_ingress(intent(),s,now_epoch=NOW)
    def test_wrong_event(self):self.denied(event_id='Event_999')
    def test_wrong_operation(self):self.denied(operation_ref='Operation_999')
    def test_wrong_hash(self):self.denied(args_sha256='b'*64)
    def test_wrong_sequence(self):self.denied(sequence=2)
    def test_out_of_order(self):self.denied(is_current_sequence=False)
    def test_bad_source(self):self.denied(source_authorized=False)
    def test_bad_queue(self):self.denied(queue_authorized=False)
    def test_bad_rule(self):self.denied(event_rule_authorized=False)
    def test_revoked_principal(self):self.denied(principal_current=False)
    def test_revoked_registry(self):self.denied(registry_active=False)
    def test_log_only(self):self.denied(cedar_enforce=False)
    def test_revoked_consent(self):self.denied(consent_current=False)
    def test_service_outage(self):self.denied(services_healthy=False)
    def test_emergency_revoke(self):self.denied(emergency_revoked=True)
    def test_stale(self):self.denied(observed_epoch=NOW-6)
    def test_future_observation(self):self.denied(observed_epoch=NOW+1)
    def test_nonpending(self):self.denied(status='COMPLETED')
    def test_post_claim_policy_swap(self):
        with self.assertRaises(IngressDenied):review_ingress(intent(),Source(after=protected(status='CLAIMED',policy_revision=5)),now_epoch=NOW)
    def test_post_claim_subject_swap(self):
        with self.assertRaises(IngressDenied):review_ingress(intent(),Source(after=protected(status='CLAIMED',subject_id='Subject_999')),now_epoch=NOW)
    def test_post_claim_revoke(self):
        with self.assertRaises(IngressDenied):review_ingress(intent(),Source(after=protected(status='CLAIMED',principal_current=False)),now_epoch=NOW)
    def test_post_claim_sequence(self):
        with self.assertRaises(IngressDenied):review_ingress(intent(),Source(after=protected(status='CLAIMED',sequence=2)),now_epoch=NOW)
    def test_outage_sanitized(self):
        with self.assertRaisesRegex(IngressDenied,'^Access denied$'):review_ingress(intent(),Outage(),now_epoch=NOW)
    def test_fake_event_fields(self):
        with self.assertRaises(ValidationError):intent(role='Admin')
    def test_fake_model_copy(self):
        with self.assertRaises(IngressDenied):review_ingress(intent().model_copy(update={'role':'Admin'}),Source(),now_epoch=NOW)
    def test_fake_protected_copy(self):
        with self.assertRaises(IngressDenied):review_ingress(intent(),Source(before=protected().model_copy(update={'token':'secret'})),now_epoch=NOW)
    def test_bad_digest(self):
        with self.assertRaises(ValidationError):intent(args_sha256='x'*64)
    def test_bad_id(self):
        with self.assertRaises(ValidationError):intent(event_id='../secret')
    def test_bad_version(self):
        with self.assertRaises(ValidationError):intent(version=2)
    def test_cross_account_queue(self):
        with self.assertRaises(ValidationError):protected(queue_arn=Q.replace('123456789012','999999999999'))
    def test_cross_region_bus(self):
        with self.assertRaises(ValidationError):protected(bus_arn=BUS.replace('us-east-1','us-west-2'))
    def test_untrusted_source_type(self):
        with self.assertRaises(ValidationError):protected(event_source='evil.spoof')
    def test_boolean_sequence(self):
        with self.assertRaises(ValidationError):intent(sequence=True)
    def test_infra_positive(self):
        c=review_infrastructure(queue_arn=Q,dlq_arn=DLQ,bus_arn=BUS)
        self.assertFalse(c['deployment_permitted'] or c['live_verified'])
        self.assertIn('ReportBatchItemFailures',c['lambda_event_mapping']['function_response_types'])
    def test_infra_wrong_dlq_account(self):
        with self.assertRaises(IngressDenied):review_infrastructure(queue_arn=Q,dlq_arn=DLQ.replace('123456789012','999999999999'),bus_arn=BUS)
    def test_infra_bad_visibility(self):
        with self.assertRaises(IngressDenied):review_infrastructure(queue_arn=Q,dlq_arn=DLQ,bus_arn=BUS,visibility_seconds=30)
    def test_infra_no_dlq(self):
        with self.assertRaises(IngressDenied):review_infrastructure(queue_arn=Q,dlq_arn=Q,bus_arn=BUS)
    def test_infra_bad_batch(self):
        with self.assertRaises(IngressDenied):review_infrastructure(queue_arn=Q,dlq_arn=DLQ,bus_arn=BUS,batch_size=11)
    def test_sqs_all_failed(self):
        self.assertEqual(sqs_lambda_handler({'Records':[{'messageId':MID,'body':'contains-secret'}]}),{'batchItemFailures':[{'itemIdentifier':MID}]})
    def test_sqs_empty(self):self.assertEqual(sqs_lambda_handler({'Records':[]}),{'batchItemFailures':[]})
    def test_sqs_wrong_record(self):
        with self.assertRaises(IngressDenied):sqs_lambda_handler({'Records':[{'body':'secret'}]})
    def test_sqs_wrong_envelope(self):
        with self.assertRaises(IngressDenied):sqs_lambda_handler({'body':'bad'})
    def test_sqs_too_many(self):
        with self.assertRaises(IngressDenied):sqs_lambda_handler({'Records':[{'messageId':MID}]*11})
    def test_sqs_bad_id(self):
        with self.assertRaises(IngressDenied):sqs_lambda_handler({'Records':[{'messageId':'token: abc'}]})
    def test_secret_never_returned(self):
        x=sqs_lambda_handler({'Records':[{'messageId':MID,'body':'Bearer secretsecret'}]})
        self.assertNotIn('Bearer',str(x))
if __name__=='__main__':unittest.main()
