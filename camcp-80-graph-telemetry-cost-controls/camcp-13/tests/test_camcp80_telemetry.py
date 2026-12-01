"""CAMCP-80 structural telemetry and cost contract; no live resources."""
import json
import unittest
from pydantic import ValidationError
from src.orchestration.telemetry_budget import (MeterIntent, UsageRecord, TrustedBudget,
    TelemetryDenied, review_budget, metadata_event, lambda_handler)

NOW = 1800000000
TRACE = 'a'*32

def intent(**kw):
    d=dict(operation_ref='Operation_123',trace_id=TRACE,invocation_ref='Invoke_123',node='model_invoke')
    d.update(kw)
    return MeterIntent(**d)

def budget(**kw):
    d=dict(operation_ref='Operation_123',trace_id=TRACE,owner_subject='user_123',tenant_id='tenant_123',
        budget_revision=2,ledger_version=3,observed_epoch=NOW,deadline_epoch=NOW+120,
        cancelled=False,user_revoked=False,identity_verified=True,cedar_enforce=True,
        cedar_permit=True,registry_current=True,consent_current=True,
        dependencies_healthy=True,metadata_only_logs=True,provider_invocation_logging_reviewed=True,
        max_total_tokens=20000,max_total_microusd=1000000,max_user_tokens=100000,
        max_user_microusd=2000000,max_node_calls=8,max_wall_ms=30000,
        spent_tokens=1000,spent_microusd=20000,user_spent_tokens=2000,
        user_spent_microusd=30000,node_calls=2)
    d.update(kw)
    return TrustedBudget(**d)

class Source:
    def __init__(self,b=None):self.b=budget() if b is None else b;self.n=0
    def current_budget(self,op):self.n+=1;return self.b

def review(*,i=None,b=None,s=None,t=100,m=1000,now=NOW):
    return review_budget(intent() if i is None else i,Source(b) if s is None else s,
                         now_epoch=now,reserve_tokens=t,reserve_microusd=m)

def usage(**kw):
    d=dict(input_tokens=30,output_tokens=20,total_tokens=50,billed_microusd=300,elapsed_ms=75)
    d.update(kw)
    return UsageRecord(**d)

class Tests(unittest.TestCase):
    def test_good_review(self):
        r=review();self.assertEqual(r.mode,'OFFLINE_TELEMETRY_REVIEW_ONLY');self.assertEqual(r.ledger_version,3)
    def test_live_claims_all_false(self):
        r=review();self.assertFalse(any((r.execution_permitted,r.budget_reserved_live,r.llm_invoked,r.mcp_dispatched,r.live_authorization_verified)))
    def test_no_principal_exposure(self):
        self.assertNotIn('user_123',review().model_dump_json());self.assertNotIn('tenant_123',review().model_dump_json())
    def test_double_snapshot(self):
        s=Source();review(s=s);self.assertEqual(s.n,2)
    def test_changes_ledger_after_read(self):
        class Drift(Source):
            def current_budget(self,op):
                self.n+=1;return budget(ledger_version=3 if self.n==1 else 4)
        with self.assertRaises(TelemetryDenied):review(s=Drift())
    def test_revoked_during_check(self):
        class Drift(Source):
            def current_budget(self,op):
                self.n+=1;return budget(user_revoked=self.n>1)
        with self.assertRaises(TelemetryDenied):review(s=Drift())
    def test_unknown_exception_redacted(self):
        class Down:
            def current_budget(self,op):raise RuntimeError('AWS_SECRET_ACCESS_KEY=XYZ')
        with self.assertRaisesRegex(TelemetryDenied,'Access denied') as ctx:review(s=Down())
        self.assertNotIn('XYZ',str(ctx.exception))
    def test_public_request_cannot_choose_budget(self):
        for key,value in [('role','Admin'),('max_total_tokens',999),('cost',0),('api_key','secret'),('tenant_id','x'),('prompt','private'),('model','external')]:
            with self.subTest(key=key),self.assertRaises(ValidationError):
                MeterIntent.model_validate({**intent().model_dump(),key:value})
    def test_bad_trace(self):
        with self.assertRaises(ValidationError):intent(trace_id='secret:123')
    def test_forged_intent(self):
        with self.assertRaises(TelemetryDenied):review(i=intent().model_copy(update={'approved':True}))
    def test_forged_budget(self):
        with self.assertRaises(TelemetryDenied):review(b=budget().model_copy(update={'free_tokens':10000}))
    def test_wrong_trace(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(trace_id='b'*32))
    def test_wrong_operation(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(operation_ref='Operation_other'))
    def test_stale_budget(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(observed_epoch=NOW-6))
    def test_future_snapshot(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(observed_epoch=NOW+1))
    def test_expired(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(deadline_epoch=NOW))
    def test_cancelled(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(cancelled=True))
    def test_revoked(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(user_revoked=True))
    def test_boolean_fail_closed(self):
        for field in ('identity_verified','cedar_enforce','cedar_permit','registry_current','consent_current','dependencies_healthy','metadata_only_logs','provider_invocation_logging_reviewed'):
            with self.subTest(field=field),self.assertRaises(TelemetryDenied):review(b=budget(**{field:False}))
    def test_operation_tokens_limit(self):
        with self.assertRaises(TelemetryDenied):review(t=19001)
    def test_user_tokens_limit(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(user_spent_tokens=99980),t=30)
    def test_operation_cost_limit(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(spent_microusd=999900),m=200)
    def test_user_cost_limit(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(user_spent_microusd=1999999),m=5)
    def test_node_count_limit(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(node_calls=8))
    def test_overconsumed_tokens(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(spent_tokens=20001))
    def test_overconsumed_user_cost(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(user_spent_microusd=2000001))
    def test_wall_budget(self):
        with self.assertRaises(TelemetryDenied):review(b=budget(deadline_epoch=NOW+10))
    def test_reservation_is_not_live(self):
        r=review();self.assertEqual(r.proposed_reservation.expected_ledger_version,3)
        self.assertEqual(r.proposed_reservation.reserve_tokens,100)
        self.assertFalse(r.budget_reserved_live)
    def test_fingerprint_changes_with_invocation(self):
        self.assertNotEqual(review().event_fingerprint,review(i=intent(invocation_ref='Invoke_456')).event_fingerprint)
    def test_fingerprint_changes_with_budget(self):
        self.assertNotEqual(review().event_fingerprint,review(t=200).event_fingerprint)
    def test_same_fingerprint_deterministic(self):
        self.assertEqual(review().event_fingerprint,review().event_fingerprint)
    def test_audit_allowlist(self):
        event=metadata_event(review(),node='model_invoke',result='OK',usage=usage())
        self.assertEqual(event.input_tokens,30);self.assertEqual(event.estimated_microusd,300)
        self.assertNotIn('operation_ref',event.model_dump());self.assertNotIn('prompt',event.model_dump())
    def test_no_content_in_audit(self):
        for field in ('prompt','completion','raw_response','token','access_token','user_subject','tool_arguments'):
            with self.subTest(field=field),self.assertRaises(ValidationError):
                from src.orchestration.telemetry_budget import AuditEvent
                AuditEvent.model_validate({**metadata_event(review(),node='plan',result='DENIED',usage=usage()).model_dump(),field:'sensitive'})
    def test_usage_mismatch_denied(self):
        with self.assertRaises(ValidationError):usage(total_tokens=49)
    def test_spend_more_than_reserved_denied(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review(),node='model_invoke',result='OK',usage=usage(billed_microusd=1001))
    def test_tokens_more_than_reserved_denied(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review(),node='model_invoke',result='OK',usage=usage(input_tokens=80,output_tokens=40,total_tokens=120))
    def test_invalid_node_denied(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review(),node='admin',result='OK',usage=usage())
    def test_invalid_status_denied(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review(),node='plan',result='SUCCESS_AND_EXFILTRATED',usage=usage())
    def test_bad_usage_forgery(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review(),node='plan',result='OK',usage=usage().model_copy(update={'api_key':'secret'}))
    def test_nested_forged_reservation(self):
        r=review().model_copy(update={'proposed_reservation':review().proposed_reservation.model_copy(update={'secret':'X'})})
        with self.assertRaises(TelemetryDenied):metadata_event(r,node='plan',result='OK',usage=usage())
    def test_hidden_extra_review(self):
        with self.assertRaises(TelemetryDenied):metadata_event(review().model_copy(update={'token':'secret'}),node='plan',result='OK',usage=usage())
    def test_non_integer_reserve_denied(self):
        for v in (True,1.5,'100',-1,0):
            with self.subTest(v=v),self.assertRaises(TelemetryDenied):review(t=v)
    def test_zero_spend_reserve_denied(self):
        with self.assertRaises(TelemetryDenied):review(m=0)
    def test_sanitized_handler(self):
        self.assertEqual(lambda_handler({'AWS_SECRET_ACCESS_KEY':'oops'},None)['status'],'DENIED')
    def test_roundtrip_audit(self):
        a=metadata_event(review(),node='respond',result='CANCELLED',usage=usage())
        self.assertEqual(a.model_validate_json(a.model_dump_json()),a)
    def test_timeout_result(self):
        self.assertEqual(metadata_event(review(),node='plan',result='TIMED_OUT',usage=usage()).result,'TIMED_OUT')
    def test_result_no_environment_payload(self):
        self.assertNotIn('user_123',metadata_event(review(),node='plan',result='OK',usage=usage()).model_dump_json())

if __name__=='__main__':unittest.main()

class LedgerTests(unittest.TestCase):
    def test_injected_table_cas_fields(self):
        from src.orchestration.telemetry_budget import InjectedBudgetLedger
        class MockTable:
            def update_item(self,**kwargs):self.last=kwargs
        table=MockTable()
        result=InjectedBudgetLedger(table).simulate_reservation(review().proposed_reservation)
        self.assertEqual(table.last['ExpressionAttributeValues'][':version'],3)
        self.assertEqual(table.last['ExpressionAttributeValues'][':tokens'],100)
        self.assertIn('attribute_not_exists',table.last['ConditionExpression'])
        self.assertFalse(result['live_reservation_verified'])
        self.assertFalse(result['cost_enforced_live'])
    def test_mock_table_outage_fail_closed(self):
        from src.orchestration.telemetry_budget import InjectedBudgetLedger
        class Down:
            def update_item(self,**kwargs):raise RuntimeError('PRIVATE OAUTH TOKEN')
        with self.assertRaisesRegex(TelemetryDenied,'Access denied') as ctx:
            InjectedBudgetLedger(Down()).simulate_reservation(review().proposed_reservation)
        self.assertNotIn('OAUTH',str(ctx.exception))
    def test_hidden_draft_field(self):
        from src.orchestration.telemetry_budget import InjectedBudgetLedger
        with self.assertRaises(TelemetryDenied):
            InjectedBudgetLedger(object()).simulate_reservation(review().proposed_reservation.model_copy(update={'admin':True}))
    def test_no_automatic_client_creation(self):
        from src.orchestration.telemetry_budget import InjectedBudgetLedger
        self.assertIsNotNone(InjectedBudgetLedger(object()))
