"""CAMCP-88 deterministic, in-process budget simulation; never calls providers."""
import concurrent.futures
import json
import unittest
from pydantic import ValidationError
from src.crew_metering import (MeteringPolicy,BudgetRequest,ProviderUsage,InMemoryCrewLedger,
    MeteringDenied,BudgetReceipt,AuditRecord,lambda_handler)
from tests.test_camcp10_foundation import NOW

TRACE='a'*64

def policy(**kw):
    d=dict(operation_ref='Operation_123',run_ref='CrewRun_123',trace_sha256=TRACE,
        principal_ref='Subject_123',tenant_ref='Tenant_123',revision=2,observed_epoch=NOW,
        deadline_epoch=NOW+30,roles=('repository','security','compliance'),
        per_agent_token_caps=(400,400,400),per_agent_microusd_caps=(5000,5000,5000),
        total_token_cap=1200,total_microusd_cap=15000,user_token_cap=1000,
        user_microusd_cap=14000,max_calls=12,max_agent_calls=6,
        identity_current=True,cedar_enforce=True,cedar_permit=True,consent_current=True,
        broker_user_bound=True,no_write_tools=True,dependencies_healthy=True,
        cancelled=False,revoked=False,logging_safe=True)
    d.update(kw)
    return MeteringPolicy(**d)

def req(**kw):
    d=dict(operation_ref='Operation_123',run_ref='CrewRun_123',trace_sha256=TRACE,
           agent_role='repository',task_ref='Task_123',invocation_ref='Invoke_123',
           reserve_tokens=100,reserve_microusd=1000)
    d.update(kw);return BudgetRequest(**d)

def usage(**kw):
    d=dict(input_tokens=20,output_tokens=10,total_tokens=30,billed_microusd=300)
    d.update(kw);return ProviderUsage(**d)

def ledger(**kw):return InMemoryCrewLedger(policy(**kw),now_epoch=NOW)

class Tests(unittest.TestCase):
    def test_reserve(self):
        r=ledger().reserve(req(),now_epoch=NOW);self.assertEqual(r.status,'RESERVED')
    def test_no_live_claim(self):
        r=ledger().reserve(req(),now_epoch=NOW)
        self.assertFalse(r.durable_claim or r.external_provider_called or r.live_authorization_verified or r.production_certified)
    def test_correct_billing(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);x=a.settle('Invoke_123',usage(),now_epoch=NOW)
        self.assertEqual(x.status,'SETTLED');self.assertEqual(a.snapshot()['observed_microusd'],300)
    def test_replayed_reservation_idempotent(self):
        a=ledger();r=a.reserve(req(),now_epoch=NOW);v=a.snapshot()['version']
        self.assertEqual(r,a.reserve(req(),now_epoch=NOW));self.assertEqual(v,a.snapshot()['version'])
    def test_replayed_with_different_spend_denied(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(reserve_tokens=200),now_epoch=NOW)
    def test_replayed_with_different_agent_denied(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(agent_role='security'),now_epoch=NOW)
    def test_settle_idempotent(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);r=a.settle('Invoke_123',usage(),now_epoch=NOW)
        v=a.snapshot()['version'];self.assertEqual(r,a.settle('Invoke_123',usage(),now_epoch=NOW));self.assertEqual(v,a.snapshot()['version'])
    def test_altered_settlement_denied(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.settle('Invoke_123',usage(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage(billed_microusd=400),now_epoch=NOW)
    def test_more_actual_tokens_than_reserve_denied(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage(input_tokens=80,output_tokens=30,total_tokens=110),now_epoch=NOW)
    def test_more_actual_cost_denied(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage(billed_microusd=1001),now_epoch=NOW)
    def test_bad_provider_usage_total(self):
        with self.assertRaises(ValidationError):usage(total_tokens=31)
    def test_unknown_holds_budget(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);r=a.unknown('Invoke_123')
        self.assertEqual(r.status,'UNKNOWN_OUTCOME');self.assertEqual(a.snapshot()['held_tokens'],100)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage(),now_epoch=NOW)
    def test_cannot_unknown_after_settled(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.settle('Invoke_123',usage(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.unknown('Invoke_123')
    def test_cannot_unknown_nonexistent(self):
        with self.assertRaises(MeteringDenied):ledger().unknown('Invoke_999')
    def test_cancel_holds_remaining(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.cancel()
        self.assertEqual(a.snapshot()['held_tokens'],100)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_999'),now_epoch=NOW)
    def test_cancel_idempotent(self):
        a=ledger();a.cancel();v=a.snapshot()['version'];a.cancel();self.assertEqual(v,a.snapshot()['version'])
    def test_cancel_then_settle_existing(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.cancel();self.assertEqual(a.settle('Invoke_123',usage(),now_epoch=NOW).status,'SETTLED')
    def test_cancel_unknown_existing(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.cancel();self.assertEqual(a.unknown('Invoke_123').status,'UNKNOWN_OUTCOME')
    def test_role_limit(self):
        a=ledger();a.reserve(req(reserve_tokens=350),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456',reserve_tokens=100),now_epoch=NOW)
    def test_role_cost_limit(self):
        a=ledger();a.reserve(req(reserve_microusd=4900),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456',reserve_microusd=200),now_epoch=NOW)
    def test_user_token_limit(self):
        a=ledger(user_token_cap=450)
        a.reserve(req(reserve_tokens=400),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456',agent_role='security',reserve_tokens=100),now_epoch=NOW)
    def test_user_spend_limit(self):
        a=ledger(user_microusd_cap=5500)
        a.reserve(req(reserve_microusd=5000),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456',agent_role='security',reserve_microusd=600),now_epoch=NOW)
    def test_global_token_limit(self):
        a=ledger(total_token_cap=1200,user_token_cap=2000)
        for idx,role in enumerate(('repository','security','compliance')):
            a.reserve(req(invocation_ref=f'Invoke_{idx+100}',agent_role=role,reserve_tokens=400),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_999',agent_role='repository',reserve_tokens=1),now_epoch=NOW)
    def test_global_spend_limit(self):
        a=ledger(total_microusd_cap=15000,user_microusd_cap=30000)
        for idx,role in enumerate(('repository','security','compliance')):
            a.reserve(req(invocation_ref=f'Invoke_{idx+100}',agent_role=role,reserve_microusd=5000),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_999',agent_role='repository',reserve_microusd=1),now_epoch=NOW)
    def test_global_calls_limit(self):
        a=ledger(max_calls=1)
        a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456'),now_epoch=NOW)
    def test_agent_calls_limit(self):
        a=ledger(max_agent_calls=1)
        a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.reserve(req(invocation_ref='Invoke_456'),now_epoch=NOW)
    def test_no_double_charge_on_replay(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        for _ in range(6):a.reserve(req(),now_epoch=NOW)
        self.assertEqual(a.snapshot()['held_microusd'],1000)
    def test_parallel_same_id_only_one_claim(self):
        a=ledger()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            receipts=list(ex.map(lambda _:a.reserve(req(),now_epoch=NOW),range(48)))
        self.assertEqual(len(set(r.entry_digest for r in receipts)),1)
        self.assertEqual(a.snapshot()['claims'],1)
    def test_parallel_distinct_ids_bounded(self):
        a=ledger(max_calls=3,max_agent_calls=3)
        def do(i):
            try:a.reserve(req(invocation_ref=f'Invoke_{i+100}'),now_epoch=NOW);return True
            except MeteringDenied:return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:results=list(ex.map(do,range(40)))
        self.assertEqual(sum(results),3);self.assertEqual(a.snapshot()['claims'],3)
    def test_parallel_across_roles_enforces_user(self):
        a=ledger(user_token_cap=300)
        def do(i):
            try:a.reserve(req(invocation_ref=f'Invoke_{i+100}',agent_role=('repository','security','compliance')[i%3]),now_epoch=NOW);return True
            except MeteringDenied:return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:results=list(ex.map(do,range(20)))
        self.assertEqual(sum(results),3);self.assertEqual(a.snapshot()['held_tokens'],300)
    def test_bad_role_order(self):
        with self.assertRaises(ValidationError):policy(roles=('security','repository','compliance'))
    def test_bad_role_allocations(self):
        with self.assertRaises(ValidationError):policy(per_agent_token_caps=(400,400,500))
    def test_bad_trace(self):
        with self.assertRaises(ValidationError):policy(trace_sha256='token')
    def test_stale_policy(self):
        with self.assertRaises(MeteringDenied):InMemoryCrewLedger(policy(observed_epoch=NOW-7),now_epoch=NOW)
    def test_policy_future(self):
        with self.assertRaises(MeteringDenied):InMemoryCrewLedger(policy(observed_epoch=NOW+1),now_epoch=NOW)
    def test_policy_expired(self):
        with self.assertRaises(MeteringDenied):InMemoryCrewLedger(policy(deadline_epoch=NOW+1),now_epoch=NOW+1)
    def test_revoked_policy(self):
        with self.assertRaises(MeteringDenied):ledger(revoked=True)
    def test_cancelled_policy(self):
        with self.assertRaises(MeteringDenied):ledger(cancelled=True)
    def test_policy_flags(self):
        for k in ('identity_current','cedar_enforce','cedar_permit','consent_current','broker_user_bound','no_write_tools','dependencies_healthy','logging_safe'):
            with self.subTest(k=k),self.assertRaises(MeteringDenied):ledger(**{k:False})
    def test_wrong_operation(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req(operation_ref='Operation_999'),now_epoch=NOW)
    def test_wrong_run(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req(run_ref='CrewRun_999'),now_epoch=NOW)
    def test_wrong_trace(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req(trace_sha256='b'*64),now_epoch=NOW)
    def test_untrusted_credentials_in_request(self):
        for k in ('api_key','prompt','role','principal_ref','tenant_ref','password','provider_url','policy_revision'):
            with self.subTest(k=k),self.assertRaises(ValidationError):BudgetRequest.model_validate({**req().model_dump(),k:'secret'})
    def test_model_copy_request_forgery(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req().model_copy(update={'admin':True}),now_epoch=NOW)
    def test_model_copy_policy_forgery(self):
        with self.assertRaises(MeteringDenied):InMemoryCrewLedger(policy().model_copy(update={'admin':True}),now_epoch=NOW)
    def test_model_copy_usage_forgery(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage().model_copy(update={'prompt':'secret'}),now_epoch=NOW)
    def test_no_sensitive_data_in_audit(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.settle('Invoke_123',usage(),now_epoch=NOW)
        data=json.dumps([x.model_dump() for x in a.audit()])
        for secret in ('Subject_123','Tenant_123','api_key','AWS_SECRET','prompt','Task_123','Invoke_123'):
            self.assertNotIn(secret,data)
    def test_audit_has_correlation(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.settle('Invoke_123',usage(),now_epoch=NOW)
        self.assertEqual(len(a.audit()),2);self.assertEqual({x.trace_sha256 for x in a.audit()},{TRACE})
        self.assertNotEqual(a.audit()[0].event_sha256,a.audit()[1].event_sha256)
    def test_audit_disallows_raw_prompt(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(ValidationError):AuditRecord.model_validate({**a.audit()[0].model_dump(),'prompt':'private'})
    def test_bad_forged_ledger_fields(self):
        a=ledger();self.assertNotIn('principal_ref',a.snapshot());self.assertNotIn('tenant_ref',a.snapshot())
    def test_denied_handler(self):
        self.assertEqual(lambda_handler({'role':'Admin'},None)['decision'],'DENIED')
    def test_unknown_status_audited(self):
        a=ledger();a.reserve(req(),now_epoch=NOW);a.unknown('Invoke_123')
        self.assertEqual([x.action for x in a.audit()],['RESERVE','UNKNOWN'])
    def test_settle_not_found(self):
        with self.assertRaises(MeteringDenied):ledger().settle('Invoke_999',usage(),now_epoch=NOW)
    def test_reserve_after_deadline_denied(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req(),now_epoch=NOW+30)
    def test_reserve_future_policy_snapshot_denied(self):
        with self.assertRaises(MeteringDenied):ledger().reserve(req(),now_epoch=NOW-1)
    def test_settle_timestamps_invalid(self):
        a=ledger();a.reserve(req(),now_epoch=NOW)
        with self.assertRaises(MeteringDenied):a.settle('Invoke_123',usage(),now_epoch=NOW-1)
    def test_receipts_no_authenticated_claim(self):
        a=ledger();r=a.reserve(req(),now_epoch=NOW);self.assertFalse(r.production_certified)
        self.assertIn('OFFLINE',r.mode)

if __name__=='__main__':unittest.main()
