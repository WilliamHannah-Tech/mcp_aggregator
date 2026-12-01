"""CAMCP-96 offline contract tests: no real worker, SQS or provider."""
import unittest
from concurrent.futures import ThreadPoolExecutor
from pydantic import ValidationError
from src.resilience_replay import (RecoveryPolicy,Delivery,Health,InMemoryRecoveryLedger,
                                 RecoveryDenied,RecoveryReceipt,RecoveryAudit,lambda_handler)
NOW=1900000000
SHA='a'*64

def policy(**kwargs):
    data=dict(operation_ref='Operation_096',run_ref='Run_096',principal_sha256=SHA,
       trace_sha256='b'*64,policy_revision=3,observed_epoch=NOW,deadline_epoch=NOW+300,
       max_attempts=3,max_messages=20,max_effects=20,timeout_seconds=30,
       target_ref='GitHubReadonly',identity_current=True,consent_current=True,
       cedar_enforce=True,cedar_permit=True,broker_user_bound=True,read_only=True,
       egress_allowed=True,audit_healthy=True,revoked=False,cancelled=False)
    data.update(kwargs)
    return RecoveryPolicy(**data)

def delivery(**kwargs):
    data=dict(operation_ref='Operation_096',run_ref='Run_096',trace_sha256='b'*64,
       task_ref='Task_096',effect_ref='Effect_096',message_ref='Message_096',
       idempotency_ref='Idempotency_096',payload_sha256=SHA,target_ref='GitHubReadonly',action='READ',attempt=1)
    data.update(kwargs)
    return Delivery(**data)

def health(**kwargs):
    data=dict(fault='NONE',observed_epoch=NOW,policy_revision=3,principal_current=True,
       consent_current=True,cedar_enforce=True,cedar_permit=True,broker_healthy=True,
       audit_healthy=True,egress_allowed=True,cancelled=False)
    data.update(kwargs)
    return Health(**data)

def ledger(**kwargs):return InMemoryRecoveryLedger(policy(**kwargs),now_epoch=NOW)

class ResilienceTests(unittest.TestCase):
    def test_claim(self):
        r=ledger().claim(delivery(),health(),now_epoch=NOW)
        self.assertEqual(r.status,'CLAIMED')
        self.assertFalse(r.external_effect_dispatched)
        self.assertFalse(r.production_certified)
    def test_replay_no_new_claim(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        r=l.claim(delivery(attempt=2,message_ref='Message_002'),health(),now_epoch=NOW)
        self.assertEqual(r.status,'DUPLICATE');self.assertEqual(l.claims,1)
    def test_concurrent_same_id(self):
        l=ledger();q=delivery();h=health()
        with ThreadPoolExecutor(max_workers=16) as pool:
            result=list(pool.map(lambda _:l.claim(q,h,now_epoch=NOW).status,range(64)))
        self.assertEqual(result.count('CLAIMED'),1);self.assertEqual(result.count('DUPLICATE'),63)
        self.assertEqual(l.claims,1);self.assertTrue(l.verify_audit())
    def test_concurrent_distinct_quota(self):
        l=ledger(max_messages=3,max_effects=3);h=health()
        def run(i):
            try:
                q=delivery(effect_ref=f'Effect_{i:03}',message_ref=f'Message_{i:03}',idempotency_ref=f'Idempotency_{i:03}')
                l.claim(q,h,now_epoch=NOW);return True
            except RecoveryDenied:return False
        with ThreadPoolExecutor(max_workers=16) as pool:result=list(pool.map(run,range(30)))
        self.assertEqual(sum(result),3)
    def test_claim_settle(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW)
        self.assertEqual(l.settle(q,original_effect_receipt_sha256='f'*64).status,'SETTLED')
    def test_unknown_hold(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW)
        self.assertEqual(l.unknown(q).status,'UNKNOWN_QUARANTINED')
        self.assertEqual(l.claim(q,health(),now_epoch=NOW).status,'UNKNOWN_QUARANTINED')
        with self.assertRaises(RecoveryDenied):l.settle(q,original_effect_receipt_sha256=SHA)
    def test_cancel_no_new_claim(self):
        l=ledger();l.cancel()
        with self.assertRaises(RecoveryDenied):l.claim(delivery(),health(),now_epoch=NOW)
    def test_cancel_settlement_existing(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW);l.cancel()
        self.assertEqual(l.settle(q,original_effect_receipt_sha256=SHA).status,'SETTLED')
    def test_idempotent_cancel(self):
        l=ledger();l.cancel();x=len(l.audit);l.cancel();self.assertEqual(len(l.audit),x)
    def test_audit_chain(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW);self.assertTrue(l.verify_audit())
        self.assertEqual(l.audit[0].previous_sha256,'0'*64)
    def test_no_secrets(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        s=str(l.audit)
        for word in ('bearer','secret','token_value','payload_content','principal_ref'):
            self.assertNotIn(word,s)
    def test_no_network_handler(self):self.assertEqual(lambda_handler({},None)['statusCode'],403)
    def test_no_extra_delivery_fields(self):
        with self.assertRaises(ValidationError):delivery(admin=True)
    def test_hidden_extra(self):
        q=delivery().model_copy(update={'admin':True})
        with self.assertRaises(RecoveryDenied):ledger().claim(q,health(),now_epoch=NOW)
    def test_hidden_health_extra(self):
        h=health().model_copy(update={'override_policy':True})
        with self.assertRaises(RecoveryDenied):ledger().claim(delivery(),h,now_epoch=NOW)
    def test_invalid_signature_shaped_receipt(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):l.settle(q,original_effect_receipt_sha256='not-a-digest')
    def test_settle_without_claim(self):
        with self.assertRaises(RecoveryDenied):ledger().settle(delivery(),original_effect_receipt_sha256=SHA)
    def test_forged_receipt(self):
        with self.assertRaises(ValidationError):RecoveryReceipt(**dict(ledger().claim(delivery(),health(),now_epoch=NOW).model_dump(),external_effect_dispatched=True))
    def test_forged_audit(self):
        with self.assertRaises(ValidationError):RecoveryAudit(seq=1,event='CLAIM',effect_sha256=SHA,trace_sha256=SHA,previous_sha256=SHA,record_sha256=SHA,raw_prompt='secret')
    def test_ledger_policy_invalid(self):
        with self.assertRaises(RecoveryDenied):InMemoryRecoveryLedger(policy().model_copy(update={'superuser':True}),now_epoch=NOW)
    def test_replay_increasing_attempt(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        self.assertEqual(l.claim(delivery(attempt=3,message_ref='Message_003'),health(),now_epoch=NOW).status,'DUPLICATE')
    def test_replay_lower_attempt_denied(self):
        l=ledger();l.claim(delivery(attempt=2),health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):l.claim(delivery(attempt=1),health(),now_epoch=NOW)
    def test_same_message_changed_effect_denied(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):l.claim(delivery(effect_ref='Effect_002',idempotency_ref='Idempotency_002'),health(),now_epoch=NOW)
    def test_effect_reused_under_new_id_denied(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):l.claim(delivery(message_ref='Message_002',idempotency_ref='Idempotency_002'),health(),now_epoch=NOW)
    def test_unknown_then_unknown(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW);l.unknown(q)
        self.assertEqual(l.unknown(q).status,'UNKNOWN_QUARANTINED')
    def test_settled_then_unknown_denied(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW);l.settle(q,original_effect_receipt_sha256=SHA)
        with self.assertRaises(RecoveryDenied):l.unknown(q)
    def test_replay_after_settle(self):
        l=ledger();q=delivery();l.claim(q,health(),now_epoch=NOW);l.settle(q,original_effect_receipt_sha256=SHA)
        self.assertEqual(l.claim(q,health(),now_epoch=NOW).status,'SETTLED')
    def test_cross_run_not_shared(self):
        x=ledger();y=ledger();x.claim(delivery(),health(),now_epoch=NOW);y.claim(delivery(),health(),now_epoch=NOW)
        self.assertEqual(x.claims+y.claims,2) # illustration of lack of durable global coordination
    def test_no_live_flags(self):
        r=ledger().claim(delivery(),health(),now_epoch=NOW)
        self.assertFalse(r.durable_claim_verified);self.assertFalse(r.cross_worker_sqs_verified)

# Create separate named unittest methods for a complete negative fault matrix.
for name, overrides in [
 ('provider_down',{'fault':'PROVIDER_DOWN'}),('mcp_down',{'fault':'MCP_DOWN'}),
 ('cedar_down',{'fault':'CEDAR_DOWN'}),('broker_down',{'fault':'BROKER_DOWN'}),
 ('timeout',{'fault':'TIMEOUT'}),('partition',{'fault':'NETWORK_PARTITION'}),
 ('revoked_principal',{'principal_current':False}),('consent_revoked',{'consent_current':False}),
 ('cedar_log_only',{'cedar_enforce':False}),('cedar_deny',{'cedar_permit':False}),
 ('broker_unhealthy',{'broker_healthy':False}),('audit_unhealthy',{'audit_healthy':False}),
 ('egress_revoked',{'egress_allowed':False}),('health_cancel',{'cancelled':True}),
 ('stale_policy',{'policy_revision':4}),('stale_health',{'observed_epoch':NOW-1})]:
    def make_failure(changes):
        def check(self):
            with self.assertRaises(RecoveryDenied):ledger().claim(delivery(),health(**changes),now_epoch=NOW)
        return check
    setattr(ResilienceTests,'test_health_'+name,make_failure(overrides))

for name,changes in [
 ('revoked',{'revoked':True}),('cancelled',{'cancelled':True}),
 ('identity',{'identity_current':False}),('consent',{'consent_current':False}),
 ('cedar_enforce',{'cedar_enforce':False}),('cedar_permit',{'cedar_permit':False}),
 ('broker',{'broker_user_bound':False}),('write',{'read_only':False}),
 ('egress',{'egress_allowed':False}),('audit',{'audit_healthy':False})]:
    def make_policy(changes):
        def check(self):
            with self.assertRaises(RecoveryDenied):ledger(**changes)
        return check
    setattr(ResilienceTests,'test_policy_'+name,make_policy(changes))

for name,changes in [
 ('operation',{'operation_ref':'OtherOperation'}),('run',{'run_ref':'OtherRun'}),
 ('trace',{'trace_sha256':'c'*64}),('target',{'target_ref':'DirectGithubMCP'}),
 ('payload',{'payload_sha256':'d'*64}),('action',{'action':'ANALYZE'}),
 ('task',{'task_ref':'DifferentTask'}),('effect',{'effect_ref':'DifferentEffect'})]:
    def make_replay(changes):
        def check(self):
            l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
            with self.assertRaises(RecoveryDenied):l.claim(delivery(**changes),health(),now_epoch=NOW)
        return check
    setattr(ResilienceTests,'test_replay_'+name,make_replay(changes))

if __name__=='__main__':unittest.main()

class RedriveMessageIdentityTests(unittest.TestCase):
    def test_redriven_message_id_cannot_be_rebound(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        l.claim(delivery(attempt=2,message_ref='Message_Redrive'),health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):
            l.claim(delivery(attempt=1,message_ref='Message_Redrive',effect_ref='OtherEffect',idempotency_ref='OtherIdempotency'),health(),now_epoch=NOW)
    def test_reused_message_ref_cannot_cross_effect(self):
        l=ledger();l.claim(delivery(),health(),now_epoch=NOW)
        with self.assertRaises(RecoveryDenied):
            l.claim(delivery(attempt=1,message_ref='Message_096',effect_ref='OtherEffect',idempotency_ref='OtherIdempotency'),health(),now_epoch=NOW)
