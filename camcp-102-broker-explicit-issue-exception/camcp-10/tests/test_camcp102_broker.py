"""CAMCP-102 fail-closed local broker and in-process one-use approval tests."""
import unittest
import concurrent.futures
from pydantic import ValidationError
from src.final_github_demo import Source, Denied
from src.issue_policy_broker import BrokerRequest, BrokerBoundary, LocalBrokerLedger
from tests.test_camcp101_oauth import NOW, H, K, provider, catalog, guard, approval


def req(**kwargs):
    d=dict(operation_ref='op_demo',invocation_ref='inv_01',message_ref='message_01',
           idempotency_ref='idem_01',repo_ref='org/demo',target_ref='github/official',
           action='create_issue',arguments_sha256=H)
    d.update(kwargs)
    return BrokerRequest(**d)

def boundary(**kwargs):
    d=dict(operation_ref='op_demo',invocation_ref='inv_01',repo_ref='org/demo',
        target_ref='github/official',tenant_ref='tenant_01',subject_ref='employee_01',
        github_user_ref='github/alice',outbound_audience_ref='github/api',
        effective_scope_ref='issues:write',expected_approval_sha256=K,
        policy_revision='policy_01',catalog_revision='catalog_01',
        catalog_sha256=catalog().pinned_catalog_sha256,
        exact_create_issue_provider_tool_ref='official_create_issue',
        current_original_consent=True,user_approval_signature_verified=True,
        security_approval_signature_verified=True,employee_active=True,revoked=False,
        cedar_enforce=True,cedar_permit=True,original_specialists_readonly=True,
        direct_mcp_bypass_blocked=True,current_egress_permit=True,broker_healthy=True,
        authenticated_provider_catalog=True,observed_epoch=NOW-2,expires_epoch=NOW+40)
    d.update(kwargs)
    return BrokerBoundary(**d)

def make(ledger=None,r=None,p=None,c=None,g=None,a='DEFAULT',b=None,now=NOW):
    if ledger is None:ledger=LocalBrokerLedger()
    if a=='DEFAULT':a=approval()
    return ledger.review(r if r is not None else req(),Source(lambda:p or provider()),
        Source(lambda:c or catalog()),Source(lambda:g or guard()),
        Source(lambda:a),Source(lambda:b or boundary()),now)

class BrokerTest(unittest.TestCase):
    def test_approved_issue_is_local_reservation_only(self):
        x=make();self.assertEqual(x.status,'LOCAL_RESERVED_NO_DISPATCH')
        self.assertEqual(x.original_scope,'SEPARATELY_APPROVED_CREATE_ISSUE')
        for name in ('effect_attempted','approval_consumed_at_provider','credential_leased',
                     'tool_dispatched','issue_created','durable_claim_verified',
                     'cross_worker_exclusion_verified','genuine_signatures_verified',
                     'live_cedar_verified','production_certified'):
            self.assertFalse(getattr(x,name),name)
    def test_read_only_is_not_a_claim(self):
        l=LocalBrokerLedger();x=make(l,r=req(action='repo_file_read'),a=None)
        self.assertEqual(x.status,'READ_REVIEW_ONLY');self.assertEqual(l.counts()['claims'],0)
    def test_all_three_read_tools(self):
        for action in ('repo_file_read','repo_metadata_read','repo_tree_read'):
            with self.subTest(action=action):
                self.assertEqual(make(r=req(action=action),a=None).status,'READ_REVIEW_ONLY')
    def test_write_requires_approval(self):
        with self.assertRaises(Denied):make(a=None)
    def test_non_issue_writes_denied(self):
        for action in ('create_pull_request','delete_issue','merge_pull_request','admin_repo'):
            with self.subTest(action=action),self.assertRaises(Denied):make(r=req(action=action))
    def test_missing_separate_approval_signatures(self):
        for field in ('user_approval_signature_verified','security_approval_signature_verified'):
            with self.subTest(field=field),self.assertRaises(Denied):make(b=boundary(**{field:False}))
    def test_broker_flags_fail_closed(self):
        for field in ('current_original_consent','employee_active','cedar_enforce','cedar_permit',
                      'original_specialists_readonly','direct_mcp_bypass_blocked','current_egress_permit',
                      'broker_healthy','authenticated_provider_catalog'):
            with self.subTest(field=field),self.assertRaises(Denied):make(b=boundary(**{field:False}))
    def test_broker_revoked(self):
        with self.assertRaises(Denied):make(b=boundary(revoked=True))
    def test_broker_expiry(self):
        with self.assertRaises(Denied):make(b=boundary(expires_epoch=NOW))
    def test_broker_stale(self):
        with self.assertRaises(Denied):make(b=boundary(observed_epoch=NOW-61))
    def test_broker_future_timestamp(self):
        with self.assertRaises(Denied):make(b=boundary(observed_epoch=NOW+1))
    def test_broker_scope_wrong(self):
        for field in ('operation_ref','invocation_ref','repo_ref','target_ref'):
            with self.subTest(field=field),self.assertRaises(Denied):make(b=boundary(**{field:'wrong_ref'}))
    def test_policy_drift(self):
        for field in ('tenant_ref','subject_ref','policy_revision','catalog_revision','catalog_sha256'):
            value=H if field=='catalog_sha256' else 'other_ref'
            with self.subTest(field=field),self.assertRaises(Denied):make(b=boundary(**{field:value}))
    def test_provider_identity_drift(self):
        for field in ('tenant_ref','subject_ref','expected_github_user_ref','outbound_audience_ref'):
            with self.subTest(field=field),self.assertRaises(Denied):make(p=provider(**{field:'wrong_ref'}))
    def test_approval_hash_not_protected(self):
        with self.assertRaises(Denied):make(b=boundary(expected_approval_sha256=H))
    def test_missing_write_scope(self):
        with self.assertRaises(Denied):make(b=boundary(effective_scope_ref='repo:read'))
    def test_provider_write_scope_missing(self):
        with self.assertRaises(Denied):make(p=provider(scopes=('repo:read',)))
    def test_catalog_write_tool_mismatch(self):
        with self.assertRaises(Denied):make(b=boundary(exact_create_issue_provider_tool_ref='other_tool'))
    def test_request_scope_substitutions(self):
        for field in ('operation_ref','invocation_ref','repo_ref','target_ref'):
            with self.subTest(field=field),self.assertRaises(Denied):make(r=req(**{field:'other_ref'}))
    def test_request_arguments_tampered(self):
        with self.assertRaises(Denied):make(r=req(arguments_sha256=K))
    def test_approval_expired(self):
        with self.assertRaises(Denied):make(a=approval(expires_epoch=NOW))
    def test_approval_not_single_use(self):
        with self.assertRaises(Denied):make(a=approval(one_use_only=False))
    def test_approval_missing_security(self):
        with self.assertRaises(Denied):make(a=approval(independently_approved_by_security=False))
    def test_approval_missing_user(self):
        with self.assertRaises(Denied):make(a=approval(explicitly_approved_by_user=False))
    def test_approval_not_durable_claim(self):
        with self.assertRaises(Denied):make(a=approval(durable_atomic_claim_required=False))
    def test_duplicate_exact_message_no_second_claim(self):
        l=LocalBrokerLedger();first=make(l);second=make(l)
        self.assertEqual(second.status,'DUPLICATE_NO_DISPATCH')
        self.assertEqual(first.claim_sha256,second.claim_sha256)
        self.assertEqual(l.counts(),{'claims':1,'approvals':1,'messages':1})
    def test_same_approval_other_idempotency_forbidden(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,r=req(idempotency_ref='idem_02',message_ref='message_02'))
    def test_same_idempotency_different_message_forbidden(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,r=req(message_ref='message_02'))
    def test_same_idempotency_different_args_forbidden(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,r=req(arguments_sha256=K))
    def test_same_idempotency_different_approval_forbidden(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,a=approval(approval_sha256=H),b=boundary(expected_approval_sha256=H))
    def test_same_idempotency_changed_policy_rejected(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,g=guard(policy_revision='policy_02'),
                                           b=boundary(policy_revision='policy_02'),
                                           a=approval(policy_revision='policy_02'))
    def test_unknown_state_quarantined_not_retried(self):
        l=LocalBrokerLedger();make(l);l.quarantine('idem_01')
        r=make(l);self.assertEqual(r.status,'UNKNOWN_QUARANTINED');self.assertFalse(r.tool_dispatched)
    def test_unknown_never_reuses_approval(self):
        l=LocalBrokerLedger();make(l);l.quarantine('idem_01')
        with self.assertRaises(Denied):make(l,r=req(idempotency_ref='idem_02',message_ref='message_02'))
    def test_unknown_claim_cannot_be_manufactured(self):
        with self.assertRaises(Denied):LocalBrokerLedger().quarantine('idem_00')
    def test_message_reuse_different_effect_denied(self):
        l=LocalBrokerLedger();make(l)
        with self.assertRaises(Denied):make(l,r=req(idempotency_ref='idem_02'))
    def test_local_budget(self):
        l=LocalBrokerLedger(max_claims=1);make(l)
        with self.assertRaises(Denied):make(l,r=req(idempotency_ref='idem_02',message_ref='message_02'),
                                        a=approval(approval_sha256=H),b=boundary(expected_approval_sha256=H))
    def test_parallel_identical_delivery(self):
        l=LocalBrokerLedger()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            result=list(pool.map(lambda _:make(l).status,range(64)))
        self.assertEqual(result.count('LOCAL_RESERVED_NO_DISPATCH'),1)
        self.assertEqual(result.count('DUPLICATE_NO_DISPATCH'),63)
        self.assertEqual(l.counts()['claims'],1)
    def test_parallel_competing_claims_bounded(self):
        l=LocalBrokerLedger(max_claims=2)
        def job(i):
            v=str(i+100)
            ah=format(i+1,'064x')
            try:
                return make(l,r=req(invocation_ref='inv_01',message_ref='message_'+v,idempotency_ref='idem_'+v),
                    a=approval(approval_sha256=ah),b=boundary(expected_approval_sha256=ah)).status
            except Denied:return 'DENIED'
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            results=list(pool.map(job,range(20)))
        self.assertEqual(results.count('LOCAL_RESERVED_NO_DISPATCH'),2)
        self.assertEqual(l.counts()['claims'],2)
    def test_separate_ledgers_not_globally_atomic(self):
        self.assertEqual(make(LocalBrokerLedger()).status,'LOCAL_RESERVED_NO_DISPATCH')
        self.assertEqual(make(LocalBrokerLedger()).status,'LOCAL_RESERVED_NO_DISPATCH')
    def test_token_passthrough_denied(self):
        with self.assertRaises(Denied):make(p=provider(grant_type='token_passthrough'))
    def test_app_only_grant_denied(self):
        with self.assertRaises(Denied):make(p=provider(grant_type='client_credentials'))
    def test_catalog_hash_tamper(self):
        with self.assertRaises(Denied):make(g=guard(catalog_sha256=H))
    def test_model_copy_injected_request_field(self):
        forged=req().model_copy(update={'admin_access':True})
        with self.assertRaises(Denied):make(r=forged)
    def test_model_copy_injected_policy_field(self):
        forged=boundary().model_copy(update={'superuser':True})
        with self.assertRaises(Denied):make(b=forged)
    def test_model_copy_nested_tool_forgery(self):
        c=catalog();t=list(c.available_tools)
        t[3]=t[3].model_copy(update={'allow_admin':True})
        forged=c.model_copy(update={'available_tools':tuple(t)})
        with self.assertRaises(Denied):make(c=forged)
    def test_model_copy_protected_approval_forgery(self):
        forged=approval().model_copy(update={'approval_override':True})
        with self.assertRaises(Denied):make(a=forged)
    def test_source_changes_during_reread(self):
        l=LocalBrokerLedger();count=[0]
        def next_b():
            count[0]+=1
            return boundary() if count[0]==1 else boundary(cedar_permit=False)
        with self.assertRaises(Denied):l.review(req(),Source(provider),Source(catalog),Source(guard),Source(approval),Source(next_b),NOW)
        self.assertEqual(l.counts()['claims'],0)
    def test_bad_ref_traversal(self):
        with self.assertRaises(ValidationError):req(repo_ref='org/../admin')
    def test_no_transport_lambda(self):
        from src.issue_policy_broker import lambda_handler
        with self.assertRaises(Denied):lambda_handler({},None)
    def test_invalid_clock(self):
        with self.assertRaises(Denied):make(now=True)
    def test_invalid_limit(self):
        for val in (0,-1,1001,False):
            with self.subTest(val=val),self.assertRaises(ValueError):LocalBrokerLedger(val)

if __name__=='__main__':unittest.main()
