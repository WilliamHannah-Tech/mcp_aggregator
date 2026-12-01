import unittest
from pydantic import ValidationError
from src.final_github_demo import Source,Denied
from src.github_oauth_target import *

NOW=1900000000
H='a'*64
J='b'*64
K='c'*64

def intent(**change):
    v=dict(operation_ref='op_demo',invocation_ref='inv_01',repo_ref='org/demo',target_ref='github/official',logical_tool='repo_file_read',arguments_sha256=H)
    v.update(change);return OutboundIntent(**v)

def provider(**change):
    v=dict(operation_ref='op_demo',target_ref='github/official',provider_ref='oauth/provider',gateway_ref='gateway/demo',aws_account_ref='aws_account',region_ref='us-east-1',expected_github_user_ref='github/alice',tenant_ref='tenant_01',subject_ref='employee_01',client_ref='client_01',outbound_audience_ref='github/api',inbound_audience_ref='agentii/api',grant_type='authorization_code',user_delegated=True,inbound_signature_verified=True,github_oauth_consent_current=True,broker_binds_original_employee=True,outbound_resource_audience_verified=True,token_revoked=False,token_fresh=True,token_sha256=J,inbound_token_sha256=H,scopes=('repo:read','issues:write'),provider_registered=True,provider_healthy=True,outbound_mcp_target_registered=True,no_client_secret_logging=True,observed_epoch=NOW-3,expires_epoch=NOW+60)
    v.update(change);return OAuthProvider(**v)

def catalog(**change):
    tools=tuple(ToolEntry(logical_name=n,provider_tool_name='official_'+n,schema_sha256=H,description_sha256=J,read_only=n!='create_issue') for n in ALL)
    v=dict(target_ref='github/official',repo_ref='org/demo',official_github_mcp=True,authenticated_remote_sync=True,catalog_revision='catalog_01',pinned_catalog_sha256=tools_sha256(tools),target_endpoint_sha256=J,endpoint_allowlisted=True,redirects_forbidden=True,enterprise_direct_bypass_blocked=True,available_tools=tools,observed_epoch=NOW-3)
    v.update(change);return ToolCatalog(**v)

def guard(**change):
    v=dict(operation_ref='op_demo',repo_ref='org/demo',target_ref='github/official',tenant_ref='tenant_01',subject_ref='employee_01',gateway_ref='gateway/demo',policy_revision='policy_01',catalog_revision='catalog_01',catalog_sha256=catalog().pinned_catalog_sha256,consent_current=True,employee_active=True,cedar_enforce=True,cedar_permit=True,broker_bound_to_user=True,egress_policy_current=True,direct_bypass_blocked=True,older_specialists_readonly=True,revoked=False,observed_epoch=NOW-3)
    v.update(change);return CentralGuard(**v)

def approval(**change):
    v=dict(operation_ref='op_demo',invocation_ref='inv_01',repo_ref='org/demo',target_ref='github/official',tenant_ref='tenant_01',subject_ref='employee_01',arguments_sha256=H,policy_revision='policy_01',explicitly_approved_by_user=True,independently_approved_by_security=True,one_use_only=True,durable_atomic_claim_required=True,approval_sha256=K,expires_epoch=NOW+30)
    v.update(change);return WriteApproval(**v)

def run(i=None,p=None,c=None,g=None,a=None,now=NOW):
    return review_oauth(i or intent(),Source(lambda:p or provider()),Source(lambda:c or catalog()),Source(lambda:g or guard()),Source(lambda:a),now)

class OAuthTests(unittest.TestCase):
    def test_read_review_never_dispatches(self):
        x=run();self.assertEqual(x.proposed_kind,'READ');self.assertFalse(x.execution_permitted);self.assertFalse(x.credential_leased);self.assertFalse(x.tool_dispatched)
    def test_read_tools(self):
        for t in READ:
            with self.subTest(t=t): self.assertEqual(run(i=intent(logical_tool=t)).proposed_kind,'READ')
    def test_write_approval_review_only(self):
        x=run(i=intent(logical_tool='create_issue'),a=approval());self.assertTrue(x.user_approval_required);self.assertFalse(x.issue_created)
    def test_no_write_without_approval(self):
        with self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'))
    def test_forbidden_operations(self):
        for n in ('create_pull_request','delete_issue','merge_pull_request'):
            with self.subTest(n=n),self.assertRaises(Denied):run(i=intent(logical_tool=n),a=approval())
    def test_app_and_passthrough_grants(self):
        for typ in ('client_credentials','token_passthrough'):
            with self.subTest(typ=typ),self.assertRaises(Denied):run(p=provider(grant_type=typ))
    def test_on_behalf_of_supported_rehearsal(self):
        self.assertEqual(run(p=provider(grant_type='token_exchange')).proposed_kind,'READ')
    def test_provider_bad_flags(self):
        flags=('user_delegated','inbound_signature_verified','github_oauth_consent_current','broker_binds_original_employee','outbound_resource_audience_verified','token_fresh','provider_registered','provider_healthy','outbound_mcp_target_registered','no_client_secret_logging')
        for key in flags:
            with self.subTest(key=key),self.assertRaises(Denied):run(p=provider(**{key:False}))
    def test_provider_revocation(self):
        with self.assertRaises(Denied):run(p=provider(token_revoked=True))
    def test_provider_expiry(self):
        with self.assertRaises(Denied):run(p=provider(expires_epoch=NOW))
    def test_future_provider(self):
        with self.assertRaises(Denied):run(p=provider(observed_epoch=NOW+1))
    def test_stale_provider(self):
        with self.assertRaises(Denied):run(p=provider(observed_epoch=NOW-121))
    def test_audience_passthrough(self):
        with self.assertRaises(Denied):run(p=provider(outbound_audience_ref='agentii/api'))
    def test_equal_token_digests(self):
        with self.assertRaises(Denied):run(p=provider(token_sha256=H))
    def test_provider_scope(self):
        for attr,value in [('operation_ref','other_op'),('target_ref','other_target'),('subject_ref','other_user'),('tenant_ref','other_tenant'),('gateway_ref','other_gateway')]:
            with self.subTest(attr=attr),self.assertRaises(Denied):run(p=provider(**{attr:value}))
    def test_read_scope_missing(self):
        with self.assertRaises(Denied):run(p=provider(scopes=('issues:write',)))
    def test_write_scope_missing(self):
        with self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'),p=provider(scopes=('repo:read',)),a=approval())
    def test_identity_alias(self):
        with self.assertRaises(Denied):run(p=provider(expected_github_user_ref='employee_01'))
    def test_guard_bad_flags(self):
        flags=('consent_current','employee_active','cedar_enforce','cedar_permit','broker_bound_to_user','egress_policy_current','direct_bypass_blocked','older_specialists_readonly')
        for key in flags:
            with self.subTest(key=key),self.assertRaises(Denied):run(g=guard(**{key:False}))
    def test_guard_revoked(self):
        with self.assertRaises(Denied):run(g=guard(revoked=True))
    def test_guard_scope(self):
        for attr in ('operation_ref','repo_ref','target_ref','subject_ref','tenant_ref','gateway_ref'):
            with self.subTest(attr=attr),self.assertRaises(Denied):run(g=guard(**{attr:'other_ref'}))
    def test_catalog_bad_flags(self):
        flags=('official_github_mcp','authenticated_remote_sync','endpoint_allowlisted','redirects_forbidden','enterprise_direct_bypass_blocked')
        for key in flags:
            with self.subTest(key=key),self.assertRaises(Denied):run(c=catalog(**{key:False}))
    def test_catalog_scope(self):
        for field in ('repo_ref','target_ref'):
            with self.subTest(field=field),self.assertRaises(Denied):run(c=catalog(**{field:'other_ref'}))
    def test_changed_catalog_order(self):
        with self.assertRaises(ValidationError):catalog(available_tools=catalog().available_tools[::-1])
    def test_changed_catalog_tool_ro(self):
        with self.assertRaises(ValidationError):ToolEntry(logical_name='repo_file_read',provider_tool_name='foo_01',schema_sha256=H,description_sha256=J,read_only=False)
    def test_invalid_catalog_digests(self):
        with self.assertRaises(ValidationError):catalog(pinned_catalog_sha256='no')
    def test_duplicate_provider_tools(self):
        t=list(catalog().available_tools);t[1]=t[1].model_copy(update={'provider_tool_name':t[0].provider_tool_name})
        with self.assertRaises(ValidationError):catalog(available_tools=tuple(t))
    def test_request_substitution(self):
        for attr in ('operation_ref','repo_ref','target_ref'):
            with self.subTest(attr=attr),self.assertRaises(Denied):run(i=intent(**{attr:'other_ref'}))
    def test_request_traversal(self):
        with self.assertRaises(ValidationError):intent(repo_ref='org/../private')
    def test_invalid_arg_hash(self):
        with self.assertRaises(ValidationError):intent(arguments_sha256='not-a-digest')
    def test_write_approval_bools(self):
        for key in ('explicitly_approved_by_user','independently_approved_by_security','one_use_only','durable_atomic_claim_required'):
            with self.subTest(key=key),self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'),a=approval(**{key:False}))
    def test_write_approval_scope(self):
        for attr in ('operation_ref','invocation_ref','repo_ref','target_ref','tenant_ref','subject_ref','policy_revision','arguments_sha256'):
            with self.subTest(attr=attr),self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'),a=approval(**{attr:J if attr=='arguments_sha256' else 'different_ref'}))
    def test_write_approval_expiry(self):
        with self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'),a=approval(expires_epoch=NOW))
    def test_write_approval_not_required_for_read(self):
        self.assertEqual(run(a=approval()).proposed_kind,'READ')
    def test_write_approval_is_not_consumed(self):
        a=approval();x=run(i=intent(logical_tool='create_issue'),a=a);self.assertEqual(a,approval());self.assertFalse(x.execution_permitted)
    def test_extra_request_field(self):
        with self.assertRaises(ValidationError):OutboundIntent(**dict(intent().model_dump(),role='admin'))
    def test_hidden_request_model_copy(self):
        with self.assertRaises(Denied):run(i=intent().model_copy(update={'credential':'forged'}))
    def test_hidden_nested_tool_entry_model_copy(self):
        t=list(catalog().available_tools);t[0]=t[0].model_copy(update={'privileges':'admin'})
        with self.assertRaises(Denied):run(c=catalog().model_copy(update={'available_tools':tuple(t)}))
    def test_hidden_oauth_model_copy(self):
        with self.assertRaises(Denied):run(p=provider().model_copy(update={'scopes_override':'all'}))
    def test_hidden_approval_model_copy(self):
        with self.assertRaises(Denied):run(i=intent(logical_tool='create_issue'),a=approval().model_copy(update={'preused':False}))
    def test_provider_drift(self):
        versions=[provider(),provider(token_revoked=True)]
        def get():return versions.pop(0) if versions else provider(token_revoked=True)
        with self.assertRaises(Denied):review_oauth(intent(),Source(get),Source(lambda:catalog()),Source(lambda:guard()),Source(lambda:None),NOW)
    def test_catalog_drift(self):
        versions=[catalog(),catalog(catalog_revision='changed_rev')]
        def get():return versions.pop(0) if versions else catalog(catalog_revision='changed_rev')
        with self.assertRaises(Denied):review_oauth(intent(),Source(lambda:provider()),Source(get),Source(lambda:guard()),Source(lambda:None),NOW)
    def test_guard_drift(self):
        versions=[guard(),guard(cedar_permit=False)]
        def get():return versions.pop(0) if versions else guard(cedar_permit=False)
        with self.assertRaises(Denied):review_oauth(intent(),Source(lambda:provider()),Source(lambda:catalog()),Source(get),Source(lambda:None),NOW)
    def test_no_network_lambda(self):
        with self.assertRaises(Denied):lambda_handler({},None)
    def test_receipt_flags(self):
        x=run(i=intent(logical_tool='create_issue'),a=approval())
        for k in ('live_github_oauth_verified','real_github_identity_verified','authenticated_catalog_sync_verified','credential_leased','tool_dispatched','issue_created','execution_permitted','production_certified'):
            self.assertFalse(getattr(x,k))
    def test_catalog_tamper_hash(self):
        with self.assertRaises(Denied):run(c=catalog(catalog_revision='new_rev'))
    def test_write_no_human_approval_from_request(self):
        with self.assertRaises(ValidationError):OutboundIntent(**dict(intent().model_dump(),user_approved=True))

if __name__=='__main__':unittest.main()
