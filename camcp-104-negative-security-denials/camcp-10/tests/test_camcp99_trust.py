import unittest
from pydantic import ValidationError
from src.final_github_demo import Source,Denied
from src.final_demo_trust import *

NOW=1900000000
DIG='a'*64
DIG2='b'*64

def call(**updates):
    d=dict(operation_ref='op_demo',task_ref='task_01',invocation_ref='inv_01',repo_ref='org/demo',target_ref='github/official',tool_name='repo_file_read',arguments_sha256=DIG,path_ref='infra/test.tf')
    d.update(updates);return ProposedCall(**d)

def envelope(**updates):
    b=dict(principal=PrincipalTrust(tenant_ref='tenant_01',subject_ref='employee_01',client_ref='client_01',gateway_audience_ref='api/agentii',issuer_ref='https://issuer.local/tenant_01',token_id_sha256=DIG,signature_verified=True,issuer_verified=True,audience_verified=True,token_fresh=True,tenant_subject_bound=True,employee_active=True,observed_epoch=NOW-5,expires_epoch=NOW+60),gateway=GatewayTrust(gateway_ref='gateway_01',inbound_audience_ref='api/agentii',target_ref='github/official',inbound_auth_enforced=True,route_registered=True,direct_gateway_bypass_blocked=True,observed_epoch=NOW-5),policy=PolicyTrust(operation_ref='op_demo',tenant_ref='tenant_01',subject_ref='employee_01',policy_revision='revision_01',consent_ref='consent_01',consent_current=True,cedar_enforce=True,cedar_permit=True,broker_bound_to_user=True,original_specialists_readonly=True,egress_policy_current=True,revoked=False,observed_epoch=NOW-5),oauth=GitHubOAuthTrust(tenant_ref='tenant_01',subject_ref='employee_01',github_user_ref='github_user_01',client_ref='client_01',target_ref='github/official',outbound_audience_ref='api/github-mcp',user_consent_current=True,delegated_user_token=True,broker_exchanged_for_target=True,token_audience_verified=True,token_fresh=True,token_revoked=False,token_id_sha256=DIG2,observed_epoch=NOW-5),target=MCPTrust(target_ref='github/official',catalog_revision='catalog_01',repo_ref='org/demo',readonly_endpoint=True,official_github_mcp=True,catalog_authenticated=True,enterprise_direct_bypass_blocked=True,observed_epoch=NOW-5))
    b.update(updates);return TrustEnvelope(**b)

def approval(**updates):
    d=dict(tenant_ref='tenant_01',subject_ref='employee_01',operation_ref='op_demo',invocation_ref='inv_01',repo_ref='org/demo',target_ref='github/official',policy_revision='revision_01',arguments_sha256=DIG,approval_digest=DIG,consent_evidence_sha256=DIG2,explicitly_approved_by_original_user=True,independently_approved_by_security=True,one_use_only=True,observed_epoch=NOW-5,expires_epoch=NOW+30)
    d.update(updates);return IssueCreationApproval(**d)

def run(c=None,e=None,a=None,now=NOW):
    return review_trust(c if c is not None else call(),Source(lambda:e if e is not None else envelope()),Source(lambda:a),now)

class TrustTests(unittest.TestCase):
    def test_approved_read_review_only(self):
        r=run();self.assertEqual(r.preview_action,'READ_ONLY');self.assertFalse(r.execution_permitted)
        self.assertFalse(r.mcp_dispatched);self.assertFalse(r.github_issue_created)
    def test_narrow_write_rehearsal(self):
        r=run(call(tool_name='create_issue'),a=approval());self.assertEqual(r.preview_action,'NARROW_ISSUE_CREATE')
        self.assertTrue(r.approval_required);self.assertFalse(r.approval_consumed)
    def test_all_read_tools(self):
        for t in READ_TOOLS:
            with self.subTest(t=t):self.assertEqual(run(call(tool_name=t)).preview_action,'READ_ONLY')
    def test_unapproved_writes(self):
        for t in ('create_pull_request','delete_issue','merge_pull_request'):
            with self.subTest(t=t),self.assertRaises(Denied):run(call(tool_name=t),a=approval())
    def test_missing_write_approval(self):
        with self.assertRaises(Denied):run(call(tool_name='create_issue'))
    def test_identity_flags(self):
        flags=('signature_verified','issuer_verified','audience_verified','token_fresh','tenant_subject_bound','employee_active')
        for f in flags:
            with self.subTest(f=f),self.assertRaises(Denied):run(e=envelope(principal=envelope().principal.model_copy(update={f:False})))
    def test_gateway_flags(self):
        for f in ('inbound_auth_enforced','route_registered','direct_gateway_bypass_blocked'):
            with self.subTest(f=f),self.assertRaises(Denied):run(e=envelope(gateway=envelope().gateway.model_copy(update={f:False})))
    def test_policy_flags(self):
        for f in ('consent_current','cedar_enforce','cedar_permit','broker_bound_to_user','original_specialists_readonly','egress_policy_current'):
            with self.subTest(f=f),self.assertRaises(Denied):run(e=envelope(policy=envelope().policy.model_copy(update={f:False})))
    def test_user_revoked(self):
        with self.assertRaises(Denied):run(e=envelope(policy=envelope().policy.model_copy(update={'revoked':True})))
    def test_oauth_flags(self):
        for f in ('user_consent_current','delegated_user_token','broker_exchanged_for_target','token_audience_verified','token_fresh'):
            with self.subTest(f=f),self.assertRaises(Denied):run(e=envelope(oauth=envelope().oauth.model_copy(update={f:False})))
    def test_oauth_revoked(self):
        with self.assertRaises(Denied):run(e=envelope(oauth=envelope().oauth.model_copy(update={'token_revoked':True})))
    def test_target_flags(self):
        for f in ('readonly_endpoint','official_github_mcp','catalog_authenticated','enterprise_direct_bypass_blocked'):
            with self.subTest(f=f),self.assertRaises(Denied):run(e=envelope(target=envelope().target.model_copy(update={f:False})))
    def test_wrong_repo_target_operation(self):
        for f,v in [('repo_ref','other/repo'),('target_ref','other/target'),('operation_ref','other_op')]:
            with self.subTest(field=f),self.assertRaises(Denied):run(call(**{f:v}))
    def test_wrong_tenant_principal(self):
        for part,field in [('oauth','subject_ref'),('policy','tenant_ref')]:
            env=envelope();v=getattr(env,part).model_copy(update={field:'other_01'})
            with self.subTest(part=part),self.assertRaises((Denied,ValidationError)):
                run(e=env.model_copy(update={part:v}))
    def test_same_token_id_refused(self):
        with self.assertRaises(ValidationError):envelope(oauth=envelope().oauth.model_copy(update={'token_id_sha256':DIG}))
    def test_same_audience_refused(self):
        with self.assertRaises(ValidationError):envelope(oauth=envelope().oauth.model_copy(update={'outbound_audience_ref':'api/agentii'}))
    def test_wrong_gateway_audience(self):
        with self.assertRaises(ValidationError):envelope(gateway=envelope().gateway.model_copy(update={'inbound_audience_ref':'other_aud'}))
    def test_wrong_gateway_target(self):
        with self.assertRaises(ValidationError):envelope(gateway=envelope().gateway.model_copy(update={'target_ref':'other_target'}))
    def test_wrong_oauth_client(self):
        with self.assertRaises(ValidationError):envelope(oauth=envelope().oauth.model_copy(update={'client_ref':'other_app'}))
    def test_write_approval_binding(self):
        cases=dict(tenant_ref='other_tenant',subject_ref='other_user',operation_ref='other_op',invocation_ref='other_inv',repo_ref='other/repo',target_ref='other/target',policy_revision='rev_other',arguments_sha256=DIG2)
        for field,val in cases.items():
            with self.subTest(field=field),self.assertRaises(Denied):run(call(tool_name='create_issue'),a=approval(**{field:val}))
    def test_write_approval_flags(self):
        for f in ('explicitly_approved_by_original_user','independently_approved_by_security','one_use_only'):
            with self.subTest(field=f),self.assertRaises(Denied):run(call(tool_name='create_issue'),a=approval(**{f:False}))
    def test_expired_approval(self):
        with self.assertRaises(Denied):run(call(tool_name='create_issue'),a=approval(expires_epoch=NOW))
    def test_expired_token(self):
        with self.assertRaises(Denied):run(e=envelope(principal=envelope().principal.model_copy(update={'expires_epoch':NOW})))
    def test_stale_protected_sections(self):
        for part in ('principal','gateway','policy','oauth','target'):
            env=envelope();v=getattr(env,part).model_copy(update={'observed_epoch':NOW-121})
            with self.subTest(part=part),self.assertRaises(Denied):run(e=env.model_copy(update={part:v}))
    def test_future_protected_sections(self):
        for part in ('principal','gateway','policy','oauth','target'):
            env=envelope();v=getattr(env,part).model_copy(update={'observed_epoch':NOW+1})
            with self.subTest(part=part),self.assertRaises(Denied):run(e=env.model_copy(update={part:v}))
    def test_invalid_time(self):
        for v in (True,-1,0,'1900000000'):
            with self.subTest(v=v),self.assertRaises(Denied):run(now=v)
    def test_forged_extra_fields(self):
        with self.assertRaises(Denied):run(c=call().model_copy(update={'admin':True}))
        for part in ('principal','gateway','policy','oauth','target'):
            env=envelope();v=getattr(env,part).model_copy(update={'override':True})
            with self.subTest(part=part),self.assertRaises(Denied):run(e=env.model_copy(update={part:v}))
        with self.assertRaises(Denied):run(c=call(tool_name='create_issue'),a=approval().model_copy(update={'superuser':True}))
    def test_source_drift(self):
        sources=iter([envelope(),envelope(policy=envelope().policy.model_copy(update={'cedar_permit':False}))])
        with self.assertRaises(Denied):review_trust(call(),Source(lambda:next(sources)),Source(lambda:None),NOW)
    def test_approval_drift(self):
        sources=iter([approval(),approval(approval_digest=DIG2)])
        with self.assertRaises(Denied):review_trust(call(tool_name='create_issue'),Source(lambda:envelope()),Source(lambda:next(sources)),NOW)
    def test_source_unavailable(self):
        with self.assertRaises((Denied,Exception)):review_trust(call(),Source(lambda:None),Source(lambda:None),NOW)
    def test_invalid_paths(self):
        for p in ('../../secret','/etc/passwd','org//file','org\\evil','ab'):
            with self.subTest(path=p),self.assertRaises(ValidationError):call(path_ref=p)
    def test_extra_scope_forgery(self):
        with self.assertRaises(ValidationError):ProposedCall(**dict(call().model_dump(),cedar_permit=True))
    def test_approval_digests(self):
        for field in ('arguments_sha256','approval_digest','consent_evidence_sha256'):
            with self.subTest(field=field),self.assertRaises(ValidationError):approval(**{field:'bad'})
    def test_read_catalog_mutation(self):
        with self.assertRaises(ValidationError):MCPTrust(**dict(envelope().target.model_dump(),approved_read_tools=('write_repository',)))
    def test_receipt_no_execution(self):
        for c,a in ((call(),None),(call(tool_name='create_issue'),approval())):
            with self.subTest(action=c.tool_name):
                r=run(c,a=a)
                self.assertFalse(any((r.mcp_dispatched,r.github_issue_created,r.execution_permitted,r.production_certified,r.approval_consumed,r.live_oauth_exchanged,r.live_entra_verified)))
    def test_no_live_handler(self):
        self.assertEqual(lambda_handler({},None)['decision'],'DENIED')
    def test_bounded_receipt_digest(self):
        r=run();self.assertEqual(len(r.request_sha256),64);self.assertEqual(len(r.protected_snapshot_sha256),64)
    def test_invalid_tool(self):
        with self.assertRaises(ValidationError):call(tool_name='delete_repository')
    def test_policy_rev_change(self):
        with self.assertRaises(Denied):run(call(tool_name='create_issue'),e=envelope(policy=envelope().policy.model_copy(update={'policy_revision':'changed_rev'})),a=approval())

if __name__=='__main__': unittest.main()
