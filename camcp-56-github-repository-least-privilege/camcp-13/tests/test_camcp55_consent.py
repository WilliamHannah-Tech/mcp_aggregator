"""CAMCP-55 local negative tests, no token exchange or GitHub requests."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import TrustDenied
from src.mcp_trust.github_user_consent import (
    UserReadIntent,VerifiedEntraUser,GitHubConsentAssociation,CurrentGitHubTarget,plan_user_consent)
NOW=1900000100
TENANT='tenant_123'
SUBJECT='employee_A'
PROVIDER='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github123'
END='https://api.githubcopilot.com/mcp/readonly'

def principal(**kw):
    a=dict(tenant_id=TENANT,subject_id=SUBJECT,jwt_issuer=f'https://login.microsoftonline.com/{TENANT}/v2.0',
           jwt_subject=SUBJECT,authentication_method='VERIFIED_JWT',actor_current=True,emergency_revoked=False,
           entitlement_revision=1,verified_at_epoch=NOW,permitted_targets=('github_mcp',))
    a.update(kw);return VerifiedEntraUser(**a)
def target(**kw):
    a=dict(tenant_id=TENANT,target_id='github_mcp',registry_revision=3,endpoint=END,
           provider_arn=PROVIDER,workload_id='gateway_workload',approved_scopes=('read:user','user:email'),
           target_ready=True,catalog_current=True,approval_expires_epoch=NOW+900)
    a.update(kw);return CurrentGitHubTarget(**a)
def association(**kw):
    a=dict(tenant_id=TENANT,subject_id=SUBJECT,workload_id='gateway_workload',
           jwt_issuer=f'https://login.microsoftonline.com/{TENANT}/v2.0',jwt_subject=SUBJECT,
           provider_arn=PROVIDER,target_id='github_mcp',audience=END,registry_revision=3,
           approved_scopes=('read:user','user:email'),granted_scopes=('read:user',),consent_state='GRANTED',
           consent_grant_type='AUTHORIZATION_CODE',association_revision=1,
           consent_checked_at_epoch=NOW,expires_at_epoch=NOW+600)
    a.update(kw);return GitHubConsentAssociation(**a)
class Source:
    def __init__(self,p=None,t=None,a=None):self.p=p or principal();self.t=t or target();self.a=a or association();self.calls=[]
    def verified_user(self,*,execution_ref):self.calls.append('user');return self.p
    def approved_target(self,*,tenant_id,target_id):self.calls.append('target');return self.t
    def current_user_association(self,*,tenant_id,subject_id,target_id,workload_id):self.calls.append('association');return self.a

def intent(**kw):
    v=dict(target_id='github_mcp',operation_ref='operation_1234',requested_scopes=('read:user',))
    v.update(kw);return UserReadIntent(**v)
def call(source=None,**kw):return plan_user_consent(execution_ref='execution_1234',intent=intent(),source=source or Source(),now_epoch=NOW,**kw)

class ConsentTests(unittest.TestCase):
    def test_approved_metadata_only(self):
        x=call();self.assertEqual(x.decision,'REVIEW_ONLY');self.assertFalse(x.permitted_to_execute)
        self.assertFalse(x.broker_token_retrieved);self.assertFalse(x.user_oauth_consent_verified_live)
        self.assertFalse(x.actual_github_permission_verified)
    def test_source_order(self):
        s=Source();call(s);self.assertEqual(s.calls,['user','target','association'])
    def test_no_sensitive_data_in_plan(self):
        v=call().model_dump_json();
        for word in ('employee_A','tenant_123','token-vault','jwt_subject','github123','Bearer','secret'):
            self.assertNotIn(word,v)
    def deny(self,**kwargs):
        with self.assertRaises(TrustDenied):call(Source(**kwargs))
    def test_different_user(self):self.deny(a=association(subject_id='employee_B',jwt_subject='employee_B'))
    def test_different_tenant(self):self.deny(a=association().model_copy(update={'tenant_id':'tenant_999'}))
    def test_wrong_workload(self):self.deny(a=association(workload_id='wrong_workload'))
    def test_wrong_issuer(self):self.deny(a=association(jwt_issuer='https://login.microsoftonline.com/tenant_999/v2.0',tenant_id='tenant_999'))
    def test_wrong_jwt_subject(self):self.deny(a=association(jwt_subject='employee_B',subject_id='employee_B'))
    def test_wrong_provider(self):self.deny(a=association(provider_arn=PROVIDER+'bad'))
    def test_wrong_target(self):self.deny(a=association(target_id='other_mcp'))
    def test_wrong_registry_version(self):self.deny(a=association(registry_revision=2))
    def test_missing_consent(self):self.deny(a=association(consent_state='PENDING'))
    def test_revoked_consent(self):self.deny(a=association(consent_state='REVOKED'))
    def test_expired_consent_state(self):self.deny(a=association(consent_state='EXPIRED'))
    def test_unknown_consent(self):self.deny(a=association(consent_state='UNKNOWN'))
    def test_expired_association(self):self.deny(a=association(expires_at_epoch=NOW))
    def test_stale_association(self):self.deny(a=association(consent_checked_at_epoch=NOW-31))
    def test_future_association(self):self.deny(a=association(consent_checked_at_epoch=NOW+1))
    def test_revoked_entra(self):self.deny(p=principal(emergency_revoked=True))
    def test_unauthorized_entra(self):self.deny(p=principal(actor_current=False))
    def test_stale_entra(self):self.deny(p=principal(verified_at_epoch=NOW-31))
    def test_future_entra(self):self.deny(p=principal(verified_at_epoch=NOW+1))
    def test_entitlement_removed(self):self.deny(p=principal(permitted_targets=()))
    def test_target_unready(self):self.deny(t=target(target_ready=False))
    def test_catalog_stale(self):self.deny(t=target(catalog_current=False))
    def test_target_expired(self):self.deny(t=target(approval_expires_epoch=NOW))
    def test_target_other_tenant(self):self.deny(t=target(tenant_id='tenant_999'))
    def test_scope_escalation(self):
        with self.assertRaises(TrustDenied):plan_user_consent(execution_ref='execution_1234',intent=intent(requested_scopes=('repo',)),source=Source(),now_epoch=NOW)
    def test_granted_scope_missing(self):
        self.deny(a=association(granted_scopes=()))
    def test_no_service_grant(self):
        with self.assertRaises(ValidationError):association(consent_grant_type='CLIENT_CREDENTIALS')
    def test_client_credential_fields_rejected(self):
        with self.assertRaises(ValidationError):UserReadIntent(target_id='github_mcp',operation_ref='operation_1234',requested_scopes=('read:user',),principal_id='employee_B')
    def test_untrusted_user_id_auth_rejected(self):
        with self.assertRaises(ValidationError):principal(authentication_method='USER_ID_HEADER')
    def test_bad_identity_issuer(self):
        with self.assertRaises(ValidationError):principal(jwt_issuer='https://evil.example/v2.0')
    def test_request_replay_after_revoke(self):
        s=Source();self.assertEqual(call(s).decision,'REVIEW_ONLY');s.a=association(consent_state='REVOKED')
        with self.assertRaises(TrustDenied):call(s)
        self.assertEqual(s.calls.count('association'),2)
    def test_retry_after_entitlement_removed(self):
        s=Source();call(s);s.p=principal(actor_current=False)
        with self.assertRaises(TrustDenied):call(s)
    def test_outage_denied(self):
        class Failed(Source):
            def current_user_association(self,**kw):raise TimeoutError('broker unavailable')
        with self.assertRaises(TrustDenied):call(Failed())
    def test_copied_principal_forgery_denied(self):
        self.deny(p=principal().model_copy(update={'authentication_method':'USER_ID_HEADER'}))
    def test_copied_association_forgery_denied(self):
        self.deny(a=association().model_copy(update={'consent_state':'ASSUMED'}))
    def test_copied_target_forgery_denied(self):
        self.deny(t=target().model_copy(update={'endpoint':'https://evil.example'}))
    def test_consent_expiry_just_before(self):
        x=call(Source(a=association(expires_at_epoch=NOW+1)));self.assertEqual(x.decision,'REVIEW_ONLY')
    def test_invalid_now(self):
        with self.assertRaises(TrustDenied):plan_user_consent(execution_ref='execution_1234',intent=intent(),source=Source(),now_epoch=True)
    def test_invalid_freshness(self):
        with self.assertRaises(TrustDenied):call(freshness_seconds=100)
    def test_wrong_input_type(self):
        with self.assertRaises(TrustDenied):plan_user_consent(execution_ref='execution_1234',intent={'target_id':'github_mcp'},source=Source(),now_epoch=NOW)
    def test_target_provider_swap(self):self.deny(t=target(provider_arn=PROVIDER+'other'))
    def test_target_workload_swap(self):self.deny(t=target(workload_id='different_workload'))
    def test_modified_intent_copy(self):
        with self.assertRaises(TrustDenied):plan_user_consent(execution_ref='execution_1234',intent=intent().model_copy(update={'principal_id':'employee_B'}),source=Source(),now_epoch=NOW)

if __name__=='__main__':unittest.main()
