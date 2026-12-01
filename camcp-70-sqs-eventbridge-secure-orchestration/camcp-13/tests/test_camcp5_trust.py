"""CAMCP-5 contract-level trust tests; no AWS credentials used."""
import unittest
from pydantic import ValidationError
from src.mcp_trust.registry import (
    TargetRecord, TrustedActor, OutboundIntent, GrantMode, TrustState,
    TrustDenied, plan_outbound, DynamoTrustReader,
)
from src.mcp_trust.identity_plan import credential_provider_configuration

ARN='arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/github-demo'
BASE=dict(tenant_id='tenant_123',target_id='github_mcp',endpoint='https://mcp.example.com/mcp',
          grant=GrantMode.DELEGATED_OAUTH,state=TrustState.ACTIVE,revision=4,issuer_authority='security-team',
          credential_provider_arn=ARN,scopes=('repo:read','user:read'),approved_subjects=('subject_123',),
          approved_at_epoch=1000,expires_at_epoch=9000)
ACTOR=TrustedActor(tenant_id='tenant_123',subject_id='subject_123',user_currently_authorized=True,revoked=False)
INTENT=OutboundIntent(target_id='github_mcp',requested_scopes=('repo:read',),delegated=True)

class Reader:
    def __init__(self, record=None, error=None):self.record=record;self.error=error;self.calls=[]
    def fetch(self, **kw):
        self.calls.append(kw)
        if self.error: raise self.error
        return self.record

class DynamoTable:
    def __init__(self, item):self.item=item;self.called=None
    def get_item(self, **kw): self.called=kw;return {'Item':self.item}

def run(record=None, actor=ACTOR, intent=INTENT, reader=None, **kwargs):
    return plan_outbound(actor=actor,intent=intent,reader=reader or Reader(record or TargetRecord(**BASE)),
                         approved_hosts=kwargs.pop('hosts',frozenset({'mcp.example.com'})),
                         approved_authorities=kwargs.pop('authorities',frozenset({'security-team'})),
                         now_epoch=kwargs.pop('now',2000),**kwargs)

class TestRegistry(unittest.TestCase):
    def test_approved_delegated(self):
        p=run();self.assertEqual(p.grant,GrantMode.DELEGATED_OAUTH);self.assertEqual(p.user_binding,'subject_123')
        c=credential_provider_configuration(p,return_url='https://app.example.com/oauth/callback')
        self.assertEqual(c['credentialProvider']['oauthCredentialProvider']['grantType'],'AUTHORIZATION_CODE')
        self.assertNotIn('access_token',str(c))
    def test_exact_tenant_read(self):
        r=Reader(TargetRecord(**BASE));run(reader=r)
        self.assertEqual(r.calls,[{'tenant_id':'tenant_123','target_id':'github_mcp'}])
    def test_cross_tenant_record(self):
        with self.assertRaises(TrustDenied):run(TargetRecord(**(BASE|{'tenant_id':'tenant_999'})))
    def test_cross_target_record(self):
        with self.assertRaises(TrustDenied):run(TargetRecord(**(BASE|{'target_id':'target_999'})))
    def test_revoked_actor(self):
        with self.assertRaises(TrustDenied):run(actor=ACTOR.model_copy(update={'revoked':True}))
    def test_stale_entitlement(self):
        with self.assertRaises(TrustDenied):run(actor=ACTOR.model_copy(update={'user_currently_authorized':False}))
    def test_missing_subject(self):
        with self.assertRaises(TrustDenied):run(actor=ACTOR.model_copy(update={'subject_id':'subject_other'}))
    def test_disabled(self):
        with self.assertRaises(TrustDenied):run(TargetRecord(**(BASE|{'state':TrustState.DISABLED})))
    def test_expired(self):
        with self.assertRaises(TrustDenied):run(now=9000)
    def test_not_yet_approved(self):
        with self.assertRaises(TrustDenied):run(now=999)
    def test_bad_authority(self):
        with self.assertRaises(TrustDenied):run(authorities=frozenset({'someone-else'}))
    def test_bad_host(self):
        with self.assertRaises(TrustDenied):run(hosts=frozenset({'other.example.com'}))
    def test_scope_escalation(self):
        with self.assertRaises(TrustDenied):run(intent=OutboundIntent(target_id='github_mcp',requested_scopes=('repo:write',),delegated=True))
    def test_duplicate_request_scopes(self):
        with self.assertRaises(TrustDenied):run(intent=OutboundIntent(target_id='github_mcp',requested_scopes=('repo:read','repo:read'),delegated=True))
    def test_no_service_fallback(self):
        with self.assertRaises(TrustDenied):run(intent=OutboundIntent(target_id='github_mcp',requested_scopes=('repo:read',),delegated=False))
    def test_reader_outage(self):
        with self.assertRaises(TrustDenied):run(reader=Reader(error=TimeoutError()))
    def test_bad_record_shape(self):
        with self.assertRaises(TrustDenied):run(reader=Reader({'grant':'OAUTH'}))
    def test_extra_attributes_forbidden(self):
        with self.assertRaises(ValidationError): TargetRecord(**(BASE|{'access_token':'stolen'}))
    def test_http_rejected(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'endpoint':'http://mcp.example.com'}))
    def test_localhost_rejected(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'endpoint':'https://localhost/mcp'}))
    def test_ip_rejected(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'endpoint':'https://169.254.169.254/mcp'}))
    def test_url_credentials_rejected(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'endpoint':'https://user:secret@mcp.example.com/mcp'}))
    def test_bad_provider_arn(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'credential_provider_arn':'*'}))
    def test_service_grant(self):
        b=BASE|{'grant':GrantMode.SERVICE_OAUTH,'approved_subjects':()}; p=run(TargetRecord(**b),intent=OutboundIntent(target_id='github_mcp',requested_scopes=('repo:read',),delegated=False))
        self.assertEqual(credential_provider_configuration(p)['credentialProvider']['oauthCredentialProvider']['grantType'],'CLIENT_CREDENTIALS')
    def test_service_cannot_serve_delegated(self):
        b=BASE|{'grant':GrantMode.SERVICE_OAUTH,'approved_subjects':()}
        with self.assertRaises(TrustDenied):run(TargetRecord(**b))
    def test_sigv4(self):
        b=BASE|{'grant':GrantMode.IAM_SIGV4,'approved_subjects':(),'credential_provider_arn':None,'scopes':(),'service_name':'bedrock-agentcore'}
        p=run(TargetRecord(**b),intent=OutboundIntent(target_id='github_mcp',delegated=False))
        self.assertEqual(credential_provider_configuration(p)['credentialProviderType'],'GATEWAY_IAM_ROLE')
    def test_sigv4_cannot_use_oauth(self):
        with self.assertRaises(ValidationError): TargetRecord(**(BASE|{'grant':GrantMode.IAM_SIGV4,'service_name':'bedrock-agentcore'}))
    def test_no_delegated_return_url(self):
        with self.assertRaises(TrustDenied):credential_provider_configuration(run())
    def test_return_url_injection(self):
        with self.assertRaises(TrustDenied):credential_provider_configuration(run(),return_url='https://evil.example.com/?token=1')
    def test_dynamo_consistent_read(self):
        item=TargetRecord(**BASE).model_dump(mode='json')|{'pk':'TENANT#tenant_123','sk':'SERVER#github_mcp'}
        table=DynamoTable(item)
        record=DynamoTrustReader(table).fetch(tenant_id='tenant_123',target_id='github_mcp')
        self.assertEqual(record.revision,4)
        self.assertEqual(table.called,{'Key':{'pk':'TENANT#tenant_123','sk':'SERVER#github_mcp'},'ConsistentRead':True})
    def test_dynamo_missing_record(self):
        with self.assertRaises(TrustDenied):DynamoTrustReader(DynamoTable(None)).fetch(tenant_id='tenant_123',target_id='github_mcp')
    def test_unknown_grant(self):
        with self.assertRaises(ValidationError):TargetRecord(**(BASE|{'grant':'TOKEN_PASSTHROUGH'}))
    def test_no_credentials_in_dataclass(self):
        self.assertFalse(any('secret' in key or 'token' in key for key in TargetRecord.model_fields))

if __name__=='__main__': unittest.main()
