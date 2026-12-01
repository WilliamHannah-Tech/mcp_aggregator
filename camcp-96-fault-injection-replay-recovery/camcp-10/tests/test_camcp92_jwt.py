"""CAMCP-92 cryptographic RSA negative tests using locally generated test key only."""
import hashlib
import json
import unittest
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from pydantic import ValidationError
from src.jwt_boundary import (ProtectedJWKS,ProtectedAuth,JWTDenied,TokenReview,PairReview,
    verify_stage,review_token_pair,lambda_handler)

NOW=1800000000
ISS='https://login.example.test/tenant/v2.0'
AUD_G='api://agent-ii-gateway'
AUD_M='api://github-readonly-mcp'
KID='key_12345'
PRIVATE=rsa.generate_private_key(public_exponent=65537,key_size=2048)
PEM=PRIVATE.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode('ascii')

def claims(**changes):
    d=dict(iss=ISS,aud=AUD_G,exp=NOW+300,nbf=NOW-10,iat=NOW-10,tid='tenant_123',oid='employee_123',azp='client_123',scp='repo.read profile',sub='employee_123')
    d.update(changes);return d

def encode(payload=None,*,key=PRIVATE,alg='RS256',headers=None):
    return jwt.encode(claims() if payload is None else payload,key,algorithm=alg,headers={'typ':'JWT','kid':KID,**(headers or {})})

def config(stage='GATEWAY',**changes):
    d=dict(stage=stage,operation_ref='Operation_123',issuer=ISS,audience=AUD_G if stage=='GATEWAY' else AUD_M,
           tenant_id='tenant_123',subject_oid='employee_123',client_id='client_123',required_scope='repo.read',
           policy_revision=2,observed_epoch=NOW,max_token_age_seconds=300,
           actor_verified=True,tenant_verified=True,delegated_consent_current=True,cedar_enforce=True,
           cedar_permit=True,user_bound_broker=True,exact_target_allowed=True,readonly_target=True,
           direct_bypass_blocked=True,revoked=False,dependencies_healthy=True)
    d.update(changes);return ProtectedAuth(**d)

def key(**changes):
    d=dict(issuer=ISS,kid=KID,public_key_pem=PEM,revision=2,observed_epoch=NOW,trust_anchor_pinned=True)
    d.update(changes);return ProtectedJWKS(**d)

class Keys:
    def __init__(self,k=None):self.k=k if k is not None else key();self.count=0
    def current_key(self,issuer,kid):self.count+=1;return self.k

class Auth:
    def __init__(self,g=None,o=None):self.g=g if g is not None else config();self.o=o if o is not None else config('OUTBOUND_MCP');self.count=0
    def current_auth(self,op,stage):self.count+=1;return self.g if stage=='GATEWAY' else self.o

def pair(*,g=None,o=None,source=None,keys=None):
    return review_token_pair(encode() if g is None else g,
      encode(claims(aud=AUD_M)) if o is None else o,
      source if source is not None else Auth(),keys if keys is not None else Keys(),operation_ref='Operation_123',now_epoch=NOW)

class Tests(unittest.TestCase):
    def test_gateway_rs256_signature(self):
        x=verify_stage(encode(),config(),Keys(),now_epoch=NOW)
        self.assertTrue(x.token_signature_checked_locally);self.assertFalse(x.live_entra_verified)
    def test_both_boundaries(self):
        x=pair();self.assertEqual(x.mode,'LOCAL_TWO_AUDIENCE_REVIEW_ONLY');self.assertTrue(x.same_principal)
    def test_never_grants_mcp_dispatch(self):
        x=pair();self.assertFalse(x.execution_permitted or x.production_certified or x.credential_exchanged_live or x.outbound.outbound_mcp_dispatched)
    def test_token_never_logged(self):
        t=encode();r=verify_stage(t,config(),Keys(),now_epoch=NOW).model_dump_json()
        self.assertNotIn(t,r);self.assertNotIn('employee_123',r);self.assertNotIn('repo.read',r)
    def test_wrong_audience(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(aud='api://wrong-target')))
    def test_wrong_outbound_audience(self):
        with self.assertRaises(JWTDenied):pair(o=encode(claims(aud=AUD_G)))
    def test_gateway_token_replayed_to_outbound(self):
        with self.assertRaises(JWTDenied):pair(o=encode())
    def test_wrong_issuer(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(iss='https://other.example.test/')))
    def test_wrong_tenant(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(tid='tenant_other')))
    def test_wrong_subject(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(oid='employee_other')))
    def test_wrong_client(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(azp='client_other')))
    def test_missing_scope(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(scp='profile')))
    def test_no_roles_only_service_token(self):
        c=claims();c.pop('scp');c['roles']=['repo.read']
        with self.assertRaises(JWTDenied):pair(g=encode(c))
    def test_expired(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(exp=NOW)))
    def test_not_yet_valid(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(nbf=NOW+1)))
    def test_iat_future(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(iat=NOW+1)))
    def test_too_old_issued(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(iat=NOW-301)))
    def test_missing_claim(self):
        c=claims();c.pop('tid')
        with self.assertRaises(JWTDenied):pair(g=encode(c))
    def test_missing_exp(self):
        c=claims();c.pop('exp')
        with self.assertRaises(JWTDenied):pair(g=encode(c))
    def test_bad_signature(self):
        other=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        with self.assertRaises(JWTDenied):pair(g=encode(key=other))
    def test_modified_payload(self):
        t=encode();a,b,c=t.split('.');b=b[:-2]+('AA' if b[-2:]!='AA' else 'BB')
        with self.assertRaises(JWTDenied):pair(g='.'.join((a,b,c)))
    def test_reject_none_alg(self):
        t=jwt.encode(claims(),key='',algorithm='none',headers={'kid':KID,'typ':'JWT'})
        with self.assertRaises(JWTDenied):pair(g=t)
    def test_wrong_key_id(self):
        with self.assertRaises(JWTDenied):pair(g=encode(headers={'kid':'other_key'}))
    def test_header_jku_blocked(self):
        with self.assertRaises(JWTDenied):pair(g=encode(headers={'jku':'https://evil.invalid/jwks.json'}))
    def test_header_x5u_blocked(self):
        with self.assertRaises(JWTDenied):pair(g=encode(headers={'x5u':'https://evil.invalid/cert'}))
    def test_header_crit_blocked(self):
        with self.assertRaises(JWTDenied):pair(g=encode(headers={'crit':['custom']}))
    def test_unpinned_trust_source(self):
        with self.assertRaises(JWTDenied):pair(keys=Keys(key(trust_anchor_pinned=False)))
    def test_untrusted_mismatched_key_issuer(self):
        with self.assertRaises(JWTDenied):pair(keys=Keys(key(issuer='https://other.example.test/')))
    def test_stale_key(self):
        with self.assertRaises(JWTDenied):pair(keys=Keys(key(observed_epoch=NOW-6)))
    def test_stale_auth(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config(observed_epoch=NOW-6)))
    def test_revoked_user(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config(revoked=True)))
    def test_consent_revoked(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config(delegated_consent_current=False)))
    def test_outbound_consent_revoked(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(o=config('OUTBOUND_MCP',delegated_consent_current=False)))
    def test_policy_flags(self):
        for field in ('actor_verified','tenant_verified','cedar_enforce','cedar_permit','user_bound_broker','exact_target_allowed','readonly_target','direct_bypass_blocked','dependencies_healthy'):
            with self.subTest(field=field),self.assertRaises(JWTDenied):pair(source=Auth(o=config('OUTBOUND_MCP',**{field:False})))
    def test_gateway_cedar_log_only(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config(cedar_enforce=False)))
    def test_tenant_mismatch_between_stage(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(o=config('OUTBOUND_MCP',tenant_id='tenant_other')))
    def test_policy_revision_drift(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(o=config('OUTBOUND_MCP',policy_revision=3)))
    def test_same_audience_refused(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(o=config('OUTBOUND_MCP',audience=AUD_G)))
    def test_changed_auth_between_snapshots(self):
        class Drift(Auth):
            def current_auth(self,op,stage):
                self.count+=1
                if self.count>2 and stage=='GATEWAY':return config(revoked=True)
                return self.g if stage=='GATEWAY' else self.o
        with self.assertRaises(JWTDenied):pair(source=Drift())
    def test_changed_keys_between_reads(self):
        class Drift(Keys):
            def current_key(self,issuer,kid):
                self.count+=1
                return key(observed_epoch=NOW-1 if self.count>1 else NOW)
        with self.assertRaises(JWTDenied):pair(keys=Drift())
    def test_forged_auth_modelcopy(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config().model_copy(update={'admin_override':True})))
    def test_forged_jwks_modelcopy(self):
        with self.assertRaises(JWTDenied):pair(keys=Keys(key().model_copy(update={'skip_signature':True})))
    def test_malicious_extra_token_claim(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(admin=True)))
    def test_invalid_token_size(self):
        with self.assertRaises(JWTDenied):pair(g='x'*9000)
    def test_missing_kid(self):
        t=jwt.encode(claims(),PRIVATE,algorithm='RS256',headers={'typ':'JWT'})
        with self.assertRaises(JWTDenied):pair(g=t)
    def test_forged_gateway_stage(self):
        with self.assertRaises(JWTDenied):pair(source=Auth(g=config(stage='OUTBOUND_MCP')))
    def test_failed_key_source(self):
        class Down:
            def current_key(self,*args):raise RuntimeError('SECRET=abcdef')
        with self.assertRaisesRegex(JWTDenied,'Access denied') as c:pair(keys=Down())
        self.assertNotIn('abcdef',str(c.exception))
    def test_failed_auth_source(self):
        class Down:
            def current_auth(self,*args):raise RuntimeError('JWT=veryprivate')
        with self.assertRaisesRegex(JWTDenied,'Access denied') as c:pair(source=Down())
        self.assertNotIn('veryprivate',str(c.exception))
    def test_handler_default_denied(self):
        self.assertEqual(lambda_handler({'roles':['Admin']},None)['decision'],'DENIED')
    def test_policy_cannot_disable_signature(self):
        with self.assertRaises(ValidationError):config(signature_required=False)
    def test_no_public_key_override_on_token(self):
        with self.assertRaises(JWTDenied):pair(g=encode(headers={'jwk':{'kty':'RSA'}}))
    def test_allows_scopes_as_set_not_substring(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(scp='repo.readonly')))
    def test_outbound_requires_scope_separately(self):
        with self.assertRaises(JWTDenied):pair(o=encode(claims(aud=AUD_M,scp='profile')))
    def test_unsupported_multiaudience(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(aud=[AUD_G,'api://other'])))
    def test_issuer_strict(self):
        with self.assertRaises(JWTDenied):pair(g=encode(claims(iss=ISS+'/')))
    def test_both_review_hashes_distinct(self):
        x=pair();self.assertNotEqual(x.gateway.token_sha256,x.outbound.token_sha256)
    def test_no_raw_subject_in_review(self):
        x=pair().model_dump_json();self.assertNotIn('employee_123',x);self.assertNotIn('tenant_123',x)
    def test_whole_case_not_credential_broker(self):
        self.assertFalse(pair().credential_exchanged_live)

if __name__=='__main__':unittest.main()
