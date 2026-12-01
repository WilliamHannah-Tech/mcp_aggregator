import time
import unittest
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from src.identity.verified_principal import EntraTokenVerifier, AuthenticationDenied, sanitized_principal

T='11111111-1111-4111-8111-111111111111'
A='22222222-2222-4222-8222-222222222222'
C='33333333-3333-4333-8333-333333333333'
U='44444444-4444-4444-8444-444444444444'
OTHER='55555555-5555-4555-8555-555555555555'

class TestJwks:
    def __init__(self, key): self.key=key
    def get_signing_key_from_jwt(self, token):
        class SigningKey: pass
        output=SigningKey(); output.key=self.key; return output

class TestPrincipal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def verifier(self, **kwargs):
        return EntraTokenVerifier(tenant_id=T,api_app_id=A,
                                  allowed_client_ids=kwargs.pop('allowed_client_ids',{C}),
                                  jwks_client=TestJwks(self.private.public_key()),**kwargs)

    def claims(self, **updates):
        now=int(time.time())
        c={'iss':f'https://login.microsoftonline.com/{T}/v2.0','aud':A,'iat':now,
           'nbf':now-1,'exp':now+600,'tid':T,'oid':U,'azp':C,'scp':'MCP.Access',
           'roles':['MCP_Reader'],'sub':'opaque-subject','ver':'2.0'}
        c.update(updates)
        return c

    def token(self, claims=None, private=None):
        return jwt.encode(claims if claims is not None else self.claims(),
                          private or self.private,algorithm='RS256',headers={'kid':'local-fixture'})

    def denied(self, claims, key=None):
        with self.assertRaises(AuthenticationDenied):
            self.verifier().authenticate(self.token(claims,key))

    def test_valid_user(self):
        principal=self.verifier().authenticate(self.token())
        self.assertEqual(principal.user_object_id,U)
        self.assertIn('MCP_Reader',principal.roles)
        self.assertNotIn('bearer',str(sanitized_principal(principal)))

    def test_wrong_signature(self): self.denied(self.claims(),self.other)
    def test_wrong_issuer(self): self.denied(self.claims(iss='https://evil.example/v2.0'))
    def test_wrong_audience(self): self.denied(self.claims(aud=OTHER))
    def test_wrong_tenant(self): self.denied(self.claims(tid=OTHER))
    def test_wrong_client(self): self.denied(self.claims(azp=OTHER))
    def test_expired(self): self.denied(self.claims(exp=int(time.time())-120))
    def test_future_nbf(self): self.denied(self.claims(nbf=int(time.time())+120))
    def test_missing_scope(self): self.denied(self.claims(scp='User.Read'))
    def test_missing_role(self): self.denied(self.claims(roles=[]))
    def test_app_identity(self): self.denied(self.claims(idtyp='app'))
    def test_wrong_token_version(self): self.denied(self.claims(ver='1.0'))
    def test_missing_oid(self):
        c=self.claims();c.pop('oid');self.denied(c)
    def test_missing_azp(self):
        c=self.claims();c.pop('azp');self.denied(c)
    def test_no_token(self):
        with self.assertRaises(AuthenticationDenied): self.verifier().authenticate('')
    def test_unapproved_client_configuration(self):
        with self.assertRaises(ValueError): self.verifier(allowed_client_ids=set())
    def test_wrong_algorithm(self):
        token=jwt.encode(self.claims(),self.private,algorithm='PS256')
        with self.assertRaises(AuthenticationDenied): self.verifier().authenticate(token)
    def test_identity_context_no_raw_token(self):
        self.assertNotIn('jwt',vars(self.verifier().authenticate(self.token())))
    def test_invalid_role_format(self): self.denied(self.claims(roles='MCP_Admin'))

if __name__=='__main__': unittest.main()
