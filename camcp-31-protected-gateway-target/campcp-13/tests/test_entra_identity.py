import unittest
from src.identity.contracts import IdentityError, EntraRole, from_verified_claims
from src.identity.authorizer_config import gateway_authorizer
TENANT='00000000-0000-4000-8000-000000000001'
API='00000000-0000-4000-8000-000000000002'
CLIENT='00000000-0000-4000-8000-000000000003'
USER='00000000-0000-4000-8000-000000000004'
def claims():
 return {'tid':TENANT,'azp':CLIENT,'oid':USER,'sub':'opaque-sub','scp':'MCP.Access','roles':['MCP_Reader']}
class Tests(unittest.TestCase):
 def resolve(self,c):return from_verified_claims(c,tenant_id=TENANT,allowed_client_ids={CLIENT})
 def test_valid(self):self.assertEqual(self.resolve(claims()).roles,(EntraRole.MCP_READER,))
 def test_wrong_tenant(self):
  c=claims();c['tid']=API
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_wrong_client(self):
  c=claims();c['azp']=API
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_missing_scope(self):
  c=claims();c['scp']='User.Read'
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_no_role(self):
  c=claims();c['roles']=[]
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_app_only(self):
  c=claims();c['idtyp']='app'
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_no_user_oid(self):
  c=claims();c.pop('oid')
  with self.assertRaises(IdentityError):self.resolve(c)
 def test_generate_gateway(self):
  a=gateway_authorizer(tenant_id=TENANT,api_client_id=API,allowed_clients=[CLIENT])
  self.assertEqual(a['authorizerConfiguration']['customJWTAuthorizer']['allowedAudience'],[API])
  self.assertIn('/v2.0/.well-known/openid-configuration',a['authorizerConfiguration']['customJWTAuthorizer']['discoveryUrl'])
 def test_empty_client_rejected(self):
  with self.assertRaises(ValueError):gateway_authorizer(tenant_id=TENANT,api_client_id=API,allowed_clients=[])
if __name__=='__main__':unittest.main()
