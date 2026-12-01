import unittest
from src.identity.entitlement_freshness import FreshnessGate, EntitlementDenied, GraphAssignmentReader
from src.identity.verified_principal import VerifiedPrincipal
T='11111111-1111-4111-8111-111111111111'; U='22222222-2222-4222-8222-222222222222'
A='33333333-3333-4333-8333-333333333333'; SP='44444444-4444-4444-8444-444444444444'
R='55555555-5555-4555-8555-555555555555'
def principal(roles=frozenset({'MCP_Developer'})):
    return VerifiedPrincipal(T,U,A,'sub',roles,frozenset({'MCP.Access'}),'issuer',A,9999999999)
class FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.now=[100];self.current=[frozenset({'MCP_Developer'})];self.revoked=[False];self.reads=[0]
        def read(*_): self.reads[0]+=1;return self.current[0]
        self.g=FreshnessGate(assignment_reader=read,revocation_reader=lambda *_:self.revoked[0],clock=lambda:self.now[0])
    def test_allow(self): self.assertEqual(self.g.authorize(principal()).effective_roles,frozenset({'MCP_Developer'}))
    def test_cache(self):
        self.g.authorize(principal());self.now[0]+=20;self.g.authorize(principal());self.assertEqual(self.reads[0],1)
    def test_cache_expiration(self):
        self.g.authorize(principal());self.current[0]=frozenset();self.now[0]+=30
        with self.assertRaises(EntitlementDenied):self.g.authorize(principal())
    def test_sensitive_refresh(self):
        self.g.authorize(principal());self.current[0]=frozenset()
        with self.assertRaises(EntitlementDenied):self.g.authorize(principal(),sensitive=True)
    def test_emergency_revocation(self):
        self.g.authorize(principal());self.revoked[0]=True
        with self.assertRaises(EntitlementDenied):self.g.authorize(principal())
    def test_no_elevation(self):
        self.current[0]=frozenset({'MCP_Admin'})
        with self.assertRaises(EntitlementDenied):self.g.authorize(principal())
    def test_intersection(self):
        self.assertEqual(self.g.authorize(principal(frozenset({'MCP_Admin','MCP_Developer'}))).effective_roles,{'MCP_Developer'})
    def test_revocation_timeout(self):
        g=FreshnessGate(assignment_reader=lambda *_:{'MCP_Developer'},revocation_reader=lambda *_:1/0)
        with self.assertRaises(EntitlementDenied):g.authorize(principal())
    def test_graph_timeout(self):
        g=FreshnessGate(assignment_reader=lambda *_:1/0,revocation_reader=lambda *_:False)
        with self.assertRaises(EntitlementDenied):g.authorize(principal())
    def test_invalid_response(self):
        g=FreshnessGate(assignment_reader=lambda *_:['MCP_Developer'],revocation_reader=lambda *_:False)
        with self.assertRaises(EntitlementDenied):g.authorize(principal())
    def test_invalidate(self):
        self.g.authorize(principal());self.g.invalidate(T,U);self.g.authorize(principal());self.assertEqual(self.reads[0],2)
    def test_ttl_limit(self):
        with self.assertRaises(ValueError): FreshnessGate(assignment_reader=lambda *_:set(),revocation_reader=lambda *_:False,ttl_seconds=61)
    def test_graph_resolve(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:{'value':[{'resourceId':SP,'appRoleId':R}]})
        self.assertEqual(g(T,U),{'MCP_Developer'})
    def test_graph_other_app(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:{'value':[{'resourceId':A,'appRoleId':R}]})
        self.assertFalse(g(T,U))
    def test_graph_unknown_role(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:{'value':[{'resourceId':SP,'appRoleId':A}]})
        with self.assertRaises(EntitlementDenied):g(T,U)
    def test_graph_other_host(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:{'value':[],'@odata.nextLink':'https://bad.example/v1.0/'})
        with self.assertRaises(EntitlementDenied):g(T,U)
    def test_graph_invalid_response(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:None)
        with self.assertRaises(EntitlementDenied):g(T,U)
    def test_graph_paging(self):
        calls=[0]
        def fetch(_):
            calls[0]+=1
            return {'value':[],'@odata.nextLink':'https://graph.microsoft.com/v1.0/next'} if calls[0]==1 else {'value':[{'resourceId':SP,'appRoleId':R}]}
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=fetch)
        self.assertEqual(g(T,U),{'MCP_Developer'})
    def test_graph_cycle(self):
        g=GraphAssignmentReader(resource_sp_id=SP,role_ids={'MCP_Developer':R},fetch_page=lambda _:{'value':[],'@odata.nextLink':'https://graph.microsoft.com/v1.0/next'})
        with self.assertRaises(EntitlementDenied):g(T,U)
if __name__=='__main__':unittest.main()
