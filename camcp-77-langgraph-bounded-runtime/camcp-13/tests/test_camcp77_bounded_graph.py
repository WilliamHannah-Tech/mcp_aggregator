import unittest
from unittest.mock import Mock
from src.orchestration.bounded_graph import BoundedGraphReview, GraphExecutionDenied, lambda_handler
from tests.test_camcp75_graph_contract import req, plan, PlanSource, step, tool
from tests.test_camcp9_routing import Source, route, NOW, SHA
from src.orchestration.route_foundation import RouteKind


class StubGraphBuilder:
    instances=[]
    def __init__(self,state_type):
        self.nodes={};self.edges={};self.conditional={};self.schema=state_type
        self.__class__.instances.append(self)
    def add_node(self,name,fn):self.nodes[name]=fn
    def add_edge(self,src,dst):self.edges[src]=dst
    def add_conditional_edges(self,src,router,paths):self.conditional[src]=(router,paths)
    def compile(self):return self
    def invoke(self,state,config=None):
        self.config=config;cursor=self.edges['__start__'];seen=0
        while cursor != '__end__':
            seen+=1
            if seen>config['recursion_limit']:raise RuntimeError('recursion bound')
            state.update(self.nodes[cursor](state))
            if cursor in self.conditional:
                router,paths=self.conditional[cursor]
                cursor=paths[router(state)]
            else:cursor=self.edges[cursor]
        return state


class TestCAMCP77(unittest.TestCase):
    def setUp(self):StubGraphBuilder.instances.clear()
    def make(self, planning=True, source=None, plan_source=None, **kwargs):
        return BoundedGraphReview(req(planning), source or Source(route()), plan_source or PlanSource(),
            now_epoch=NOW, graph_builder_factory=StubGraphBuilder, **kwargs)
    def test_direct_does_not_build_graph_or_read_plan(self):
        src=PlanSource();v=self.make(False,plan_source=src).review()
        self.assertEqual(v.route,RouteKind.DIRECT_MCP);self.assertFalse(v.graph_runtime_invoked)
        self.assertEqual(src.calls,0);self.assertEqual(len(StubGraphBuilder.instances),0)
    def test_direct_zero_counts(self):
        v=self.make(False).review();self.assertEqual((v.reviewed_steps,v.authorization_checks),(0,0))
        self.assertIsNone(v.result_sha256)
    def test_graph_three_nodes_and_conditional(self):
        v=self.make().review();self.assertEqual(v.reviewed_steps,1)
        self.assertEqual(set(StubGraphBuilder.instances[0].nodes),{'plan','authorize_step','respond'})
        self.assertFalse(v.model_invoked or v.mcp_invoked or v.execution_permitted)
    def test_bounded_recursion(self):
        self.make().review();self.assertLessEqual(StubGraphBuilder.instances[0].config['recursion_limit'],42)
    def test_two_step_loop(self):
        second=step(step_id='Step_456',args_sha256='b'*64,depends_on=('Step_123',))
        p=plan(steps=(step(),second),permitted_tools=(tool(),tool(args_sha256='b'*64)))
        v=self.make(plan_source=PlanSource(p)).review()
        self.assertEqual(v.reviewed_steps,2);self.assertEqual(v.authorization_checks,2)
    def test_source_rechecked_before_each_step(self):
        class S:
            def __init__(self):self.n=0
            def current_route(self,operation_ref):self.n+=1;return route()
        src=S();self.make(source=src).review();self.assertGreaterEqual(src.n,6)
    def test_revoked_during_guard_denied(self):
        class S:
            def __init__(self):self.n=0
            def current_route(self,op):
                self.n+=1;return route(revoked=self.n>4)
        with self.assertRaises(GraphExecutionDenied):self.make(source=S()).review()
    def test_policy_revision_drift_denied(self):
        class S:
            def __init__(self):self.n=0
            def current_route(self,op):
                self.n+=1;return route(policy_revision=3 if self.n>4 else 2)
        with self.assertRaises(GraphExecutionDenied):self.make(source=S()).review()
    def test_invalid_plan_denied(self):
        with self.assertRaises(GraphExecutionDenied):self.make(plan_source=PlanSource(plan(current_cedar_enforce=False))).review()
    def test_missing_graph_dependency_fails_closed(self):
        graph=self.make();graph.builder_factory=None
        with self.assertRaisesRegex(GraphExecutionDenied,'LangGraph package unavailable'):graph.review()
    def test_source_failure_sanitized(self):
        class S:
            def current_route(self,op):raise RuntimeError('credential-here')
        with self.assertRaisesRegex(GraphExecutionDenied,'Access denied'):self.make(source=S()).review()
    def test_untrusted_lambda_denied(self):
        self.assertEqual(lambda_handler({'role':'Admin','taskToken':'secret'},None)['decision'],'DENIED')
    def test_bad_timeout_denied(self):
        for value in (-1,0,35,'1',True):
            with self.subTest(value=value),self.assertRaises(GraphExecutionDenied):self.make(max_wall_seconds=value)
    def test_review_is_not_execution(self):
        v=self.make().review()
        for k in ('live_authorization_verified','model_invoked','mcp_invoked','tool_executed','execution_permitted'):
            self.assertFalse(getattr(v,k))
    def test_result_no_principal_or_args(self):
        x=self.make().review().model_dump_json()
        for s in ('tenant_123','user_123','api_key','github_token'):
            self.assertNotIn(s,x)
    def test_no_dispatch_node(self):
        self.make().review()
        self.assertTrue(all('dispatch' not in name and 'invoke_model' not in name for name in StubGraphBuilder.instances[0].nodes))
    def test_reject_modified_plan_during_steps(self):
        class Plans:
            def __init__(self):self.n=0
            def current_plan(self,op):
                self.n+=1
                return plan(steps=(step(args_sha256='b'*64),),permitted_tools=(tool(args_sha256='b'*64),)) if self.n>3 else plan()
        with self.assertRaises(GraphExecutionDenied):self.make(plan_source=Plans()).review()
    def test_model_copy_injection_denied(self):
        from src.orchestration.graph_contract import GraphRequest
        r=req().model_copy(update={'tenant':'evil'})
        with self.assertRaises(GraphExecutionDenied):BoundedGraphReview(r,Source(route()),PlanSource(),now_epoch=NOW,graph_builder_factory=StubGraphBuilder).review()
    def test_direct_with_broken_planner_succeeds(self):
        class Bad:
            def current_plan(self,op):raise AssertionError('Should not be read')
        self.assertEqual(self.make(False,plan_source=Bad()).review().route,RouteKind.DIRECT_MCP)
    def test_graph_review_has_digest(self):
        v=self.make().review();self.assertEqual(len(v.plan_sha256),64);self.assertEqual(len(v.result_sha256),64)

if __name__=='__main__':unittest.main()
