"""CAMCP-87 offline orchestration acceptance; absolutely no live agent calls."""
import unittest
from pydantic import ValidationError
from src.crew_orchestrator import (CrewRunPolicy,CrewReview,StageReceipt,GraphState,
    CrewOrchestrationDenied,review_offline_crew,build_langgraph_review,lambda_handler)
from tests.test_camcp10_foundation import intent,plan,delegate,Source,principal,NOW
from tests.test_camcp83_tasks import task,broker,ledger,TaskSource
from tests.test_camcp84_repository import RepoSource,TaskSources,catalog,resp,CONTENTS

PATHS=('requirements.txt','infra/storage.tf','.github/workflows/build.yml')

def policy(**kw):
    d=dict(operation_ref='Operation_123',repo_ref='Repo_123',repo_revision='Commit_123',
           run_ref='CrewRun_123',trace_sha256='a'*64,policy_revision=2,
           observed_epoch=NOW,roles=('repository','security','compliance'),max_agents=3,
           max_files=12,max_iterations_per_agent=2,max_total_tokens=12000,
           max_total_microusd=500000,max_wall_ms=10000,max_parallel_tasks=1,
           role_tokens=(4000,4000,4000),role_cost_microusd=(150000,150000,150000),
           current_identity=True,cedar_enforce=True,cedar_permit=True,current_consent=True,
           user_bound_broker=True,repo_readonly=True,dependencies_healthy=True,
           cancelled=False,revoked=False)
    d.update(kw);return CrewRunPolicy(**d)

class RunSource:
    def __init__(self,p=None):self.p=policy() if p is None else p;self.n=0
    def current_run_policy(self,op):self.n+=1;return self.p

def sources(paths=PATHS,**kw):
    t=tuple(task(task_ref=f'Task_{100+j}',path=path) for j,path in enumerate(paths))
    p=plan(proposed=(delegate('repository',paths=paths,max_calls=6),delegate('security'),delegate('compliance')))
    overrides={x.task_ref:TaskSource(
        broker(task_ref=x.task_ref,path=x.path,repo_revision=x.repo_revision,expected_argument_sha256=x.argument_sha256),
        ledger(task_ref=x.task_ref)) for x in t}
    return dict(intent=intent(),plan=p,tasks=t,principal_source=Source(),
        task_sources=TaskSources(overrides),repo_source=RepoSource(catalog(paths)),
        run_source=RunSource(),now_epoch=NOW,**kw)

def run(**changes):
    d=sources();d.update(changes);return review_offline_crew(d.pop('intent'),d.pop('plan'),d.pop('tasks'),
        d.pop('principal_source'),d.pop('task_sources'),d.pop('repo_source'),d.pop('run_source'),now_epoch=d.pop('now_epoch'))

class StubBuilder:
    instances=[]
    def __init__(self,state):self.nodes={};self.edges={};self.schema=state;self.__class__.instances.append(self)
    def add_node(self,n,func):self.nodes[n]=func
    def add_edge(self,a,b):self.edges[a]=b
    def compile(self):return self
    def invoke(self,state,config=None):
        next_node=self.edges['__start__'];visited=0
        while next_node!='__end__':
            visited+=1
            if visited>6:raise RuntimeError('graph escaped bound')
            state.update(self.nodes[next_node](state));next_node=self.edges[next_node]
        return state

class Tests(unittest.TestCase):
    def test_success_three_stages(self):self.assertEqual([x.role for x in run().stage_receipts],list(('repository','security','compliance')))
    def test_output_evidence_counts(self):
        x=run();self.assertEqual((x.findings_count,x.mapping_count),(2,6));self.assertEqual(len(x.stage_receipts),3)
    def test_stage_reference_chain(self):
        x=run();self.assertEqual(x.stage_receipts[0].output_digest,x.stage_receipts[1].input_digest)
        self.assertEqual(x.stage_receipts[1].output_digest,x.stage_receipts[2].input_digest)
    def test_clean_manifest(self):
        cfg=sources(('requirements.txt',));x=review_offline_crew(cfg['intent'],cfg['plan'],cfg['tasks'],cfg['principal_source'],cfg['task_sources'],cfg['repo_source'],cfg['run_source'],now_epoch=NOW)
        self.assertEqual((x.findings_count,x.mapping_count),(0,0))
    def test_deterministic(self):self.assertEqual(run().combined_report_sha256,run().combined_report_sha256)
    def test_never_live(self):
        x=run();self.assertFalse(any((x.langgraph_invoked,x.crewai_invoked,x.llm_invoked,x.mcp_dispatched,x.credential_leased,x.execution_permitted,x.security_certified,x.compliance_certified,x.live_authorization_verified)))
    def test_no_user_secrets(self):
        s=run().model_dump_json();self.assertNotIn('Subject_123',s);self.assertNotIn('public_read = true',s);self.assertNotIn('permissions: write-all',s)
    def test_max_three_agents(self):
        with self.assertRaises(ValidationError):policy(max_agents=2)
    def test_reordered_roles_rejected(self):
        with self.assertRaises(ValidationError):policy(roles=('security','repository','compliance'))
    def test_no_fourth_agent(self):
        with self.assertRaises(ValidationError):policy(roles=('repository','security','compliance','security'))
    def test_budgets_not_overallocatable(self):
        with self.assertRaises(ValidationError):policy(role_tokens=(5000,5000,5000))
    def test_cost_not_overallocatable(self):
        with self.assertRaises(ValidationError):policy(role_cost_microusd=(200000,200000,200000))
    def test_zero_role_budget(self):
        with self.assertRaises(ValidationError):policy(role_tokens=(0,2000,2000))
    def test_forged_user_in_intent(self):
        with self.assertRaises(CrewOrchestrationDenied):run(intent=intent().model_copy(update={'tenant':'evil'}))
    def test_forged_run_policy(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy().model_copy(update={'oauth_token':'secret'})))
    def test_rejected_wrong_repo(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(repo_ref='Repo_999')))
    def test_rejected_wrong_revision(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(repo_revision='Commit_999')))
    def test_rejected_wrong_operation(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(operation_ref='Operation_999')))
    def test_unapproved_policy_revision(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(policy_revision=3)))
    def test_revoked(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(revoked=True)))
    def test_cancelled(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(cancelled=True)))
    def test_identity_bad(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(current_identity=False)))
    def test_cedar_bad(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(cedar_enforce=False)))
    def test_cedar_denied(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(cedar_permit=False)))
    def test_consent_revoked(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(current_consent=False)))
    def test_broker_not_user_bound(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(user_bound_broker=False)))
    def test_write_permission_denied(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(repo_readonly=False)))
    def test_dependency_outage(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(dependencies_healthy=False)))
    def test_stale_run(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(observed_epoch=NOW-6)))
    def test_future_run(self):
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=RunSource(policy(observed_epoch=NOW+1)))
    def test_unapproved_repo_path(self):
        d=sources();d['principal_source']=Source(principal(allowed_paths=('requirements.txt',)))
        with self.assertRaises(CrewOrchestrationDenied):review_offline_crew(d['intent'],d['plan'],d['tasks'],d['principal_source'],d['task_sources'],d['repo_source'],d['run_source'],now_epoch=NOW)
    def test_mutated_fixture_contents(self):
        with self.assertRaises(CrewOrchestrationDenied):run(repo_source=RepoSource(catalog(PATHS),responses={'requirements.txt':resp('requirements.txt',data='tampered')}))
    def test_bad_provenance(self):
        with self.assertRaises(CrewOrchestrationDenied):run(repo_source=RepoSource(catalog(PATHS),responses={'requirements.txt':resp('requirements.txt',provenance='BROKER_VERIFIED_REMOTE')}))
    def test_policy_drift_after_start(self):
        class Drift(RunSource):
            def current_run_policy(self,op):
                self.n+=1
                return policy(cancelled=True if self.n>=3 else False)
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=Drift())
    def test_policy_drift_late(self):
        class Drift(RunSource):
            def current_run_policy(self,op):
                self.n+=1
                return policy(revoked=True if self.n>=5 else False)
        with self.assertRaises(CrewOrchestrationDenied):run(run_source=Drift())
    def test_principal_drift(self):
        class Drift(Source):
            def current_principal(self,op):
                self.calls+=1
                return principal(revoked=self.calls>=5)
        with self.assertRaises(CrewOrchestrationDenied):run(principal_source=Drift())
    def test_unavailable_run_source_sanitized(self):
        class Down:
            def current_run_policy(self,op):raise RuntimeError('AWS_SECRET_ACCESS_KEY')
        with self.assertRaisesRegex(CrewOrchestrationDenied,'Access denied') as ex:run(run_source=Down())
        self.assertNotIn('AWS_SECRET_ACCESS_KEY',str(ex.exception))
    def test_actual_crewai_not_imported(self):
        import sys
        run();self.assertNotIn('crewai',sys.modules)
    def test_real_langgraph_not_imported_by_review(self):
        import sys
        run();self.assertNotIn('langgraph',sys.modules)
    def test_graph_builder_topology(self):
        g=build_langgraph_review(builder_factory=StubBuilder)
        self.assertEqual(list(g.nodes),['repository','security','compliance','finish'])
        self.assertEqual(g.edges['repository'],'security');self.assertEqual(g.edges['security'],'compliance')
    def test_graph_reference_only_state(self):
        g=build_langgraph_review(builder_factory=StubBuilder)
        x=g.invoke(dict(run_ref='CrewRun_123',trace_sha256='a'*64,repo_ref='Repo_123',repo_revision='Commit_123',next_stage=0,stages_reviewed=0,status='INITIAL'))
        self.assertEqual(x['stages_reviewed'],3);self.assertEqual(x['status'],'OFFLINE_REVIEW_COMPLETE')
        self.assertEqual(set(x),set(GraphState.__annotations__))
    def test_graph_missing_dependency(self):
        import importlib.util
        if importlib.util.find_spec('langgraph') is None:
            with self.assertRaisesRegex(CrewOrchestrationDenied,'LangGraph runtime unavailable'):build_langgraph_review()
    def test_lambda_deny(self):self.assertEqual(lambda_handler({'role':'Admin'},None)['decision'],'DENIED')
    def test_report_injected_admin_field(self):
        from src.crew_orchestrator import checked
        with self.assertRaises(CrewOrchestrationDenied):checked(run().model_copy(update={'certified':True}),CrewReview)
    def test_nested_stage_forgery(self):
        from src.crew_orchestrator import checked
        s=run().stage_receipts[0].model_copy(update={'api_key':'secret'})
        with self.assertRaises(CrewOrchestrationDenied):checked(s,StageReceipt)
    def test_trace_is_hash(self):
        with self.assertRaises(ValidationError):policy(trace_sha256='not-a-hash')
    def test_unknown_provider_override(self):
        with self.assertRaises(ValidationError):CrewRunPolicy.model_validate({**policy().model_dump(),'model_id':'unreviewed'})
    def test_parallel_bound(self):
        with self.assertRaises(ValidationError):policy(max_parallel_tasks=4)
    def test_readonly_tool_scope(self):
        d=sources();d['principal_source']=Source(principal(repo_readonly=False))
        with self.assertRaises(CrewOrchestrationDenied):run(principal_source=d['principal_source'])
    def test_report_has_three_immutable_receipts(self):
        x=run();self.assertIsInstance(x.stage_receipts,tuple);self.assertEqual(len(x.stage_receipts),3)
    def test_time_budget_nonpositive(self):
        with self.assertRaises(ValidationError):policy(max_wall_ms=0)
    def test_budget_upper_bound(self):
        with self.assertRaises(ValidationError):policy(max_total_tokens=999999)

if __name__=='__main__':unittest.main()
