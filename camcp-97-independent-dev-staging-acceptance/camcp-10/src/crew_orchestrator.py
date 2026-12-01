"""CAMCP-87: bounded, deterministic three-specialist offline orchestration.

Graph builder uses the real LangGraph StateGraph API if installed; runtime
integration is NOT tested here. CrewAI Agent/Crew objects are NOT initialized.
Protected authority is never inherited or minted from a downstream agent.
"""
from __future__ import annotations
import hashlib
import json
import re
import time
from typing import Literal, Protocol, TypedDict
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .crew_contracts import (SpecialistIntent, SpecialistPlan, PrincipalSource,
                             review_delegation, strict)
from .delegation_enforcement import SpecialistTask
from .repository_specialist import RepositorySource, RepoReview, review_repository
from .security_specialist import SecurityReview, scan_offline_security, _check_report
from .compliance_specialist import ComplianceReport, map_offline_compliance, validate_report

SHA = re.compile(r'[a-f0-9]{64}\Z')
ID = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
ROLES = ('repository','security','compliance')

class CrewOrchestrationDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra='forbid')

class CrewRunPolicy(Strict):
    operation_ref: str
    repo_ref: str
    repo_revision: str
    run_ref: str
    trace_sha256: str
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    roles: tuple[Literal['repository','security','compliance'], ...]
    max_agents: int = Field(ge=1,le=3)
    max_files: int = Field(ge=1,le=12)
    max_iterations_per_agent: int = Field(ge=1,le=3)
    max_total_tokens: int = Field(ge=1,le=65536)
    max_total_microusd: int = Field(ge=1,le=200000000)
    max_wall_ms: int = Field(ge=100,le=30000)
    max_parallel_tasks: int = Field(ge=1,le=3)
    role_tokens: tuple[int, ...]
    role_cost_microusd: tuple[int, ...]
    current_identity: bool
    cedar_enforce: bool
    cedar_permit: bool
    current_consent: bool
    user_bound_broker: bool
    repo_readonly: bool
    dependencies_healthy: bool
    cancelled: bool
    revoked: bool
    @model_validator(mode='after')
    def validate_scope(self):
        if not all(ID.fullmatch(x) for x in (self.operation_ref,self.repo_ref,self.repo_revision,self.run_ref)):
            raise ValueError('invalid run references')
        if not SHA.fullmatch(self.trace_sha256):
            raise ValueError('invalid trace fingerprint')
        if self.roles != ROLES or len(self.roles)!=self.max_agents or self.max_parallel_tasks>self.max_agents:
            raise ValueError('crew must be explicitly three stage')
        if len(self.role_tokens)!=3 or len(self.role_cost_microusd)!=3 or any(type(x) is not int or x<=0 for x in self.role_tokens+self.role_cost_microusd):
            raise ValueError('invalid role budgets')
        if sum(self.role_tokens)>self.max_total_tokens or sum(self.role_cost_microusd)>self.max_total_microusd:
            raise ValueError('role limits exceed overall caps')
        return self

class CrewRunSource(Protocol):
    def current_run_policy(self,operation_ref:str)->CrewRunPolicy: ...

class StageReceipt(Strict):
    role: Literal['repository','security','compliance']
    stage: Literal['REPOSITORY_REVIEW','SECURITY_REVIEW','COMPLIANCE_REVIEW']
    input_digest: str
    output_digest: str
    evidence_count: int = Field(ge=0,le=144)
    max_iterations: int = Field(ge=1,le=3)
    token_ceiling: int = Field(ge=1,le=65536)
    cost_ceiling_microusd: int = Field(ge=1,le=200000000)
    @model_validator(mode='after')
    def validate_hashes(self):
        if not SHA.fullmatch(self.input_digest) or not SHA.fullmatch(self.output_digest):
            raise ValueError('invalid stage digest')
        return self

class CrewReview(Strict):
    mode: Literal['OFFLINE_CREW_COORDINATION_ONLY'] = 'OFFLINE_CREW_COORDINATION_ONLY'
    run_ref: str
    repo_ref: str
    repo_revision: str
    trace_sha256: str
    stage_count: Literal[3] = 3
    findings_count: int = Field(ge=0,le=48)
    mapping_count: int = Field(ge=0,le=144)
    stage_receipts: tuple[StageReceipt,StageReceipt,StageReceipt]
    combined_report_sha256: str
    checkpoint_reference_only: Literal[True] = True
    langgraph_invoked: Literal[False] = False
    crewai_invoked: Literal[False] = False
    llm_invoked: Literal[False] = False
    mcp_dispatched: Literal[False] = False
    credential_leased: Literal[False] = False
    live_authorization_verified: Literal[False] = False
    execution_permitted: Literal[False] = False
    security_certified: Literal[False] = False
    compliance_certified: Literal[False] = False

class GraphState(TypedDict):
    run_ref: str
    trace_sha256: str
    repo_ref: str
    repo_revision: str
    next_stage: int
    stages_reviewed: int
    status: str


def checked(value,typ):
    if type(value) is not typ or set(vars(value))!=set(typ.model_fields) or value.__pydantic_extra__:
        raise CrewOrchestrationDenied('Access denied')
    try:
        return typ.model_validate(value.model_dump(mode='python'))
    except Exception as exc:
        raise CrewOrchestrationDenied('Access denied') from exc


def _read_policy(run_source,operation_ref,now_epoch):
    p=checked(run_source.current_run_policy(operation_ref),CrewRunPolicy)
    if type(now_epoch) is not int or now_epoch<p.observed_epoch or now_epoch-p.observed_epoch>5:
        raise CrewOrchestrationDenied('Access denied')
    if p.revoked or p.cancelled or not all((p.current_identity,p.cedar_enforce,p.cedar_permit,
          p.current_consent,p.user_bound_broker,p.repo_readonly,p.dependencies_healthy)):
        raise CrewOrchestrationDenied('Access denied')
    return p


def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest()


def review_offline_crew(intent: SpecialistIntent, plan: SpecialistPlan,
        tasks:tuple[SpecialistTask,...], principal_source: PrincipalSource,
        task_sources, repo_source: RepositorySource, run_source: CrewRunSource,*,
        now_epoch:int)->CrewReview:
    """Three bounded sequential independent reviews. No real graph or CrewAI run.

    Each prior stage is revalidated using the protected source, not an LLM's
    text. A source-drift check is performed between stages; this is NOT an
    atomic live permission reservation and does not eliminate TOCTOU.
    """
    try:
        start=time.monotonic()
        i=strict(intent,SpecialistIntent)
        pl=strict(plan,SpecialistPlan)
        if type(tasks) is not tuple or len(tasks)<1 or len(tasks)>12:
            raise CrewOrchestrationDenied('Access denied')
        for t in tasks:checked(t,SpecialistTask)
        p=_read_policy(run_source,i.operation_ref,now_epoch)
        if (p.operation_ref!=i.operation_ref or p.repo_ref!=i.repo_ref or
            p.roles!=i.requested_roles or p.roles!=pl.requested_roles or
            tuple(s.role for s in pl.proposed)!=p.roles or
            len(tasks)>p.max_files or p.max_iterations_per_agent<1):
            raise CrewOrchestrationDenied('Access denied')
        delegated=review_delegation(i,pl,principal_source,now_epoch=now_epoch)
        if delegated.policy_revision!=p.policy_revision or delegated.specialist_count!=3:
            raise CrewOrchestrationDenied('Access denied')
        def check():
            if (time.monotonic()-start)*1000>p.max_wall_ms or _read_policy(run_source,i.operation_ref,now_epoch)!=p:
                raise CrewOrchestrationDenied('Access denied')
            x=review_delegation(i,pl,principal_source,now_epoch=now_epoch)
            if x!=delegated:raise CrewOrchestrationDenied('Access denied')
        check()
        repo=review_repository(i,pl,tasks,principal_source,task_sources,repo_source,now_epoch=now_epoch)
        if type(repo) is not RepoReview or repo.repo_ref!=p.repo_ref or repo.revision!=p.repo_revision:
            raise CrewOrchestrationDenied('Access denied')
        check()
        sec=scan_offline_security(i,pl,tasks,principal_source,task_sources,repo_source,now_epoch=now_epoch)
        sec=_check_report(sec)
        if sec.repo_ref!=repo.repo_ref or sec.revision!=repo.revision or sec.inspection_count!=repo.inspection_count:
            raise CrewOrchestrationDenied('Access denied')
        check()
        comp=map_offline_compliance(i,pl,tasks,principal_source,task_sources,repo_source,
            now_epoch=now_epoch,observed_security=sec)
        comp=validate_report(comp)
        if comp.repo_ref!=repo.repo_ref or comp.revision!=repo.revision or comp.security_trace_sha256!=sec.trace_sha256:
            raise CrewOrchestrationDenied('Access denied')
        check()
        receipts=(
            StageReceipt(role='repository',stage='REPOSITORY_REVIEW',input_digest=delegated.operation_fingerprint,
                output_digest=repo.trace_sha256,evidence_count=repo.inspection_count,
                max_iterations=p.max_iterations_per_agent,token_ceiling=p.role_tokens[0],cost_ceiling_microusd=p.role_cost_microusd[0]),
            StageReceipt(role='security',stage='SECURITY_REVIEW',input_digest=repo.trace_sha256,
                output_digest=sec.trace_sha256,evidence_count=len(sec.findings),
                max_iterations=p.max_iterations_per_agent,token_ceiling=p.role_tokens[1],cost_ceiling_microusd=p.role_cost_microusd[1]),
            StageReceipt(role='compliance',stage='COMPLIANCE_REVIEW',input_digest=sec.trace_sha256,
                output_digest=comp.report_sha256,evidence_count=len(comp.mappings),
                max_iterations=p.max_iterations_per_agent,token_ceiling=p.role_tokens[2],cost_ceiling_microusd=p.role_cost_microusd[2]))
        for receipt in receipts:checked(receipt,StageReceipt)
        fp=_digest({'run':p.run_ref,'trace':p.trace_sha256,'repo':p.repo_ref,
            'revision':p.repo_revision,'policy':p.policy_revision,
            'stage_digest':[r.output_digest for r in receipts]})
        check()
        return checked(CrewReview(run_ref=p.run_ref,repo_ref=p.repo_ref,repo_revision=p.repo_revision,
              trace_sha256=p.trace_sha256,findings_count=len(sec.findings),
              mapping_count=len(comp.mappings),stage_receipts=receipts,
              combined_report_sha256=fp),CrewReview)
    except Exception as exc:
        raise CrewOrchestrationDenied('Access denied') from exc


def build_langgraph_review(*,builder_factory=None):
    """Real LangGraph source wiring; not a credentialed execution system.

    Nodes ONLY advance reference counters; actual specialists remain behind
    a separate protected boundary. Real dependency unavailable in this build.
    """
    try:
        if builder_factory is None:
            from langgraph.graph import StateGraph, START, END
            factory,start,end=StateGraph,START,END
        else:
            factory,start,end=builder_factory,'__start__','__end__'
        g=factory(GraphState)
        def repository(state):return {'next_stage':1,'stages_reviewed':1,'status':'REPOSITORY_REVIEWED'}
        def security(state):return {'next_stage':2,'stages_reviewed':2,'status':'SECURITY_REVIEWED'}
        def compliance(state):return {'next_stage':3,'stages_reviewed':3,'status':'COMPLIANCE_REVIEWED'}
        def finish(state):return {'status':'OFFLINE_REVIEW_COMPLETE'}
        for n,fn in [('repository',repository),('security',security),('compliance',compliance),('finish',finish)]:g.add_node(n,fn)
        g.add_edge(start,'repository')
        g.add_edge('repository','security')
        g.add_edge('security','compliance')
        g.add_edge('compliance','finish')
        g.add_edge('finish',end)
        return g.compile()
    except Exception as exc:
        raise CrewOrchestrationDenied('LangGraph runtime unavailable or denied') from exc


def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_CREW_COORDINATION_ONLY'}
