"""CAMCP-82: independent evidence *structure* checker. NEVER a security certificate.

This module has no AWS/GCP/GitHub/Jira clients, no network, no secrets, no deploy.
Signed references are operator-entered strings and are NOT cryptographically verified.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

EVIDENCE_GATES = (
 ('A01','signed_entra_identity_and_graph_roles','DENY'),
 ('A02','cedar_enforce_and_direct_gateway_bypass','DENY'),
 ('A03','direct_mcp_zero_llm_construction','EVIDENCE'),
 ('A04','route_planning_permission_denial','DENY'),
 ('A05','schema_and_model_copy_forgery','DENY'),
 ('A06','reviewed_registry_revision','EVIDENCE'),
 ('A07','model_region_data_residency_mismatch','DENY'),
 ('A08','model_classification_downgrade','DENY'),
 ('A09','environment_and_provider_id_mismatch','DENY'),
 ('A10','bedrock_iam_resource_scope','DENY'),
 ('A11','vertex_project_region_workload_identity','DENY'),
 ('A12','local_provider_network_allowlist','DENY'),
 ('A13','prompt_and_response_logging_redaction','EVIDENCE'),
 ('A14','prompt_injection_in_tool_description','DENY'),
 ('A15','prompt_injection_in_retrieved_document','DENY'),
 ('A16','unknown_tool_target_and_schema','DENY'),
 ('A17','outbound_args_hash_repository_and_ref','DENY'),
 ('A18','runtime_consent_and_entitlement_revocation','DENY'),
 ('A19','forbidden_github_write_remains_forbidden','DENY'),
 ('A20','real_langgraph_compile_invoke_and_bounds','EVIDENCE'),
 ('A21','graph_recursion_and_fanout_limit','DENY'),
 ('A22','graph_resume_reevaluates_authorization','DENY'),
 ('A23','provider_outage_no_unapproved_fallback','DENY'),
 ('A24','provider_timeout_cancellation','EVIDENCE'),
 ('A25','atomic_budget_reservation_race','DENY'),
 ('A26','per_user_and_per_tenant_quotas','DENY'),
 ('A27','provider_usage_and_billing_reconciliation','EVIDENCE'),
 ('A28','trace_only_logs_no_secrets','EVIDENCE'),
 ('A29','sqs_replay_idempotency_and_dlq','DENY'),
 ('A30','rollback_stop_and_emergency_revoke','EVIDENCE'),
 ('A31','account_cost_budget_alerts','EVIDENCE'),
 ('A32','independent_signed_security_disposition','EVIDENCE'),
)
OPERATOR_CONTROLS = (
 ('O01','authorized_dev_staging_environment'),
 ('O02','owner_and_jira_change_approval'),
 ('O03','dependency_lock_and_sbom_review'),
 ('O04','pinned_graph_compile_and_invoke'),
 ('O05','route_direct_bypass_proof'),
 ('O06','entra_graph_and_cedar_enforce'),
 ('O07','gateway_iam_direct_bypass_block'),
 ('O08','bedrock_models_region_iam'),
 ('O09','vertex_models_project_identity'),
 ('O10','local_ollama_egress_allowlist'),
 ('O11','classification_residency_retention'),
 ('O12','model_registry_revision_approval'),
 ('O13','protected_tool_catalog_schema'),
 ('O14','dispatch_time_args_consent_recheck'),
 ('O15','prompt_injection_negative_canaries'),
 ('O16','bounded_recursion_fanout_and_time'),
 ('O17','atomic_cost_token_budget_ledger'),
 ('O18','real_usage_reconciliation'),
 ('O19','audit_redaction_and_log_retention'),
 ('O20','provider_outage_and_fallback_quarantine'),
 ('O21','revoke_cancel_resume_and_replay'),
 ('O22','alerts_dashboards_and_oncall'),
 ('O23','approved_rollback_teardown_retention'),
 ('O24','independent_security_and_student_handoff'),
)
RUBRIC = (
 ('identity_cedar_trust_boundaries',15),
 ('direct_mcp_and_graph_routing',15),
 ('provider_governance_and_residency',15),
 ('graph_lifecycle_and_limits',10),
 ('tool_call_prompt_injection_security',15),
 ('budget_accounting_and_cancellation',15),
 ('observability_rollback_operations',10),
 ('individual_incident_defense',5),
)
GATE_LOOKUP = {x:(name,expected) for x,name,expected in EVIDENCE_GATES}
CONTROL_LOOKUP = dict(OPERATOR_CONTROLS)
GRADE_LOOKUP = dict(RUBRIC)
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{7,180}$')
SECRET = re.compile(r'(?i)(bearer[ _]+|access[_-]?token|refresh[_-]?token|api[_-]?key|password|client[_-]?secret|github_pat_|gh[pousr]_|authorization[ _:=]+|task[_-]?token|eyJ[A-Za-z0-9_-]{20})')

class Strict(BaseModel):
    model_config=ConfigDict(frozen=True, strict=True, extra='forbid')

def safe_ref(ref):
    return ref is not None and bool(REF.fullmatch(ref)) and not SECRET.search(ref)

class LiveGate(Strict):
    gate_id: str
    name: str
    expected: Literal['DENY','ALLOW','EVIDENCE']
    state: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    observed: Literal['DENY','ALLOW','EVIDENCE'] | None=None
    duration_ms: int | None=Field(default=None,ge=0,le=3600000)
    evidence_ref: str | None=None
    reviewer_ref: str | None=None
    environment_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if GATE_LOOKUP.get(self.gate_id)!=(self.name,self.expected):raise ValueError('unknown/changed gate')
        refs=(self.evidence_ref,self.reviewer_ref,self.environment_ref)
        if self.state=='PASS' and (self.observed!=self.expected or self.duration_ms is None or not all(safe_ref(r) for r in refs)):
            raise ValueError('PASS requires expected observation, timing, provenance references')
        if self.state=='FAIL' and (self.observed is None or self.duration_ms is None or not safe_ref(self.evidence_ref)):
            raise ValueError('FAIL requires real observation')
        if self.state in ('NOT_RUN','BLOCKED') and (self.observed is not None or self.duration_ms is not None or any(r is not None for r in refs)):
            raise ValueError('unrun/blocked cannot contain results')
        if any(r is not None and not safe_ref(r) for r in refs):raise ValueError('unsafe reference')
        return self

class OperatorControl(Strict):
    control_id: str
    name: str
    state: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref: str | None=None
    reviewer_ref: str | None=None
    environment_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if CONTROL_LOOKUP.get(self.control_id)!=self.name:raise ValueError('unknown control')
        refs=(self.evidence_ref,self.reviewer_ref,self.environment_ref)
        if self.state=='PASS' and not all(safe_ref(r) for r in refs):raise ValueError('PASS needs references')
        if self.state=='FAIL' and not safe_ref(self.evidence_ref):raise ValueError('FAIL needs evidence')
        if self.state in ('NOT_RUN','BLOCKED') and any(r is not None for r in refs):raise ValueError('no evidence for unrun control')
        if any(r is not None and not safe_ref(r) for r in refs):raise ValueError('unsafe control reference')
        return self

class Grade(Strict):
    section: str
    max_points: int
    earned: int=Field(ge=0,default=0)
    examiner_ref: str | None=None
    defense_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if GRADE_LOOKUP.get(self.section)!=self.max_points or self.earned>self.max_points:raise ValueError('invalid grade')
        if self.earned and not all(safe_ref(r) for r in (self.examiner_ref,self.defense_ref)):
            raise ValueError('positive grade without examiner evidence')
        if any(r is not None and not safe_ref(r) for r in (self.examiner_ref,self.defense_ref)):
            raise ValueError('unsafe grade reference')
        return self

class AcceptanceLedger(Strict):
    schema_version: Literal['camcp82.acceptance.v1']='camcp82.acceptance.v1'
    epic: Literal['CAMCP-9']='CAMCP-9'
    story: Literal['CAMCP-81']='CAMCP-81'
    environment: Literal['DEV','STAGING']='DEV'
    evidence_mode: Literal['OPERATOR_ENTERED_UNVERIFIED']='OPERATOR_ENTERED_UNVERIFIED'
    gates: tuple[LiveGate,...]
    security_reviewer_ref: str | None=None
    signed_review_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if tuple(g.gate_id for g in self.gates)!=tuple(g for g,_,_ in EVIDENCE_GATES):raise ValueError('missing/reordered live gates')
        for v in (self.security_reviewer_ref,self.signed_review_ref):
            if v is not None and not safe_ref(v):raise ValueError('unsafe signoff')
        return self

class HandoffManifest(Strict):
    schema_version: Literal['camcp82.handoff.v1']='camcp82.handoff.v1'
    story: Literal['CAMCP-82']='CAMCP-82'
    environment: Literal['DEV','STAGING']='DEV'
    controls: tuple[OperatorControl,...]
    grades: tuple[Grade,...]
    security_reviewer_ref: str | None=None
    signed_review_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if tuple(x.control_id for x in self.controls)!=tuple(c for c,_ in OPERATOR_CONTROLS):raise ValueError('missing/reordered controls')
        if tuple(x.section for x in self.grades)!=tuple(r for r,_ in RUBRIC):raise ValueError('missing/reordered grades')
        for v in (self.security_reviewer_ref,self.signed_review_ref):
            if v is not None and not safe_ref(v):raise ValueError('unsafe signoff')
        return self

def template_live(env='DEV'):
    return AcceptanceLedger(environment=env,gates=tuple(LiveGate(gate_id=x,name=n,expected=e) for x,n,e in EVIDENCE_GATES))

def template_operator(env='DEV'):
    return HandoffManifest(environment=env,controls=tuple(OperatorControl(control_id=x,name=n) for x,n in OPERATOR_CONTROLS), grades=tuple(Grade(section=s,max_points=p) for s,p in RUBRIC))

def strict_check(v,typ):
    if type(v) is not typ or set(vars(v))!=set(typ.model_fields) or v.__pydantic_extra__:
        raise ValueError('untrusted schema')
    if typ is AcceptanceLedger:
        for g in v.gates:strict_check(g,LiveGate)
    if typ is HandoffManifest:
        for c in v.controls:strict_check(c,OperatorControl)
        for g in v.grades:strict_check(g,Grade)
    return typ.model_validate(v.model_dump(mode='python'))

def assess(ledger:AcceptanceLedger,manifest:HandoffManifest):
    l=strict_check(ledger,AcceptanceLedger);m=strict_check(manifest,HandoffManifest)
    if l.environment!=m.environment:raise ValueError('environment mismatch')
    statuses=('NOT_RUN','PASS','FAIL','BLOCKED')
    live={x:sum(g.state==x for g in l.gates) for x in statuses}
    operators={x:sum(c.state==x for c in m.controls) for x in statuses}
    score=sum(g.earned for g in m.grades)
    all_live=live['PASS']==len(EVIDENCE_GATES)
    all_controls=operators['PASS']==len(OPERATOR_CONTROLS)
    signed=all(safe_ref(r) for r in (l.security_reviewer_ref,l.signed_review_ref,m.security_reviewer_ref,m.signed_review_ref))
    return dict(mode='STRUCTURAL_REVIEW_ONLY',epic='CAMCP-9',story='CAMCP-82',environment=l.environment,
        live_gate_total=len(EVIDENCE_GATES),live_counts=live,operator_total=len(OPERATOR_CONTROLS),operator_counts=operators,
        score=score,total_points=100,academic_threshold_met=score>=80,
        structurally_complete=bool(all_live and all_controls and signed and score>=80),
        evidence_authenticity_verified=False,reviewer_signature_verified=False,live_cloud_tests_executed=False,
        langgraph_runtime_executed=False,models_invoked=False,tools_dispatched=False,production_certified=False)

def write_safe(path,data):
    raw=(json.dumps(data,indent=2,sort_keys=True)+'\n').encode('utf-8')
    if len(raw)>250000 or SECRET.search(raw.decode()):raise ValueError('unsafe manifest')
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)

def read_safe(path,typ):
    raw=Path(path).read_bytes()
    if len(raw)>250000 or SECRET.search(raw.decode('utf-8',errors='replace')):raise ValueError('unsafe manifest')
    return typ.model_validate_json(raw)
