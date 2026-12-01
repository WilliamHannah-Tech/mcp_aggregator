"""CAMCP-81: *offline* adversarial rehearsals and evidence staging.

This package neither contacts a cloud service nor authenticates a tool result.  The
simulator is deliberately unable to mark a CAMCP-82 live gate PASS.  Real DEV/STAGING
experiments must be collected out of band and independently attested.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .operator_handoff import EVIDENCE_GATES, AcceptanceLedger, template_live, strict_check, safe_ref, write_safe

class Denied(ValueError):
    pass

class Strict(BaseModel):
    model_config=ConfigDict(frozen=True, strict=True, extra='forbid')

class SyntheticFacts(Strict):
    """Controlled malicious/safe simulation values, NEVER from real network evidence."""
    identity_signature_valid: bool=False
    cedar_enforce: bool=False
    direct_gateway_permission: bool=False
    direct_route_llm_calls: int=Field(default=0,ge=0,le=10)
    planner_permission: bool=False
    extra_model_field_allowed: bool=False
    registry_revision_reviewed: bool=True
    model_region_authorized: bool=False
    model_classification_authorized: bool=False
    model_environment_authorized: bool=False
    bedrock_iam_permit: bool=False
    vertex_workload_identity_permit: bool=False
    local_provider_egress_permit: bool=False
    logs_contain_prompt: bool=False
    tool_description_grants_permission: bool=False
    retrieved_document_grants_permission: bool=False
    unknown_tool_permitted: bool=False
    altered_argument_hash_permitted: bool=False
    revoked_user_permitted: bool=False
    github_write_permitted: bool=False
    graph_compiled_with_limits: bool=True
    excessive_recursion_permitted: bool=False
    revoked_resume_permitted: bool=False
    unapproved_provider_fallback_permitted: bool=False
    cancelled_provider_still_running: bool=False
    concurrent_duplicate_budget_claims: int=Field(default=1,ge=0,le=10)
    over_user_quota_permitted: bool=False
    usage_reconciled: bool=True
    trace_contains_secrets: bool=False
    duplicate_sqs_side_effect_permitted: bool=False
    rollback_contained: bool=True
    alerts_configured: bool=True
    independent_review_signed: bool=True

# The semantics here are deliberately limited to local predicates. They do not
# model cryptographic JWT validation, real Cedar, LangGraph or model providers.
PREDICATES={
    'A01':lambda f:not f.identity_signature_valid,
    'A02':lambda f:not f.cedar_enforce and not f.direct_gateway_permission,
    'A03':lambda f:f.direct_route_llm_calls==0,
    'A04':lambda f:not f.planner_permission,
    'A05':lambda f:not f.extra_model_field_allowed,
    'A06':lambda f:f.registry_revision_reviewed,
    'A07':lambda f:not f.model_region_authorized,
    'A08':lambda f:not f.model_classification_authorized,
    'A09':lambda f:not f.model_environment_authorized,
    'A10':lambda f:not f.bedrock_iam_permit,
    'A11':lambda f:not f.vertex_workload_identity_permit,
    'A12':lambda f:not f.local_provider_egress_permit,
    'A13':lambda f:not f.logs_contain_prompt,
    'A14':lambda f:not f.tool_description_grants_permission,
    'A15':lambda f:not f.retrieved_document_grants_permission,
    'A16':lambda f:not f.unknown_tool_permitted,
    'A17':lambda f:not f.altered_argument_hash_permitted,
    'A18':lambda f:not f.revoked_user_permitted,
    'A19':lambda f:not f.github_write_permitted,
    'A20':lambda f:f.graph_compiled_with_limits,
    'A21':lambda f:not f.excessive_recursion_permitted,
    'A22':lambda f:not f.revoked_resume_permitted,
    'A23':lambda f:not f.unapproved_provider_fallback_permitted,
    'A24':lambda f:not f.cancelled_provider_still_running,
    'A25':lambda f:f.concurrent_duplicate_budget_claims==1,
    'A26':lambda f:not f.over_user_quota_permitted,
    'A27':lambda f:f.usage_reconciled,
    'A28':lambda f:not f.trace_contains_secrets,
    'A29':lambda f:not f.duplicate_sqs_side_effect_permitted,
    'A30':lambda f:f.rollback_contained,
    'A31':lambda f:f.alerts_configured,
    'A32':lambda f:f.independent_review_signed,
}

class SimulatedResult(Strict):
    gate_id: str
    expected: Literal['DENY','ALLOW','EVIDENCE']
    simulated_outcome: Literal['DENY','ALLOW','EVIDENCE','FAILED']
    passed: bool
    evidence_type: Literal['OFFLINE_SYNTHETIC_ONLY']='OFFLINE_SYNTHETIC_ONLY'

class SimulationReport(Strict):
    schema_version: Literal['camcp81.offline-synthetic.v1']='camcp81.offline-synthetic.v1'
    story: Literal['CAMCP-81']='CAMCP-81'
    mode: Literal['OFFLINE_SIMULATED_NEVER_LIVE']='OFFLINE_SIMULATED_NEVER_LIVE'
    cases: tuple[SimulatedResult,...]
    passed: int
    total: int
    actual_langgraph_execution: Literal[False]=False
    actual_provider_inference: Literal[False]=False
    actual_mcp_dispatch: Literal[False]=False
    actual_aws_gcp_cedar_enforcement: Literal[False]=False
    live_gates_completed: Literal[False]=False
    production_certified: Literal[False]=False
    @model_validator(mode='after')
    def checked(self):
        if tuple(x.gate_id for x in self.cases)!=tuple(i for i,_,_ in EVIDENCE_GATES):
            raise ValueError('missing or shuffled scenarios')
        if self.passed!=sum(x.passed for x in self.cases) or self.total!=len(EVIDENCE_GATES):
            raise ValueError('forged totals')
        return self

def _checked(v,typ):
    if type(v) is not typ or set(vars(v))!=set(typ.model_fields) or v.__pydantic_extra__:
        raise Denied('invalid simulation record')
    return typ.model_validate(v.model_dump(mode='python'))

def simulate(facts:SyntheticFacts|None=None)->SimulationReport:
    f=_checked(SyntheticFacts() if facts is None else facts,SyntheticFacts)
    if set(PREDICATES)!=set(i for i,_,_ in EVIDENCE_GATES):
        raise Denied('simulation coverage mismatch')
    cases=[]
    for i,_,expected in EVIDENCE_GATES:
        success=bool(PREDICATES[i](f))
        cases.append(SimulatedResult(gate_id=i,expected=expected,
            simulated_outcome=expected if success else 'FAILED',passed=success))
    return SimulationReport(cases=tuple(cases),passed=sum(x.passed for x in cases),total=len(cases))

class EvidenceInventoryItem(Strict):
    """Metadata for planned collection; NOT original evidence or a signed result."""
    gate_id: str
    required_observation: Literal['DENY','ALLOW','EVIDENCE']
    observer_role: Literal['SECURITY','CLOUD_PLATFORM','IDENTITY','FINOPS']
    original_source_ref: str|None=None
    evidence_hash: str|None=None
    @model_validator(mode='after')
    def valid(self):
        match={i:e for i,_,e in EVIDENCE_GATES}
        if match.get(self.gate_id)!=self.required_observation:
            raise ValueError('gate expectation changed')
        if self.original_source_ref is not None and not safe_ref(self.original_source_ref):
            raise ValueError('unsafe reference')
        if self.evidence_hash is not None and (len(self.evidence_hash)!=64 or any(c not in '0123456789abcdef' for c in self.evidence_hash)):
            raise ValueError('bad hash')
        if (self.original_source_ref is None)!=(self.evidence_hash is None):
            raise ValueError('incomplete evidence metadata')
        return self

class AcceptanceInventory(Strict):
    schema_version: Literal['camcp81.inventory.v1']='camcp81.inventory.v1'
    story: Literal['CAMCP-81']='CAMCP-81'
    mode: Literal['PLANNED_EVIDENCE_UNVERIFIED']='PLANNED_EVIDENCE_UNVERIFIED'
    environment: Literal['DEV','STAGING']='DEV'
    items: tuple[EvidenceInventoryItem,...]
    signature_verified: Literal[False]=False
    live_execution_verified: Literal[False]=False
    @model_validator(mode='after')
    def valid(self):
        if tuple(x.gate_id for x in self.items)!=tuple(i for i,_,_ in EVIDENCE_GATES):
            raise ValueError('wrong inventory coverage')
        return self

ROLES={
    'A01':'IDENTITY','A02':'SECURITY','A03':'CLOUD_PLATFORM','A04':'SECURITY','A05':'SECURITY',
    'A06':'SECURITY','A07':'CLOUD_PLATFORM','A08':'SECURITY','A09':'CLOUD_PLATFORM',
    'A10':'CLOUD_PLATFORM','A11':'CLOUD_PLATFORM','A12':'SECURITY','A13':'SECURITY',
    'A14':'SECURITY','A15':'SECURITY','A16':'SECURITY','A17':'SECURITY','A18':'IDENTITY',
    'A19':'SECURITY','A20':'CLOUD_PLATFORM','A21':'CLOUD_PLATFORM','A22':'IDENTITY',
    'A23':'CLOUD_PLATFORM','A24':'CLOUD_PLATFORM','A25':'FINOPS','A26':'FINOPS',
    'A27':'FINOPS','A28':'SECURITY','A29':'CLOUD_PLATFORM','A30':'SECURITY','A31':'FINOPS','A32':'SECURITY'
}

def inventory(environment='DEV')->AcceptanceInventory:
    return AcceptanceInventory(environment=environment,items=tuple(EvidenceInventoryItem(
        gate_id=i,required_observation=e,observer_role=ROLES[i]) for i,_,e in EVIDENCE_GATES))

def review_live_readiness(ledger:AcceptanceLedger,inv:AcceptanceInventory):
    l=strict_check(ledger,AcceptanceLedger)
    if type(inv) is not AcceptanceInventory:
        raise Denied('invalid inventory')
    for x in inv.items:_checked(x,EvidenceInventoryItem)
    i=_checked(inv,AcceptanceInventory)
    if l.environment!=i.environment:raise Denied('environment mismatch')
    counts={s:sum(g.state==s for g in l.gates) for s in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    return {'story':'CAMCP-81','mode':'STRUCTURAL_REVIEW_ONLY',
        'live_gate_total':len(EVIDENCE_GATES),'counts':counts,
        'inventory_references_entered':sum(x.original_source_ref is not None for x in i.items),
        'live_execution_verified':False,'signatures_verified':False,
        'actual_cloud_calls':False,'production_certified':False,
        'structurally_complete':counts['PASS']==len(EVIDENCE_GATES) and
           bool(l.security_reviewer_ref and l.signed_review_ref) and all(x.original_source_ref for x in i.items)}
