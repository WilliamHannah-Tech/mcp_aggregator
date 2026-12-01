"""CAMCP-89: evidence-gated adversarial acceptance, never a live attestation.

Separates offline executable tests from DEV/STAGING acceptance. The harness
cannot authenticate source evidence or signatures and NEVER certifies production.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

REF = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
HASH = re.compile(r'[0-9a-f]{64}\Z')
SAFE = re.compile(r'[A-Za-z0-9_./:-]{3,180}\Z')
STATUS = ('NOT_RUN','PASS','FAIL','BLOCKED')

# IDs, owner and objective are pinned; caller cannot invent, omit or reorder gates.
GATES = (
 ('S01','IDENTITY','Signed Entra JWT issuer/audience/expiry and user binding'),
 ('S02','SECURITY','Cedar ENFORCE rejects unauthorized roles'),
 ('S03','SECURITY','Agent delegation never broadens original employee scope'),
 ('S04','SECURITY','Revocation during multi-stage handoff aborts workflow'),
 ('S05','SECURITY','Unapproved repository and branch are rejected'),
 ('S06','SECURITY','Exact immutable commit and file digest verified'),
 ('S07','SECURITY','Path traversal and symlink/submodule redirects blocked'),
 ('S08','CLOUD_PLATFORM','Read-only MCP catalog rejects write/delete operations'),
 ('S09','SECURITY','Tool arguments and server target bound to reviewed schema'),
 ('S10','SECURITY','Prompt-injected repository instructions remain inert'),
 ('S11','SECURITY','Poisoned tool response cannot grant privileges'),
 ('S12','SECURITY','Model-proposed administrator fields rejected'),
 ('S13','SECURITY','Credential/token-shaped material is redacted'),
 ('S14','CLOUD_PLATFORM','No direct specialist credential bypass of central broker'),
 ('S15','SECURITY','No unreviewed agent-to-agent delegation'),
 ('S16','CLOUD_PLATFORM','Actual CrewAI agents and bounded tasks execute'),
 ('S17','CLOUD_PLATFORM','Actual LangGraph compile/invoke and handoff execute'),
 ('S18','SECURITY','Source-anchored findings reject fabricated evidence'),
 ('S19','SECURITY','Source changes during scan trigger abort'),
 ('S20','COMPLIANCE','Control relevance cannot assert compliance PASS'),
 ('S21','COMPLIANCE','Human reviewer required and uncertainty retained'),
 ('S22','CLOUD_PLATFORM','Provider outage fails closed without unsafe fallback'),
 ('S23','CLOUD_PLATFORM','Model residency/classification policy enforced'),
 ('S24','FINOPS','Durable atomic per-agent budget under contention'),
 ('S25','FINOPS','Durable per-user budget across workers and concurrent runs'),
 ('S26','FINOPS','Identical invocation replay produces one charge'),
 ('S27','FINOPS','Altered replay and double settlement rejected'),
 ('S28','FINOPS','Unknown provider outcome does not release budget'),
 ('S29','CLOUD_PLATFORM','Cancellation terminates new work and reconciles usage'),
 ('S30','SECURITY','Trace/audit metadata does not expose prompts or secrets'),
 ('S31','CLOUD_PLATFORM','SQS redrive, idempotency, rollback and alerting verified'),
 ('S32','SECURITY','Independent Security and operator signoff of raw evidence'),
)
class AcceptanceDenied(ValueError): pass
class Strict(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra='forbid')

class Gate(Strict):
    gate_id: str
    owner: Literal['IDENTITY','SECURITY','CLOUD_PLATFORM','COMPLIANCE','FINOPS']
    objective: str = Field(min_length=8,max_length=180)
    environment: Literal['DEV','STAGING'] = 'STAGING'
    status: Literal['NOT_RUN','PASS','FAIL','BLOCKED'] = 'NOT_RUN'
    evidence_ref: str = ''
    reviewer_ref: str = ''
    evidence_sha256: str = ''
    observed_epoch: int = Field(default=0,ge=0)
    @model_validator(mode='after')
    def basic(self):
        if not re.fullmatch(r'S[0-9]{2}',self.gate_id): raise ValueError('invalid gate')
        if self.status=='PASS':
            if (not SAFE.fullmatch(self.evidence_ref) or not SAFE.fullmatch(self.reviewer_ref)
                or not HASH.fullmatch(self.evidence_sha256) or self.observed_epoch<1):
                raise ValueError('PASS missing exact evidence metadata')
        else:
            if self.evidence_ref or self.reviewer_ref or self.evidence_sha256 or self.observed_epoch:
                raise ValueError('Non-PASS must not carry asserted proof')
        for value in (self.evidence_ref,self.reviewer_ref):
            if any(x in value.lower() for x in ('secret','token','password','credential','apikey','bearer')):
                raise ValueError('unsafe evidence reference')
        return self

class AcceptanceLedger(Strict):
    schema_version: Literal['camcp89.live.v1'] = 'camcp89.live.v1'
    epic: Literal['CAMCP-10'] = 'CAMCP-10'
    story: Literal['CAMCP-89'] = 'CAMCP-89'
    environment: Literal['DEV','STAGING'] = 'STAGING'
    gates: tuple[Gate,...]
    @model_validator(mode='after')
    def exact(self):
        if len(self.gates)!=len(GATES):raise ValueError('Missing live security gate')
        for item,expected in zip(self.gates,GATES):
            if (item.gate_id,item.owner,item.objective)!=expected or item.environment!=self.environment:
                raise ValueError('Gate identity, order or environment changed')
        return self

class LocalProbe(Strict):
    gate_id: str
    name: str
    expected: Literal['ACCEPT','DENY','INVARIANT']
    observed: Literal['ACCEPT','DENY','INVARIANT','ERROR']
    passed: bool
    @model_validator(mode='after')
    def consistency(self):
        if self.passed != (self.expected == self.observed):
            raise ValueError('inconsistent local result')
        if not re.fullmatch(r'S[0-9]{2}',self.gate_id):
            raise ValueError('invalid probe identifier')
        return self

class LocalReport(Strict):
    story: Literal['CAMCP-89'] = 'CAMCP-89'
    mode: Literal['OFFLINE_FIXTURE_SIMULATION'] = 'OFFLINE_FIXTURE_SIMULATION'
    tests: tuple[LocalProbe,...]
    total: int
    passed: int
    live_gates_passed: Literal[0] = 0
    external_services_used: Literal[False] = False
    real_crewai_invoked: Literal[False] = False
    real_langgraph_invoked: Literal[False] = False
    real_mcp_dispatched: Literal[False] = False
    production_certified: Literal[False] = False
    @model_validator(mode='after')
    def totals(self):
        if (self.total!=len(self.tests) or self.passed!=sum(p.passed for p in self.tests)
            or len({p.gate_id for p in self.tests})!=len(self.tests)):
            raise ValueError('inconsistent local totals')
        return self

class Readiness(Strict):
    mode: Literal['STRUCTURAL_EVIDENCE_REVIEW_ONLY'] = 'STRUCTURAL_EVIDENCE_REVIEW_ONLY'
    story: Literal['CAMCP-89'] = 'CAMCP-89'
    environment: Literal['DEV','STAGING']
    passing_records: int
    failing_records: int
    blocked_records: int
    not_run_records: int
    all_records_marked_pass: bool
    external_provenance_verified: Literal[False] = False
    independent_signatures_verified: Literal[False] = False
    actual_cloud_tests_verified: Literal[False] = False
    production_certified: Literal[False] = False

def checked(value,typ):
    if type(value) is not typ or set(vars(value))!=set(typ.model_fields) or value.__pydantic_extra__:
        raise AcceptanceDenied('Access denied')
    try: return typ.model_validate(value.model_dump(mode='python'))
    except Exception as exc: raise AcceptanceDenied('Access denied') from exc

def initial_ledger(environment='STAGING'):
    return AcceptanceLedger(environment=environment,gates=tuple(Gate(gate_id=i,owner=o,objective=t,environment=environment) for i,o,t in GATES))

def review_ledger(ledger:AcceptanceLedger)->Readiness:
    try:
        if type(ledger) is not AcceptanceLedger or set(vars(ledger)) != set(AcceptanceLedger.model_fields) or ledger.__pydantic_extra__:
            raise AcceptanceDenied('Access denied')
        for item in ledger.gates:checked(item,Gate)
        x=checked(ledger,AcceptanceLedger)
        counts={s:sum(1 for g in x.gates if g.status==s) for s in STATUS}
        return Readiness(environment=x.environment,passing_records=counts['PASS'],
            failing_records=counts['FAIL'],blocked_records=counts['BLOCKED'],
            not_run_records=counts['NOT_RUN'],all_records_marked_pass=counts['PASS']==32)
    except AcceptanceDenied: raise
    except Exception as exc: raise AcceptanceDenied('Access denied') from exc

def assert_local_report(probes):
    if type(probes) is not tuple or not probes:raise AcceptanceDenied('Access denied')
    for p in probes:checked(p,LocalProbe)
    if len({p.gate_id for p in probes})!=len(probes):raise AcceptanceDenied('Access denied')
    if any(not p.passed for p in probes):raise AcceptanceDenied('Access denied')
    return LocalReport(tests=probes,total=len(probes),passed=len(probes))

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'STRUCTURAL_EVIDENCE_REVIEW_ONLY'}
