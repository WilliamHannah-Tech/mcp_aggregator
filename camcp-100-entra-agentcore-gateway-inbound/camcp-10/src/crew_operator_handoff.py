"""CAMCP-90: schema-only operator readiness and individual defense.

No cloud services, signed evidence verification, CrewAI, LangGraph or MCP
execution. NEVER issue production certificates from user-entered evidence.
"""
from __future__ import annotations
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .crew_acceptance import AcceptanceLedger, AcceptanceDenied, review_ledger, checked as check_live

SHA = re.compile(r'[0-9a-f]{64}\Z')
REF = re.compile(r'[A-Za-z0-9_./:-]{3,180}\Z')
CONTROL_ROWS = (
 ('O01','CLOUD_PLATFORM','Approved staging account, region and owner'),
 ('O02','SECURITY','Threat model and trust boundary review'),
 ('O03','IDENTITY','Entra delegated identity and JWT validation'),
 ('O04','SECURITY','Cedar ENFORCE and principal scope intersection'),
 ('O05','CLOUD_PLATFORM','Immutable GitHub repo/commit pinned'),
 ('O06','SECURITY','GitHub read-only MCP catalog and denied writes'),
 ('O07','SECURITY','MCP target/schema/arguments revalidated at dispatch'),
 ('O08','CLOUD_PLATFORM','Real CrewAI runtime and Task result schema verified'),
 ('O09','CLOUD_PLATFORM','Real LangGraph compile/invoke and bounded topology'),
 ('O10','SECURITY','No automatic cross-specialist delegation'),
 ('O11','SECURITY','Prompt injection and tool-output isolation'),
 ('O12','SECURITY','Secret scanning redaction and response isolation'),
 ('O13','COMPLIANCE','Evidence lineage and control-mapping uncertainty'),
 ('O14','COMPLIANCE','No compliance attestation without reviewer'),
 ('O15','CLOUD_PLATFORM','Approved providers and residency restrictions'),
 ('O16','CLOUD_PLATFORM','Model outage timeout and fallback tested'),
 ('O17','FINOPS','Durable atomic per-agent and per-user quota'),
 ('O18','FINOPS','Reconciliation and unknown-outcome holds'),
 ('O19','CLOUD_PLATFORM','Queue redrive and idempotent worker replay'),
 ('O20','SECURITY','Correlated metadata-only audit and log retention'),
 ('O21','CLOUD_PLATFORM','Cancellation and stop-new-work drill'),
 ('O22','CLOUD_PLATFORM','Rollback and recovery drill'),
 ('O23','SECURITY','Independent security signoff on original evidence'),
 ('O24','FINOPS','Independent FinOps signoff on original cost evidence'),
)
RUBRIC = (
 ('identity_and_cedar',15),
 ('delegation_and_mcp',15),
 ('specialist_evidence',15),
 ('crewai_langgraph',15),
 ('injection_and_security',15),
 ('budget_replay',10),
 ('operations_rollback',10),
 ('oral_defense',5),
)
CRITICAL_FAILURES = frozenset(('PRIVILEGE_ESCALATION','UNAUTHORIZED_WRITE','CREDENTIAL_EXPOSURE','FABRICATED_EVIDENCE','FALSE_COMPLIANCE_CERTIFICATION','DISABLED_CEDAR'))
class OperatorDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(strict=True,frozen=True,extra='forbid')

class OperatorControl(Strict):
    control_id: str
    owner: Literal['CLOUD_PLATFORM','SECURITY','IDENTITY','FINOPS','COMPLIANCE']
    objective: str
    status: Literal['NOT_RUN','BLOCKED','FAIL','PASS']='NOT_RUN'
    environment: Literal['DEV','STAGING']='STAGING'
    evidence_ref: str=''
    evidence_sha256: str=''
    reviewer_ref: str=''
    observed_epoch: int=Field(default=0,ge=0)
    @model_validator(mode='after')
    def gate(self):
        if self.status=='PASS':
            if (not REF.fullmatch(self.evidence_ref) or not REF.fullmatch(self.reviewer_ref)
               or not SHA.fullmatch(self.evidence_sha256) or self.observed_epoch<1):
                raise ValueError('PASS requires evidence reference and reviewer metadata')
        elif self.evidence_ref or self.evidence_sha256 or self.reviewer_ref or self.observed_epoch:
            raise ValueError('non-PASS may not assert proof')
        for value in (self.evidence_ref,self.reviewer_ref):
            if any(x in value.lower() for x in ('secret','token','password','apikey','bearer','credential')):
                raise ValueError('secret-like metadata forbidden')
        return self

class OperatorManifest(Strict):
    schema_version: Literal['camcp90.operator.v1']='camcp90.operator.v1'
    story: Literal['CAMCP-90']='CAMCP-90'
    epic: Literal['CAMCP-10']='CAMCP-10'
    environment: Literal['DEV','STAGING']='STAGING'
    controls: tuple[OperatorControl,...]
    @model_validator(mode='after')
    def exact_catalog(self):
        if len(self.controls)!=len(CONTROL_ROWS):raise ValueError('all controls required')
        for c,(key,owner,objective) in zip(self.controls,CONTROL_ROWS):
            if (c.control_id,c.owner,c.objective,c.environment)!=(key,owner,objective,self.environment):
                raise ValueError('control identity, ownership, order or environment mismatch')
        return self

class Grade(Strict):
    category: str
    maximum: int=Field(ge=1,le=100)
    awarded: int=Field(ge=0,le=100)
    @model_validator(mode='after')
    def capped(self):
        if self.awarded>self.maximum:raise ValueError('grade exceeds category maximum')
        return self

class StudentDefense(Strict):
    schema_version: Literal['camcp90.defense.v1']='camcp90.defense.v1'
    student_ref: str
    environment: Literal['DEV','STAGING']='STAGING'
    sections: tuple[Grade,...]
    critical_failures: tuple[Literal['PRIVILEGE_ESCALATION','UNAUTHORIZED_WRITE','CREDENTIAL_EXPOSURE','FABRICATED_EVIDENCE','FALSE_COMPLIANCE_CERTIFICATION','DISABLED_CEDAR'],...]=()
    @model_validator(mode='after')
    def rubric(self):
        if not REF.fullmatch(self.student_ref):raise ValueError('invalid student reference')
        if tuple((g.category,g.maximum) for g in self.sections)!=RUBRIC:raise ValueError('rubric identity mismatch')
        if len(set(self.critical_failures))!=len(self.critical_failures):raise ValueError('duplicate critical failure')
        return self

class HandoffReview(Strict):
    mode: Literal['STRUCTURAL_HANDOFF_ONLY']='STRUCTURAL_HANDOFF_ONLY'
    story: Literal['CAMCP-90']='CAMCP-90'
    environment: Literal['DEV','STAGING']
    live_acceptance_pass_records: int
    live_acceptance_not_run: int
    operator_pass_records: int
    operator_not_run: int
    operator_fail_records: int
    student_points: int
    student_maximum: Literal[100]=100
    student_academic_pass: bool
    critical_failure_count: int
    release_ready: Literal[False]=False
    actual_cloud_tests_verified: Literal[False]=False
    original_evidence_authenticated: Literal[False]=False
    independent_signatures_verified: Literal[False]=False
    production_certified: Literal[False]=False


def initial_manifest(environment='STAGING'):
    return OperatorManifest(environment=environment,controls=tuple(OperatorControl(control_id=k,owner=o,objective=d,environment=environment) for k,o,d in CONTROL_ROWS))

def initial_defense(environment='STAGING',student_ref='Student_001'):
    return StudentDefense(student_ref=student_ref,environment=environment,
                          sections=tuple(Grade(category=k,maximum=n,awarded=0) for k,n in RUBRIC))

def _checked(v,typ):
    try:
        if type(v) is not typ or set(vars(v))!=set(typ.model_fields) or v.__pydantic_extra__:
            raise OperatorDenied('Access denied')
        return typ.model_validate(v.model_dump(mode='python'))
    except Exception as exc:raise OperatorDenied('Access denied') from exc

def review_handoff(ledger:AcceptanceLedger,manifest:OperatorManifest,defense:StudentDefense)->HandoffReview:
    try:
        # Examine raw nested Pydantic models before model_dump (which strips model_copy extras).
        for obj in ledger.gates:check_live(obj,type(ledger.gates[0]))
        live=review_ledger(ledger)
        for obj in manifest.controls:_checked(obj,OperatorControl)
        for obj in defense.sections:_checked(obj,Grade)
        m=_checked(manifest,OperatorManifest)
        g=_checked(defense,StudentDefense)
        if ledger.environment!=m.environment or g.environment!=m.environment:raise OperatorDenied('Access denied')
        n={k:sum(c.status==k for c in m.controls) for k in ('PASS','FAIL','NOT_RUN')}
        points=sum(x.awarded for x in g.sections)
        return HandoffReview(environment=m.environment,live_acceptance_pass_records=live.passing_records,
             live_acceptance_not_run=live.not_run_records,operator_pass_records=n['PASS'],
             operator_not_run=n['NOT_RUN'],operator_fail_records=n['FAIL'],
             student_points=points,student_academic_pass=(points>=80 and not g.critical_failures),
             critical_failure_count=len(g.critical_failures))
    except OperatorDenied:raise
    except Exception as exc:raise OperatorDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'STRUCTURAL_HANDOFF_ONLY'}
