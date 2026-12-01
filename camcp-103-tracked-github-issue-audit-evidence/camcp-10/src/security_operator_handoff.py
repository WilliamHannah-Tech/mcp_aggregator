"""CAMCP-98: offline operator readiness, fixed student defense, and non-certifying handoff.

All records here are self-reported. This module never authenticates original cloud
logs or independent signatures and can never approve deployment.
"""
from __future__ import annotations
from typing import Literal
import re
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.independent_acceptance import AcceptanceBundle, review_bundle

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z0-9_./:-]{5,180}\Z')
BAD=('bearer','password','secret','private_key','access_token','credential','apikey')
# The O01..O24 catalog is pinned: operator-written entries cannot change its meaning.
CONTROL_ROWS=(
 ('O01','CLOUD_PLATFORM','Approved DEV/STAGING isolation, inventory, owners and change window'),
 ('O02','SECURITY','Pinned source revision, dependency manifest and threat model'),
 ('O03','IDENTITY','Entra issuer, audience, JWT, JWKS and user tenant validation'),
 ('O04','IDENTITY','Delegated consent, revocation and outbound resource token proof'),
 ('O05','SECURITY','Cedar ENFORCE decision with original principal and policy revision'),
 ('O06','SECURITY','Central MCP broker only; direct GitHub bypass control or documented risk'),
 ('O07','SECURITY','GitHub MCP /readonly and unauthorized write/delete/admin denied'),
 ('O08','DATA_GOVERNANCE','Authoritative E7 cloud/onprem classification and downgrade denial'),
 ('O09','DATA_GOVERNANCE','E8/E9 onprem-only model, tool and fallback network proof'),
 ('O10','DATA_GOVERNANCE','E8/E9 storage, log, queue, cache, backup and telemetry proof'),
 ('O11','SECURITY','Prompt-injection and malicious MCP description quarantine'),
 ('O12','SECURITY','Revoke user mid-graph; stop new tool actions and redrive'),
 ('O13','AUDIT','Correlated user agent policy trace MCP target and action audit'),
 ('O14','AUDIT','Redaction and metadata-only log leak resistance'),
 ('O15','AUDIT','Original producer event receipts and independently verified chain head'),
 ('O16','AUDIT','KMS, CloudTrail, retention and real immutable export controls'),
 ('O17','RESILIENCE','Cedar, broker, MCP, model and identity provider outage drills'),
 ('O18','RESILIENCE','SQS redrive, DLQ and durable cross-worker idempotency'),
 ('O19','FINOPS','Atomic per-user/run/agent budgets and unknown-outcome reconciliation'),
 ('O20','RESILIENCE','Cancellation, queue drain, recovery time and safe rollback'),
 ('O21','CLOUD_PLATFORM','Monitoring alerts, incident response and restoration validated'),
 ('O22','SECURITY','Independent original cloud evidence and bypass adjudication'),
 ('O23','DATA_GOVERNANCE','Independent egress and classification signoff'),
 ('O24','CLOUD_PLATFORM','Independent final release authority and unresolved blockers logged'),
)
RUBRIC=(
 ('identity_jwt_consent',15),('cedar_mcp_broker',15),('e7_e8_e9_egress',20),
 ('audit_provenance_and_privacy',15),('revocation_and_injection',15),
 ('sqs_faults_and_cost',10),('incident_rollback',5),('oral_defense',5)
)
assert len(CONTROL_ROWS)==24 and sum(x[1] for x in RUBRIC)==100
CRITICAL=('UNAUTHORIZED_MCP_WRITE','JWT_CEDAR_BYPASS','E8_E9_EGRESS','TOKEN_OR_PROMPT_LEAK',
          'FABRICATED_EVIDENCE','UNSAFE_REPLAY_EFFECT','FALSE_RELEASE_CERTIFICATION')

class HandoffDenied(ValueError):pass
class Strict(BaseModel):
    model_config=ConfigDict(strict=True,frozen=True,extra='forbid')

class Control(Strict):
    control_id:str
    owner:Literal['CLOUD_PLATFORM','SECURITY','IDENTITY','DATA_GOVERNANCE','AUDIT','RESILIENCE','FINOPS']
    objective:str
    environment:Literal['DEV','STAGING']='STAGING'
    status:Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref:str=''
    evidence_sha256:str=''
    reviewer_ref:str=''
    observed_epoch:int=Field(default=0,ge=0)
    @model_validator(mode='after')
    def evidence(self):
        if self.status=='PASS':
            if (not REF.fullmatch(self.evidence_ref) or not SHA.fullmatch(self.evidence_sha256)
                or not REF.fullmatch(self.reviewer_ref) or self.observed_epoch<1):
                raise ValueError('PASS lacks evidence')
        elif any((self.evidence_ref,self.evidence_sha256,self.reviewer_ref,self.observed_epoch)):
            raise ValueError('non-PASS cannot claim evidence')
        if any(x in value.lower() for value in (self.evidence_ref,self.reviewer_ref) for x in BAD):
            raise ValueError('unsafe metadata')
        return self

class OperatorManifest(Strict):
    schema_version:Literal['camcp98.operator.v1']='camcp98.operator.v1'
    story:Literal['CAMCP-98']='CAMCP-98'
    environment:Literal['DEV','STAGING']='STAGING'
    controls:tuple[Control,...]
    @model_validator(mode='after')
    def exact(self):
        if len(self.controls)!=24:raise ValueError('missing operator control')
        for x,(key,owner,objective) in zip(self.controls,CONTROL_ROWS):
            if (x.control_id,x.owner,x.objective,x.environment)!=(key,owner,objective,self.environment):
                raise ValueError('operator control drift')
        return self

class Grade(Strict):
    category:str
    maximum:int=Field(ge=1,le=100)
    awarded:int=Field(ge=0,le=100)
    @model_validator(mode='after')
    def capped(self):
        if self.awarded>self.maximum:raise ValueError('award over maximum')
        return self

class Defense(Strict):
    schema_version:Literal['camcp98.defense.v1']='camcp98.defense.v1'
    student_ref:str
    environment:Literal['DEV','STAGING']='STAGING'
    sections:tuple[Grade,...]
    critical_failures:tuple[Literal['UNAUTHORIZED_MCP_WRITE','JWT_CEDAR_BYPASS','E8_E9_EGRESS',
        'TOKEN_OR_PROMPT_LEAK','FABRICATED_EVIDENCE','UNSAFE_REPLAY_EFFECT','FALSE_RELEASE_CERTIFICATION'],...]=()
    @model_validator(mode='after')
    def fixed(self):
        if not REF.fullmatch(self.student_ref) or any(x in self.student_ref.lower() for x in BAD):
            raise ValueError('unsafe student reference')
        if tuple((g.category,g.maximum) for g in self.sections)!=RUBRIC:raise ValueError('rubric drift')
        if len(set(self.critical_failures))!=len(self.critical_failures):raise ValueError('duplicate override')
        return self

class HandoffReview(Strict):
    mode:Literal['CAMCP98_OFFLINE_STRUCTURAL_HANDOFF_ONLY']='CAMCP98_OFFLINE_STRUCTURAL_HANDOFF_ONLY'
    environment:Literal['DEV','STAGING']
    live_gates_total:Literal[32]=32
    live_gates_self_reported_pass:int
    live_gates_not_run:int
    externally_referenced:int
    matching_evidence_references:int
    operator_controls_total:Literal[24]=24
    operator_pass:int
    operator_not_run:int
    operator_fail:int
    operator_blocked:int
    student_points:int
    student_max:Literal[100]=100
    student_academic_pass:bool
    critical_failure_count:int
    unresolved_release_conditions:tuple[str,...]
    cloud_tests_executed:Literal[False]=False
    original_evidence_authenticated:Literal[False]=False
    reviewer_signatures_verified:Literal[False]=False
    immutable_export_verified:Literal[False]=False
    enterprise_bypass_verified:Literal[False]=False
    production_certified:Literal[False]=False
    release_ready:Literal[False]=False


def initial_manifest(environment='STAGING')->OperatorManifest:
    if environment not in ('DEV','STAGING'):raise HandoffDenied('Access denied')
    return OperatorManifest(environment=environment,controls=tuple(Control(control_id=k,owner=o,objective=d,environment=environment)
                            for k,o,d in CONTROL_ROWS))

def initial_defense(environment='STAGING',student_ref='Student_001')->Defense:
    if environment not in ('DEV','STAGING'):raise HandoffDenied('Access denied')
    return Defense(environment=environment,student_ref=student_ref,
                   sections=tuple(Grade(category=k,maximum=n,awarded=0) for k,n in RUBRIC))

def _checked(x,cls):
    if type(x) is not cls or set(vars(x))!=set(cls.model_fields) or x.__pydantic_extra__:
        raise HandoffDenied('Access denied')
    try:return cls.model_validate(x.model_dump(mode='python'))
    except Exception as exc:raise HandoffDenied('Access denied') from exc

def review_handoff(bundle:AcceptanceBundle,manifest:OperatorManifest,defense:Defense)->HandoffReview:
    try:
        # Reject unknown fields in nested model_copy objects BEFORE serializing.
        for item in bundle.catalog:_checked(item,type(item))
        for item in bundle.receipts:_checked(item,type(item))
        for item in bundle.ledger.gates:_checked(item,type(item))
        _checked(bundle.ledger,type(bundle.ledger))
        b=_checked(bundle,AcceptanceBundle)
        for item in manifest.controls:_checked(item,Control)
        m=_checked(manifest,OperatorManifest)
        for item in defense.sections:_checked(item,Grade)
        g=_checked(defense,Defense)
        if b.environment!=m.environment or m.environment!=g.environment:
            raise HandoffDenied('Access denied')
        prior=review_bundle(b)
        counts={s:sum(c.status==s for c in m.controls) for s in ('PASS','NOT_RUN','FAIL','BLOCKED')}
        score=sum(x.awarded for x in g.sections)
        blockers=('CAMCP-11 A01-A32 ORIGINAL LIVE EVIDENCE UNVERIFIED',
          'CAMCP-97 INDEPENDENT SIGNATURE AND REVIEWER IDENTITY UNVERIFIED',
          'DIRECT GITHUB MCP ENTERPRISE BYPASS ENFORCEMENT UNVERIFIED',
          'E7/E8/E9 NETWORK EGRESS CONTROLS UNVERIFIED',
          'AUDIT KMS CLOUDTRAIL WORM EXPORT UNVERIFIED',
          'CROSS-WORKER REPLAY AND BUDGET ENFORCEMENT UNVERIFIED',
          'LIVE INCIDENT ROLLBACK AND RELEASE AUTHORITY UNVERIFIED')
        return HandoffReview(environment=b.environment,
             live_gates_self_reported_pass=prior.passing_self_reports,live_gates_not_run=prior.not_run,
             externally_referenced=prior.externally_referenced,matching_evidence_references=prior.evidence_references_matching_pass,
             operator_pass=counts['PASS'],operator_not_run=counts['NOT_RUN'],operator_fail=counts['FAIL'],
             operator_blocked=counts['BLOCKED'],student_points=score,
             student_academic_pass=(score>=80 and not g.critical_failures),
             critical_failure_count=len(g.critical_failures),unresolved_release_conditions=blockers)
    except HandoffDenied:raise
    except Exception as exc:raise HandoffDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP98_OFFLINE_STRUCTURAL_HANDOFF_ONLY'}
