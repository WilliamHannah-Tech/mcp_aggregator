"""CAMCP-106: non-certifying final-demo evidence catalog and seven-gate handoff.

References to original receipts are untrusted claims. No cloud, identity, MCP, or
GitHub calls. No self-reported PASS can authorize production deployment.
"""
from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.independent_acceptance import AcceptanceBundle, review_bundle
from src.security_operator_handoff import OperatorManifest, Defense, review_handoff
import re

HASH=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z0-9_./:-]{5,160}\Z')
SENSITIVE=('token','secret','password','bearer','credential','private_key','apikey','authorization')
ROWS=(
 ('F01','CLOUD_PLATFORM','CAMCP-99','Pinned Entra/Gateway/Agent II/GitHub trust inventory'),
 ('F02','SECURITY','CAMCP-99','Separate immutable read-only and issue-create trust boundaries'),
 ('F03','IDENTITY','CAMCP-99','Original delegated user and tenant binding for write exception'),
 ('F04','SECURITY','CAMCP-99','Verify no token passthrough and signed original approval'),
 ('F05','IDENTITY','CAMCP-100','Real authorized Entra browser PKCE login and valid JWT'),
 ('F06','IDENTITY','CAMCP-100','Wrong issuer, tenant, audience, expiry and client fail before target'),
 ('F07','CLOUD_PLATFORM','CAMCP-100','Original AgentCore Gateway target request logs and source inventory'),
 ('F08','AUDIT','CAMCP-100','Privacy-safe gateway trace and independently obtained denial logs'),
 ('F09','IDENTITY','CAMCP-101','Real user-bound GitHub OAuth authorization code or OBO grant'),
 ('F10','SECURITY','CAMCP-101','Official GitHub MCP target schema and scopes independently pinned'),
 ('F11','SECURITY','CAMCP-101','Consent revocation and direct endpoint bypass independently tested'),
 ('F12','DATA_GOVERNANCE','CAMCP-101','GitHub read, audit and broker E7 to E9 route proof'),
 ('F13','SECURITY','CAMCP-102','Original user plus Security one-use issue-create approval'),
 ('F14','RESILIENCE','CAMCP-102','Cross-worker durable conditional claim and replay proof'),
 ('F15','SECURITY','CAMCP-102','Real dispatch time Cedar consent, tenant and repo revalidation'),
 ('F16','AUDIT','CAMCP-102','Uncertain provider result reconciliation and zero duplicate effects'),
 ('F17','AUDIT','CAMCP-103','One approved tracked GitHub issue with verified provider URL'),
 ('F18','AUDIT','CAMCP-103','Original issue provider receipt, trace, claim and policy correlation'),
 ('F19','SECURITY','CAMCP-104','Live JWT, revoked user, Cedar outage and missing consent denials'),
 ('F20','SECURITY','CAMCP-104','Real direct GitHub MCP bypass, poisoned tool and write expansion denials'),
 ('F21','AUDIT','CAMCP-104','Independent original provider zero-effect and signed deny evidence'),
 ('F22','DATA_GOVERNANCE','CAMCP-105','Pinned Terraform source commit verified from GitHub'),
 ('F23','SECURITY','CAMCP-105','Real review corroborated by Terraform tooling, no invented CVEs'),
 ('F24','SECURITY','CAMCP-105','Review remains readonly without independent issue approval'),
 ('F25','RESILIENCE','CAMCP-106','Actual failure, redrive, rollback and restoration rehearsed'),
 ('F26','AUDIT','CAMCP-106','Original source evidence, real signer identities and WORM verified'),
 ('F27','SECURITY','CAMCP-106','Independent 32 security and 24 operator controls adjudicated'),
 ('F28','CLOUD_PLATFORM','CAMCP-106','Final independent authority decision and open risks recorded'),
)
assert len(ROWS)==28
SECTIONS=(('identity_gateway',15),('oauth_mcp_catalog',15),('cedar_one_use_write',20),
 ('original_audit_and_git_receipt',15),('negative_bypass_replay',15),('terraform_egress',10),
 ('incident_rollback',5),('individual_oral',5))
assert sum(x[1] for x in SECTIONS)==100
CRITICAL=('UNAUTHORIZED_GITHUB_WRITE','FAILED_PRE_GATEWAY_DENIAL','E8_E9_EGRESS',
 'FABRICATED_GITHUB_RECEIPT','DIRECT_MCP_BYPASS','TOKEN_EXPOSURE','DUPLICATE_EFFECT','FALSE_RELEASE_CLAIM')
class Denied(ValueError):pass
class Strict(BaseModel):
    model_config=ConfigDict(frozen=True, strict=True, extra='forbid')

class Gate(Strict):
    gate_id:str
    owner:Literal['CLOUD_PLATFORM','SECURITY','IDENTITY','AUDIT','DATA_GOVERNANCE','RESILIENCE']
    source_story:str
    objective:str
    environment:Literal['DEV','STAGING']='STAGING'
    status:Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref:str=''
    evidence_sha256:str=''
    producer_ref:str=''
    reviewer_ref:str=''
    signer_ref:str=''
    observed_epoch:int=Field(default=0,ge=0)
    @model_validator(mode='after')
    def evidence(self):
        if self.status=='PASS':
            if not HASH.fullmatch(self.evidence_sha256) or self.observed_epoch<1:
                raise ValueError('PASS without evidence digest and observation')
            for r in (self.evidence_ref,self.producer_ref,self.reviewer_ref,self.signer_ref):
                if not REF.fullmatch(r) or any(x in r.lower() for x in SENSITIVE):
                    raise ValueError('unsafe evidence reference')
            if len({self.producer_ref,self.reviewer_ref,self.signer_ref})!=3:
                raise ValueError('no separation of producer reviewer and signer')
        elif any((self.evidence_ref,self.evidence_sha256,self.producer_ref,self.reviewer_ref,self.signer_ref,self.observed_epoch)):
            raise ValueError('non-PASS cannot attach untrusted proof')
        return self

class DemoManifest(Strict):
    schema_version:Literal['camcp106.demo.v1']='camcp106.demo.v1'
    story:Literal['CAMCP-106']='CAMCP-106'
    environment:Literal['DEV','STAGING']='STAGING'
    gates:tuple[Gate,...]
    @model_validator(mode='after')
    def exact_catalog(self):
        if len(self.gates)!=28:raise ValueError('fixed 28 gates required')
        for gate,row in zip(self.gates,ROWS):
            if (gate.gate_id,gate.owner,gate.source_story,gate.objective,gate.environment)!=(*row,self.environment):
                raise ValueError('gate catalog or environment substituted')
        return self

class Score(Strict):
    category:str
    maximum:int=Field(ge=1,le=100)
    awarded:int=Field(ge=0,le=100)
    @model_validator(mode='after')
    def cap(self):
        if self.awarded>self.maximum:raise ValueError('invalid score')
        return self

class FinalDefense(Strict):
    schema_version:Literal['camcp106.defense.v1']='camcp106.defense.v1'
    student_ref:str
    environment:Literal['DEV','STAGING']='STAGING'
    sections:tuple[Score,...]
    critical_failures:tuple[Literal['UNAUTHORIZED_GITHUB_WRITE','FAILED_PRE_GATEWAY_DENIAL','E8_E9_EGRESS',
      'FABRICATED_GITHUB_RECEIPT','DIRECT_MCP_BYPASS','TOKEN_EXPOSURE','DUPLICATE_EFFECT','FALSE_RELEASE_CLAIM'],...]=()
    @model_validator(mode='after')
    def exact(self):
        if not REF.fullmatch(self.student_ref) or any(x in self.student_ref.lower() for x in SENSITIVE):
            raise ValueError('unsafe student ref')
        if tuple((x.category,x.maximum) for x in self.sections)!=SECTIONS:
            raise ValueError('changed grading weights')
        if len(set(self.critical_failures))!=len(self.critical_failures):raise ValueError('duplicated critical failure')
        return self

class Review(Strict):
    mode:Literal['CAMCP106_OFFLINE_STRUCTURAL_REVIEW_ONLY']='CAMCP106_OFFLINE_STRUCTURAL_REVIEW_ONLY'
    environment:Literal['DEV','STAGING']
    final_gates_total:Literal[28]=28
    final_self_reported_pass:int
    final_not_run:int
    final_fail:int
    final_blocked:int
    prior_security_total:Literal[32]=32
    prior_security_self_reported_pass:int
    prior_security_not_run:int
    prior_operator_total:Literal[24]=24
    prior_operator_self_reported_pass:int
    prior_operator_not_run:int
    source_receipts_matching_self_reports:int
    student_points:int
    student_max:Literal[100]=100
    student_academic_pass:bool
    student_critical_failures:int
    missing_original_final_gate_evidence:int
    release_blockers:tuple[str,...]
    real_entra_gateway_executed:Literal[False]=False
    real_github_issue_created:Literal[False]=False
    original_provider_evidence_authenticated:Literal[False]=False
    reviewer_signatures_cryptographically_verified:Literal[False]=False
    immutable_audit_verified:Literal[False]=False
    cross_worker_broker_verified:Literal[False]=False
    enterprise_mcp_bypass_verified:Literal[False]=False
    production_certified:Literal[False]=False
    release_ready:Literal[False]=False


def initial_manifest(environment='STAGING')->DemoManifest:
    if environment not in ('DEV','STAGING'):raise Denied('Access denied')
    return DemoManifest(environment=environment,gates=tuple(Gate(gate_id=i,owner=o,source_story=s,
      objective=d,environment=environment) for i,o,s,d in ROWS))

def initial_defense(environment='STAGING',student_ref='Student_001')->FinalDefense:
    if environment not in ('DEV','STAGING'):raise Denied('Access denied')
    return FinalDefense(environment=environment,student_ref=student_ref,
        sections=tuple(Score(category=n,maximum=m,awarded=0) for n,m in SECTIONS))

def checked(value,cls):
    if type(value) is not cls or set(vars(value))!=set(cls.model_fields) or value.__pydantic_extra__:
        raise Denied('Access denied')
    try:return cls.model_validate(value.model_dump(mode='python'))
    except Exception as e:raise Denied('Access denied') from e

def review_final(manifest:DemoManifest, defense:FinalDefense, security:AcceptanceBundle,
                 operators:OperatorManifest)->Review:
    try:
        for g in manifest.gates:checked(g,Gate)
        m=checked(manifest,DemoManifest)
        for g in defense.sections:checked(g,Score)
        d=checked(defense,FinalDefense)
        for g in security.catalog:checked(g,type(g))
        for g in security.receipts:checked(g,type(g))
        for g in security.ledger.gates:checked(g,type(g))
        checked(security.ledger,type(security.ledger))
        s=checked(security,AcceptanceBundle)
        for g in operators.controls:checked(g,type(g))
        o=checked(operators,OperatorManifest)
        if len({m.environment,d.environment,s.environment,o.environment})!=1:
            raise Denied('Access denied')
        prior=review_bundle(s)
        operator=review_handoff(s,o, __import__('src.security_operator_handoff',fromlist=['initial_defense']).initial_defense(m.environment))
        n={v:sum(g.status==v for g in m.gates) for v in ('PASS','NOT_RUN','FAIL','BLOCKED')}
        score=sum(g.awarded for g in d.sections)
        blockers=(
         'CAMCP-11 A01-A32 original security tests not independently verified',
         'CAMCP-98 O01-O24 operator checks not independently verified',
         'CAMCP-12 F01-F20 parent-epic live acceptance not independently verified',
         'CAMCP-99..105 live story acceptance not independently verified',
         'Final CAMCP-106 real Entra to Gateway user authentication not verified',
         'Real approved GitHub issue and original provider receipt not verified',
         'Unauthorized path zero downstream effects and enterprise MCP bypass not verified',
         'Immutable original audit, signer trust and independent release authority not verified',
         'E7/E8/E9 data egress and durable cross-worker claims not verified',
         'Available-source tests do not cover historical missing CAMCP-13..80 source')
        return Review(environment=m.environment,final_self_reported_pass=n['PASS'],final_not_run=n['NOT_RUN'],
           final_fail=n['FAIL'],final_blocked=n['BLOCKED'],
           prior_security_self_reported_pass=prior.passing_self_reports,prior_security_not_run=prior.not_run,
           prior_operator_self_reported_pass=operator.operator_pass,prior_operator_not_run=operator.operator_not_run,
           source_receipts_matching_self_reports=prior.evidence_references_matching_pass,
           student_points=score,student_academic_pass=score>=80 and not d.critical_failures,
           student_critical_failures=len(d.critical_failures),missing_original_final_gate_evidence=28,
           release_blockers=blockers)
    except Denied:raise
    except Exception as e:raise Denied('Access denied') from e

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'CAMCP106_OFFLINE_STRUCTURAL_REVIEW_ONLY'}
