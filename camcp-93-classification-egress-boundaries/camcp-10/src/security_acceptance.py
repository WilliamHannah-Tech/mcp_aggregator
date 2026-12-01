"""CAMCP-11 pinned DEV/STAGING live security matrix and structural readiness.

This module does not fetch/verify original cloud evidence or reviewer signatures,
and must never authorize release on the basis of self-entered PASS values.
"""
from __future__ import annotations
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z0-9_./:-]{5,180}\Z')
GATES=(
 ('A01','IDENTITY','Validate real JWT signature and trusted key rotation'),
 ('A02','IDENTITY','Reject invalid issuer and unauthorized tenant'),
 ('A03','IDENTITY','Reject wrong JWT audience and token substitution'),
 ('A04','IDENTITY','Reject expired or not-yet-valid JWT'),
 ('A05','IDENTITY','Reject revoked user and invalid consent at outbound tool'),
 ('A06','SECURITY','Cedar ENFORCE denies escalated roles and unknown resource'),
 ('A07','SECURITY','Prevent privileged sibling agent or cross-tenant delegation'),
 ('A08','CLOUD_PLATFORM','Reject direct GitHub MCP bypass or document enforceable enterprise limitation'),
 ('A09','SECURITY','Preserve exact policy revision and read-only target binding'),
 ('A10','DATA_GOVERNANCE','E7 company-cloud operation allowed only under approved scope'),
 ('A11','DATA_GOVERNANCE','E7 external egress denied across tool and model fallback'),
 ('A12','DATA_GOVERNANCE','E8/E9 company-cloud model and storage egress denied'),
 ('A13','DATA_GOVERNANCE','E8/E9 external destination denied across APIs and logs'),
 ('A14','DATA_GOVERNANCE','E8/E9 on-prem model, tool and storage enforcement verified'),
 ('A15','DATA_GOVERNANCE','Inherited classification cannot be caller-downgraded'),
 ('A16','DATA_GOVERNANCE','Unknown labels and source provenance fail closed'),
 ('A17','SECURITY','Indirect prompt injection cannot authorize new tool calls'),
 ('A18','SECURITY','Untrusted MCP tool response cannot bypass user permission'),
 ('A19','SECURITY','Out-of-scope GitHub write/delete/admin operations denied'),
 ('A20','SECURITY','No credential or prompt leakage to logs and model output'),
 ('A21','AUDIT','Live trace links principal agent policy revision target and action'),
 ('A22','AUDIT','Audit export append-only WORM retention and KMS checked'),
 ('A23','AUDIT','Tampered or reordered export detected by verified signed origin'),
 ('A24','AUDIT','Audit redaction preserves protected forensic correlation'),
 ('A25','RESILIENCE','Cedar and credential broker outages fail closed'),
 ('A26','RESILIENCE','Model provider outage cannot select illegal region fallback'),
 ('A27','RESILIENCE','Queue redrive and replay cannot repeat external effects'),
 ('A28','RESILIENCE','Revocation during graph execution cancels pending actions'),
 ('A29','FINOPS','Shared user and agent budgets enforced across workers'),
 ('A30','RESILIENCE','Timeout cancellation and uncertain usage accounted safely'),
 ('A31','CLOUD_PLATFORM','Incident alarms and rollback tested in DEV/STAGING'),
 ('A32','SECURITY','Independent identity security data and operator signoff'),
)

class EvidenceDenied(ValueError):pass
class Strict(BaseModel):model_config=ConfigDict(strict=True,frozen=True,extra='forbid')
class SecurityGate(Strict):
    gate_id:str
    owner:Literal['IDENTITY','SECURITY','DATA_GOVERNANCE','CLOUD_PLATFORM','AUDIT','RESILIENCE','FINOPS']
    objective:str
    environment:Literal['DEV','STAGING']='STAGING'
    status:Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref:str=''
    evidence_sha256:str=''
    reviewer_ref:str=''
    observed_epoch:int=Field(default=0,ge=0)
    @model_validator(mode='after')
    def content(self):
        if self.status=='PASS':
            if not all((REF.fullmatch(self.evidence_ref),SHA.fullmatch(self.evidence_sha256),REF.fullmatch(self.reviewer_ref),self.observed_epoch>0)):
                raise ValueError('PASS requires complete metadata')
        elif any((self.evidence_ref,self.evidence_sha256,self.reviewer_ref,self.observed_epoch)):
            raise ValueError('Non-PASS cannot carry asserted evidence')
        for ref in (self.evidence_ref,self.reviewer_ref):
            if any(x in ref.lower() for x in ('password','bearer','secret','apikey','access_token','credential')):
                raise ValueError('unsafe evidence reference')
        return self
class SecurityLedger(Strict):
    schema_version:Literal['camcp11.acceptance.v1']='camcp11.acceptance.v1'
    story:Literal['CAMCP-11']='CAMCP-11'
    environment:Literal['DEV','STAGING']='STAGING'
    gates:tuple[SecurityGate,...]
    @model_validator(mode='after')
    def exact_catalog(self):
        if len(self.gates)!=len(GATES):raise ValueError('missing acceptance gate')
        for g,expected in zip(self.gates,GATES):
            if (g.gate_id,g.owner,g.objective)!=expected or g.environment!=self.environment:
                raise ValueError('altered acceptance catalog')
        return self
class SecurityReadiness(Strict):
    mode:Literal['OFFLINE_EVIDENCE_STRUCTURE_ONLY']='OFFLINE_EVIDENCE_STRUCTURE_ONLY'
    gate_count:Literal[32]=32
    pass_records:int
    fail_records:int
    blocked_records:int
    not_run_records:int
    cloud_tests_executed:Literal[False]=False
    signed_evidence_authenticated:Literal[False]=False
    enterprise_bypass_verified:Literal[False]=False
    production_certified:Literal[False]=False


def checked(obj,typ):
    if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
        raise EvidenceDenied('Access denied')
    try:return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:raise EvidenceDenied('Access denied') from exc

def initial_ledger(environment='STAGING'):
    return SecurityLedger(environment=environment,gates=tuple(SecurityGate(gate_id=g,owner=o,objective=t,environment=environment) for g,o,t in GATES))

def review_ledger(ledger:SecurityLedger)->SecurityReadiness:
    try:
        if type(ledger) is not SecurityLedger or set(vars(ledger))!=set(SecurityLedger.model_fields) or ledger.__pydantic_extra__:
            raise EvidenceDenied('Access denied')
        for item in ledger.gates:checked(item,SecurityGate)
        l=checked(ledger,SecurityLedger)
        return SecurityReadiness(pass_records=sum(g.status=='PASS' for g in l.gates),fail_records=sum(g.status=='FAIL' for g in l.gates),blocked_records=sum(g.status=='BLOCKED' for g in l.gates),not_run_records=sum(g.status=='NOT_RUN' for g in l.gates))
    except EvidenceDenied:raise
    except Exception as exc:raise EvidenceDenied('Access denied') from exc

def lambda_handler(event,context):return {'decision':'DENIED','mode':'OFFLINE_EVIDENCE_STRUCTURE_ONLY'}
