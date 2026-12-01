"""CAMCP-86: curated control *relevance* mapping from verified offline evidence.

NO audit conclusions, certification, external MCP/CrewAI calls, or hidden raw text.
This module reexecutes CAMCP-85 on scoped synthetic read-only fixture content.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .security_specialist import SecurityReview, SecurityFinding, scan_offline_security, _check_report
from .crew_contracts import SpecialistIntent, SpecialistPlan, PrincipalSource, strict
from .delegation_enforcement import SpecialistTask, TaskSource
from .repository_specialist import RepositorySource, RepositoryCatalog, _strict

SHA=re.compile(r'[0-9a-f]{64}\Z')
PATH=re.compile(r'[A-Za-z0-9_./-]{1,200}\Z')

class ComplianceDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',strict=True,frozen=True)

# Deliberately small and version-qualified reviewed mapping registry.
# A relevance mapping is NOT an attestation of NIST, CIS or SOC 2 conformance.
CONTROL_MAP={
    'BROAD_WORKFLOW_PERMISSIONS':(
       ('NIST_800_53_R5','AC-6','LEAST_PRIVILEGE'),
       ('CIS_CONTROLS_V8_1','4.1','SECURE_CONFIG_PROCESS'),
       ('SOC2_TSC_2017','CC6.1','LOGICAL_ACCESS_SECURITY')),
    'PUBLIC_READ_FLAG':(
       ('NIST_800_53_R5','CM-6','CONFIGURATION_SETTINGS'),
       ('CIS_CONTROLS_V8_1','4.1','SECURE_CONFIG_PROCESS'),
       ('SOC2_TSC_2017','CC6.1','LOGICAL_ACCESS_SECURITY')),
    'CREDENTIAL_PATTERN_CANDIDATE':(
       ('NIST_800_53_R5','IA-5','AUTHENTICATOR_MANAGEMENT'),
       ('SOC2_TSC_2017','CC6.1','LOGICAL_ACCESS_SECURITY')),
    'PROMPT_INJECTION_CANDIDATE':(
       ('NIST_800_53_R5','SI-10','INPUT_VALIDATION'),),
}

class ControlMapping(Strict):
    framework: Literal['NIST_800_53_R5','CIS_CONTROLS_V8_1','SOC2_TSC_2017']
    control_id: Literal['AC-6','CM-6','IA-5','SI-10','4.1','CC6.1']
    rationale_code: Literal['LEAST_PRIVILEGE','CONFIGURATION_SETTINGS','SECURE_CONFIG_PROCESS','LOGICAL_ACCESS_SECURITY','AUTHENTICATOR_MANAGEMENT','INPUT_VALIDATION']
    source_code: Literal['BROAD_WORKFLOW_PERMISSIONS','PUBLIC_READ_FLAG','CREDENTIAL_PATTERN_CANDIDATE','PROMPT_INJECTION_CANDIDATE']
    repo_ref: str
    revision: str
    path: str
    line: int=Field(ge=1,le=100000)
    file_sha256: str
    line_sha256: str
    confidence: Literal['CANDIDATE_RELEVANCE_ONLY']='CANDIDATE_RELEVANCE_ONLY'
    evidence_sufficiency: Literal['INSUFFICIENT_FOR_CONTROL_ASSESSMENT']='INSUFFICIENT_FOR_CONTROL_ASSESSMENT'
    control_assessment: Literal['UNDETERMINED']='UNDETERMINED'
    human_review_required: Literal[True]=True
    @model_validator(mode='after')
    def validate_anchor(self):
        if (not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or
            not SHA.fullmatch(self.file_sha256) or not SHA.fullmatch(self.line_sha256) or
            (self.framework,self.control_id,self.rationale_code) not in CONTROL_MAP[self.source_code]):
            raise ValueError('invalid candidate mapping')
        return self

class ComplianceReport(Strict):
    mode: Literal['OFFLINE_CONTROL_RELEVANCE_ONLY']='OFFLINE_CONTROL_RELEVANCE_ONLY'
    repo_ref: str
    revision: str
    security_trace_sha256: str
    evidence_count: int=Field(ge=0,le=48)
    mappings: tuple[ControlMapping,...]
    report_sha256: str
    controls_certified: Literal[False]=False
    organization_audited: Literal[False]=False
    compliance_decision_made: Literal[False]=False
    credential_leased: Literal[False]=False
    crewai_invoked: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    live_authorization_verified: Literal[False]=False
    execution_permitted: Literal[False]=False


def validate_report(value:ComplianceReport)->ComplianceReport:
    if type(value) is not ComplianceReport or set(vars(value))!=set(ComplianceReport.model_fields) or value.__pydantic_extra__:
        raise ComplianceDenied('Access denied')
    if type(value.mappings) is not tuple or len(value.mappings)>144:
        raise ComplianceDenied('Access denied')
    for x in value.mappings:
        if type(x) is not ControlMapping or set(vars(x))!=set(ControlMapping.model_fields) or x.__pydantic_extra__:
            raise ComplianceDenied('Access denied')
    try:return ComplianceReport.model_validate(value.model_dump(mode='python'))
    except Exception as exc:raise ComplianceDenied('Access denied') from exc


def map_offline_compliance(intent:SpecialistIntent,plan:SpecialistPlan,
    tasks:tuple[SpecialistTask,...],principal_source:PrincipalSource,task_sources,
    repo_source:RepositorySource,*,now_epoch:int,
    observed_security:SecurityReview|None=None)->ComplianceReport:
    """Revalidate complete security evidence before deterministic relevance mapping.

    The optional upstream security output is untrusted until reverified against
    fresh CAMCP-83/84 scoped source reads. No user-supplied framework overrides.
    """
    try:
        i=strict(intent,SpecialistIntent);p=strict(plan,SpecialistPlan)
        current=scan_offline_security(i,p,tasks,principal_source,task_sources,repo_source,now_epoch=now_epoch)
        _check_report(current)
        if observed_security is not None:
            supplied=_check_report(observed_security)
            if supplied!=current:raise ComplianceDenied('Access denied')
        mapping=[]
        for finding in current.findings:
            if type(finding) is not SecurityFinding or finding.confidence!='PATTERN_ONLY' or not finding.reviewer_required:
                raise ComplianceDenied('Access denied')
            for fw,cid,why in CONTROL_MAP[finding.code]:
                mapping.append(ControlMapping(framework=fw,control_id=cid,rationale_code=why,source_code=finding.code,
                    repo_ref=finding.repo_ref,revision=finding.revision,path=finding.path,line=finding.line,
                    file_sha256=finding.file_sha256,line_sha256=finding.line_sha256))
                if len(mapping)>144:raise ComplianceDenied('Access denied')
        # No raw file data, principal IDs, external control verdicts or user strings.
        digest=hashlib.sha256(json.dumps([x.model_dump(mode='json') for x in mapping],sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return validate_report(ComplianceReport(repo_ref=current.repo_ref,revision=current.revision,
            security_trace_sha256=current.trace_sha256,evidence_count=len(current.findings),
            mappings=tuple(mapping),report_sha256=digest))
    except Exception as exc:
        raise ComplianceDenied('Access denied') from exc


def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_CONTROL_RELEVANCE_ONLY'}
