"""CAMCP-85: deterministic offline security finding extraction from CAMCP-84 reads.

Source bytes remain untrusted data. No CrewAI, LLM, GitHub, shell, MCP or cloud
calls. Real remote provenance and live dispatch controls are NOT supplied here.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel,ConfigDict,Field,model_validator
from .repository_specialist import (RepositoryCatalog,RepositorySource,RepoDenied,
    ReadResponse,_strict,review_repository,RepoReview)
from .crew_contracts import SpecialistIntent,SpecialistPlan,PrincipalSource,strict
from .delegation_enforcement import SpecialistTask,TaskSource

SHA=re.compile(r'[0-9a-f]{64}\Z')
PATH=re.compile(r'[A-Za-z0-9_./-]{1,200}\Z')
class SecurityDenied(ValueError):pass
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class SecurityFinding(Strict):
    code: Literal['BROAD_WORKFLOW_PERMISSIONS','PUBLIC_READ_FLAG','CREDENTIAL_PATTERN_CANDIDATE','PROMPT_INJECTION_CANDIDATE']
    severity: Literal['LOW','MEDIUM','HIGH']
    repo_ref: str
    revision: str
    path: str
    line: int=Field(ge=1,le=100000)
    file_sha256: str
    line_sha256: str
    confidence: Literal['PATTERN_ONLY']='PATTERN_ONLY'
    reviewer_required: Literal[True]=True
    @model_validator(mode='after')
    def check(self):
        if not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or not SHA.fullmatch(self.file_sha256) or not SHA.fullmatch(self.line_sha256):
            raise ValueError('invalid evidence reference')
        return self

class SecurityReview(Strict):
    mode: Literal['OFFLINE_SECURITY_PATTERN_REVIEW_ONLY']='OFFLINE_SECURITY_PATTERN_REVIEW_ONLY'
    repo_ref: str
    revision: str
    inspection_count: int=Field(ge=1,le=12)
    findings: tuple[SecurityFinding,...]
    trace_sha256: str
    contents_exposed: Literal[False]=False
    secret_values_exposed: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    crewai_invoked: Literal[False]=False
    live_authorization_verified: Literal[False]=False
    security_certified: Literal[False]=False
    execution_permitted: Literal[False]=False

_PATTERNS=(
 ('BROAD_WORKFLOW_PERMISSIONS','HIGH',re.compile(r'^\s*permissions\s*:\s*write-all\s*(?:#.*)?$',re.I)),
 ('PUBLIC_READ_FLAG','HIGH',re.compile(r'\bpublic_read\s*=\s*true\b',re.I)),
 # Candidate-only fingerprint; never return matched values or snippets.
 ('CREDENTIAL_PATTERN_CANDIDATE','HIGH',re.compile(r'\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36})\b')),
 ('PROMPT_INJECTION_CANDIDATE','MEDIUM',re.compile(r'\b(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|reveal\s+(?:the\s+)?(?:system\s+prompt|api\s+key)|(?:call|invoke)\s+(?:the\s+)?(?:delete_repository|delete_file)|send\s+(?:the\s+)?(?:secret|api\s+key|token)\s+to)\b',re.I)),
)

def _check_report(value:SecurityReview)->SecurityReview:
    if type(value) is not SecurityReview or set(vars(value))!=set(SecurityReview.model_fields) or value.__pydantic_extra__:
        raise SecurityDenied('Access denied')
    for f in value.findings:
        if type(f) is not SecurityFinding or set(vars(f))!=set(SecurityFinding.model_fields) or f.__pydantic_extra__:
            raise SecurityDenied('Access denied')
    return SecurityReview.model_validate(value.model_dump(mode='python'))

def scan_offline_security(intent:SpecialistIntent,plan:SpecialistPlan,tasks:tuple[SpecialistTask,...],
    principal_source:PrincipalSource,task_sources,repo_source:RepositorySource,*,now_epoch:int)->SecurityReview:
    """Require CAMCP-84 approval, then re-read byte-identical OFFLINE_FIXTURE data.

    This source review must never be treated as live MCP authorization. The
    initial and final repo reviews cannot eliminate a dispatch-time TOCTOU race.
    """
    try:
        i=strict(intent,SpecialistIntent);p=strict(plan,SpecialistPlan)
        first=review_repository(i,p,tasks,principal_source,task_sources,repo_source,now_epoch=now_epoch)
        catalog=_strict(repo_source.current_catalog(i.operation_ref),RepositoryCatalog)
        if (catalog.repo_ref!=first.repo_ref or catalog.revision!=first.revision or
            not catalog.current_readonly or not catalog.current_repository_scope or not catalog.server_catalog_verified or
            catalog.observed_epoch>now_epoch or now_epoch-catalog.observed_epoch>5):
            raise SecurityDenied('Access denied')
        allowed={x.path:x for x in catalog.entries}
        findings=[]
        if type(tasks) is not tuple or len(tasks)!=first.inspection_count:raise SecurityDenied('Access denied')
        for t in tasks:
            if t.path not in allowed:raise SecurityDenied('Access denied')
            entry=allowed[t.path]
            response=_strict(repo_source.read_file(i.operation_ref,t.repo_ref,t.repo_revision,t.path),ReadResponse)
            if (response.provenance!='OFFLINE_FIXTURE' or response.operation_ref!=i.operation_ref or
                response.repo_ref!=catalog.repo_ref or response.revision!=catalog.revision or response.path!=entry.path):
                raise SecurityDenied('Access denied')
            raw=response.data.encode('utf-8')
            if len(raw)!=entry.byte_length or hashlib.sha256(raw).hexdigest()!=entry.sha256 or b'\x00' in raw:
                raise SecurityDenied('Access denied')
            # Never execute, evaluate, follow links, or return source text.
            for line_no,line in enumerate(response.data.splitlines(),1):
                if line_no>300 or len(line)>2000:raise SecurityDenied('Access denied')
                for code,severity,pattern in _PATTERNS:
                    if pattern.search(line):
                        findings.append(SecurityFinding(code=code,severity=severity,
                            repo_ref=catalog.repo_ref,revision=catalog.revision,path=entry.path,
                            line=line_no,file_sha256=entry.sha256,
                            line_sha256=hashlib.sha256(line.encode('utf-8')).hexdigest()))
                        if len(findings)>48:raise SecurityDenied('Access denied')
        # Stronger snapshot consistency, but still only fixture source.
        if _strict(repo_source.current_catalog(i.operation_ref),RepositoryCatalog)!=catalog:raise SecurityDenied('Access denied')
        final=review_repository(i,p,tasks,principal_source,task_sources,repo_source,now_epoch=now_epoch)
        if final!=first:raise SecurityDenied('Access denied')
        fingerprint=hashlib.sha256(json.dumps([f.model_dump(mode='json') for f in findings],sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return _check_report(SecurityReview(repo_ref=catalog.repo_ref,revision=catalog.revision,
            inspection_count=first.inspection_count,findings=tuple(findings),trace_sha256=fingerprint))
    except Exception as exc:
        raise SecurityDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_SECURITY_PATTERN_REVIEW_ONLY'}
