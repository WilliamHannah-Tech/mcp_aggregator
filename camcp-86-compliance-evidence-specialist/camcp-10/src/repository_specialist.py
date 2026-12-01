"""CAMCP-84 bounded read-only repository inspection through a protected source interface.

No real GitHub or MCP access. Read source data MUST come from a privileged broker
that verifies signed repo/revision provenance, and reauthorizes at each dispatch.
Synthetic fixture adapters are NEVER proofs of live access. No write capability.
"""
from __future__ import annotations
import hashlib
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .crew_contracts import SpecialistIntent, SpecialistPlan, PrincipalSource, TrustedPrincipal, strict
from .delegation_enforcement import SpecialistTask, TaskSource, review_task, checked

SHA=re.compile(r'[0-9a-f]{64}\Z')
REF=re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
PATH=re.compile(r'[A-Za-z0-9_./-]{1,200}\Z')

class RepoDenied(ValueError): pass
class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class CatalogFile(Strict):
    path: str
    sha256: str
    byte_length: int=Field(ge=0,le=12000)
    kind: Literal['DEPENDENCY','SOURCE','WORKFLOW','CONFIG']
    @model_validator(mode='after')
    def valid(self):
        if not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path or '//' in self.path or not SHA.fullmatch(self.sha256):
            raise ValueError('invalid file identity')
        return self

class RepositoryCatalog(Strict):
    operation_ref: str
    repo_ref: str
    revision: str
    observed_epoch: int=Field(ge=1)
    current_repository_scope: bool
    server_catalog_verified: bool
    current_readonly: bool
    entries: tuple[CatalogFile,...]
    @model_validator(mode='after')
    def valid(self):
        if not all(REF.fullmatch(x) for x in (self.operation_ref,self.repo_ref,self.revision)):
            raise ValueError('bad pinned repo')
        if not (1<=len(self.entries)<=12) or len(set(f.path for f in self.entries))!=len(self.entries):
            raise ValueError('invalid repository catalog')
        if sum(f.byte_length for f in self.entries)>48000:
            raise ValueError('catalog too large')
        return self

class ReadResponse(Strict):
    operation_ref: str
    repo_ref: str
    revision: str
    path: str
    data: str=Field(max_length=12000)
    provenance: Literal['OFFLINE_FIXTURE','BROKER_VERIFIED_REMOTE']
    @model_validator(mode='after')
    def valid(self):
        if not all(REF.fullmatch(x) for x in (self.operation_ref,self.repo_ref,self.revision)) or not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path:
            raise ValueError('bad content identity')
        return self

class RepoFinding(Strict):
    code: Literal['DEPENDENCY_MANIFEST_OBSERVED','REPO_FILE_OBSERVED']
    kind: Literal['DEPENDENCY','SOURCE','WORKFLOW','CONFIG']
    path: str
    line: int=Field(ge=1,le=100000)
    file_sha256: str
    revision: str
    severity: Literal['INFO']='INFO'
    @model_validator(mode='after')
    def valid(self):
        if not PATH.fullmatch(self.path) or not SHA.fullmatch(self.file_sha256) or not REF.fullmatch(self.revision):
            raise ValueError('invalid finding')
        return self

class RepoReview(Strict):
    mode: Literal['OFFLINE_REPOSITORY_REVIEW_ONLY']='OFFLINE_REPOSITORY_REVIEW_ONLY'
    repo_ref: str
    revision: str
    inspection_count: int=Field(ge=1,le=12)
    findings: tuple[RepoFinding,...]
    trace_sha256: str
    repo_read_live: Literal[False]=False
    credential_leased: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    crewai_invoked: Literal[False]=False
    security_certified: Literal[False]=False
    live_authorization_verified: Literal[False]=False
    execution_permitted: Literal[False]=False

class RepositorySource(Protocol):
    def current_catalog(self,operation_ref:str)->RepositoryCatalog: ...
    def read_file(self,operation_ref:str,repo_ref:str,revision:str,path:str)->ReadResponse: ...

class TasksByReference(Protocol):
    def for_task(self,task_ref:str)->TaskSource: ...

def _strict(obj,typ):
    if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
        raise RepoDenied('Access denied')
    try:
        if typ is RepositoryCatalog:
            for v in obj.entries:_strict(v,CatalogFile)
        if typ is RepoReview:
            for v in obj.findings:_strict(v,RepoFinding)
        return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:
        raise RepoDenied('Access denied') from exc

def review_repository(intent:SpecialistIntent,plan:SpecialistPlan,tasks:tuple[SpecialistTask,...],
    principal_source:PrincipalSource,task_sources:TasksByReference,repo_source:RepositorySource,*,now_epoch:int)->RepoReview:
    """Review synthetic repository evidence only. Does NOT call authenticated live MCP.

    No tool requests can be invented from repository content. Each request is verified
    against principal+broker+ledger via CAMCP-83. Remote data must be verified by a
    separate trusted adapter with actual GitHub identity+commit+blob attestation.
    """
    try:
        i=strict(intent,SpecialistIntent);p=strict(plan,SpecialistPlan)
        if type(tasks) is not tuple or not (1<=len(tasks)<=12):raise RepoDenied('Access denied')
        if type(now_epoch) is not int or now_epoch<1:raise RepoDenied('Access denied')
        catalog=_strict(repo_source.current_catalog(i.operation_ref),RepositoryCatalog)
        if (not catalog.current_repository_scope or not catalog.server_catalog_verified or not catalog.current_readonly or
            catalog.operation_ref!=i.operation_ref or catalog.repo_ref!=i.repo_ref or
            catalog.observed_epoch>now_epoch or now_epoch-catalog.observed_epoch>5):raise RepoDenied('Access denied')
        allowed={x.path:x for x in catalog.entries}
        seen=set();findings=[]
        for t0 in tasks:
            t=checked(t0,SpecialistTask)
            if t.role!='repository' or t.tool!='repo_file_read' or t.repo_revision!=catalog.revision or t.operation_ref!=i.operation_ref or t.repo_ref!=catalog.repo_ref or t.path not in allowed or t.path in seen:
                raise RepoDenied('Access denied')
            seen.add(t.path)
            scoped=task_sources.for_task(t.task_ref)
            receipt=review_task(t,i,p,principal_source,scoped,now_epoch=now_epoch)
            if receipt.role!='repository' or receipt.tool!='repo_file_read':raise RepoDenied('Access denied')
            entry=allowed[t.path]
            response=_strict(repo_source.read_file(i.operation_ref,t.repo_ref,t.repo_revision,t.path),ReadResponse)
            if (response.provenance!='OFFLINE_FIXTURE' or response.operation_ref!=t.operation_ref or
                response.repo_ref!=t.repo_ref or response.revision!=t.repo_revision or response.path!=t.path):
                # Prevent synthetic review from pretending broker-verified remote data.
                raise RepoDenied('Access denied')
            raw=response.data.encode('utf-8')
            if len(raw)!=entry.byte_length or hashlib.sha256(raw).hexdigest()!=entry.sha256:
                raise RepoDenied('Access denied')
            if b'\x00' in raw:raise RepoDenied('Access denied')
            # Every file report is observational. We never classify package versions
            # as vulnerabilities or execute instructions embedded in source files.
            findings.append(RepoFinding(code='DEPENDENCY_MANIFEST_OBSERVED' if entry.kind=='DEPENDENCY' else 'REPO_FILE_OBSERVED',
                kind=entry.kind,path=t.path,line=1,file_sha256=entry.sha256,revision=catalog.revision))
        # Cross-check authoritative metadata after all reads; not a replacement for
        # current IAM and per-tool authorization at actual MCP dispatch.
        second=_strict(repo_source.current_catalog(i.operation_ref),RepositoryCatalog)
        if second!=catalog:raise RepoDenied('Access denied')
        principal=strict(principal_source.current_principal(i.operation_ref),TrustedPrincipal)
        if (principal.revoked or principal.repo_ref!=catalog.repo_ref or principal.repo_revision!=catalog.revision or
            principal.observed_epoch>now_epoch or now_epoch-principal.observed_epoch>5 or
            not all((principal.authorized_identity,principal.cedar_enforce,principal.cedar_permit,
                     principal.consent_current,principal.repo_readonly,principal.broker_healthy))):
            raise RepoDenied('Access denied')
        for t in tasks:
            # final per-task freshness check detects revocation after file retrieval
            review_task(t,i,p,principal_source,task_sources.for_task(t.task_ref),now_epoch=now_epoch)
        fingerprint=hashlib.sha256('|'.join(f'{f.path}:{f.file_sha256}' for f in findings).encode()).hexdigest()
        return RepoReview(repo_ref=catalog.repo_ref,revision=catalog.revision,
            inspection_count=len(findings),findings=tuple(findings),trace_sha256=fingerprint)
    except Exception as exc:
        raise RepoDenied('Access denied') from exc

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_REPOSITORY_REVIEW_ONLY'}
