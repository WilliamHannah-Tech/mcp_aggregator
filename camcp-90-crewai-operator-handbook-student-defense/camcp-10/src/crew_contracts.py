"""CAMCP-10: read-only least-privilege CrewAI specialist contracts.

OFFLINE source validation only: never verifies real JWTs, IAM, Cedar, CrewAI,
LangGraph, model inference, GitHub calls, or broker credential possession.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

KEY = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
PATH = re.compile(r"[A-Za-z0-9_./-]{1,200}\Z")
ROLES = ('repository', 'security', 'compliance')
TOOLS = ('repo_metadata_read', 'repo_file_read', 'repo_tree_read')

class SpecialistDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class SpecialistIntent(Strict):
    """Untrusted user/agent request; no principal, grants, credentials or endpoint."""
    operation_ref: str
    repo_ref: str
    requested_roles: tuple[Literal['repository','security','compliance'], ...]
    @model_validator(mode='after')
    def valid(self):
        if not KEY.fullmatch(self.operation_ref) or not KEY.fullmatch(self.repo_ref):
            raise ValueError('bad operation or repo reference')
        if not self.requested_roles or len(self.requested_roles)>3 or len(set(self.requested_roles))!=len(self.requested_roles):
            raise ValueError('bad specialist selection')
        return self

class TrustedPrincipal(Strict):
    """Only an authenticated protected runtime may provide this record."""
    operation_ref: str
    tenant_ref: str
    subject_ref: str
    repo_ref: str
    repo_revision: str
    allowed_tools: tuple[Literal['repo_metadata_read','repo_file_read','repo_tree_read'], ...]
    allowed_roles: tuple[Literal['repository','security','compliance'], ...]
    allowed_paths: tuple[str, ...]
    max_total_calls: int=Field(ge=1,le=32)
    max_agents: int=Field(ge=1,le=3)
    policy_revision: int=Field(ge=1)
    observed_epoch: int=Field(ge=1)
    authorized_identity: bool
    cedar_enforce: bool
    cedar_permit: bool
    consent_current: bool
    repo_readonly: bool
    broker_healthy: bool
    revoked: bool
    @model_validator(mode='after')
    def valid(self):
        if not all(KEY.fullmatch(x) for x in (self.operation_ref,self.tenant_ref,self.subject_ref,self.repo_ref,self.repo_revision)):
            raise ValueError('invalid principal refs')
        if (not self.allowed_tools or not self.allowed_roles or not self.allowed_paths or
            len(set(self.allowed_tools))!=len(self.allowed_tools) or len(set(self.allowed_roles))!=len(self.allowed_roles) or
            len(set(self.allowed_paths))!=len(self.allowed_paths) or len(self.allowed_paths)>16):
            raise ValueError('invalid scope')
        if any(not PATH.fullmatch(x) or x.startswith('/') or '..' in x or '//' in x for x in self.allowed_paths):
            raise ValueError('invalid repo path scope')
        return self

class DelegatedSpecialist(Strict):
    role: Literal['repository','security','compliance']
    tools: tuple[Literal['repo_metadata_read','repo_file_read','repo_tree_read'], ...]
    paths: tuple[str, ...]
    max_calls: int=Field(ge=1,le=32)
    @model_validator(mode='after')
    def valid(self):
        if not self.tools or not self.paths or len(set(self.tools))!=len(self.tools) or len(set(self.paths))!=len(self.paths):
            raise ValueError('invalid delegated scope')
        if any(not PATH.fullmatch(x) or x.startswith('/') or '..' in x or '//' in x for x in self.paths):
            raise ValueError('invalid delegated path')
        return self

class SpecialistPlan(Strict):
    operation_ref: str
    repo_ref: str
    requested_roles: tuple[Literal['repository','security','compliance'], ...]
    proposed: tuple[DelegatedSpecialist, ...]
    @model_validator(mode='after')
    def valid(self):
        if not KEY.fullmatch(self.operation_ref) or not KEY.fullmatch(self.repo_ref):
            raise ValueError('bad plan refs')
        if tuple(x.role for x in self.proposed)!=self.requested_roles or len(set(self.requested_roles))!=len(self.requested_roles):
            raise ValueError('unapproved plan fanout')
        return self

class DelegationReview(Strict):
    mode: Literal['OFFLINE_CREW_SCOPE_REVIEW_ONLY']='OFFLINE_CREW_SCOPE_REVIEW_ONLY'
    operation_fingerprint: str
    specialist_count: int=Field(ge=1,le=3)
    total_call_ceiling: int=Field(ge=1,le=32)
    policy_revision: int
    allow_delegation: Literal[False]=False
    allow_code_execution: Literal[False]=False
    credentials_embedded: Literal[False]=False
    crewai_invoked: Literal[False]=False
    langgraph_invoked: Literal[False]=False
    mcp_dispatched: Literal[False]=False
    live_authorization_verified: Literal[False]=False
    execution_permitted: Literal[False]=False

class PrincipalSource(Protocol):
    def current_principal(self, operation_ref:str)->TrustedPrincipal: ...

def strict(obj,typ):
    if type(obj) is not typ or set(vars(obj))!=set(typ.model_fields) or obj.__pydantic_extra__:
        raise SpecialistDenied('Access denied')
    try:
        if typ is SpecialistPlan:
            for p in obj.proposed: strict(p,DelegatedSpecialist)
        return typ.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:
        raise SpecialistDenied('Access denied') from exc

def review_delegation(intent: SpecialistIntent,plan:SpecialistPlan,source:PrincipalSource,*,now_epoch:int)->DelegationReview:
    """Intersect principal and specialist scopes; no grant or live MCP dispatch."""
    try:
        i=strict(intent,SpecialistIntent);p=strict(plan,SpecialistPlan)
        a=strict(source.current_principal(i.operation_ref),TrustedPrincipal)
        if type(now_epoch) is not int or now_epoch<a.observed_epoch or now_epoch-a.observed_epoch>5:
            raise SpecialistDenied('Access denied')
        if i.operation_ref!=p.operation_ref or i.repo_ref!=p.repo_ref or i.requested_roles!=p.requested_roles:
            raise SpecialistDenied('Access denied')
        if i.operation_ref!=a.operation_ref or i.repo_ref!=a.repo_ref or len(p.proposed)>a.max_agents:
            raise SpecialistDenied('Access denied')
        if a.revoked or not all((a.authorized_identity,a.cedar_enforce,a.cedar_permit,a.consent_current,a.repo_readonly,a.broker_healthy)):
            raise SpecialistDenied('Access denied')
        if any(x not in a.allowed_roles for x in i.requested_roles):
            raise SpecialistDenied('Access denied')
        if sum(s.max_calls for s in p.proposed)>a.max_total_calls:
            raise SpecialistDenied('Access denied')
        for s in p.proposed:
            if any(t not in a.allowed_tools for t in s.tools) or any(path not in a.allowed_paths for path in s.paths):
                raise SpecialistDenied('Access denied')
        again=strict(source.current_principal(i.operation_ref),TrustedPrincipal)
        if again != a:
            raise SpecialistDenied('Access denied')
        fingerprint=hashlib.sha256(json.dumps({'op':i.operation_ref,'repo':i.repo_ref,
          'revision':a.repo_revision,'policy':a.policy_revision,
          'specialists':[s.model_dump(mode='json') for s in p.proposed]},sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return DelegationReview(operation_fingerprint=fingerprint,specialist_count=len(p.proposed),
               total_call_ceiling=sum(s.max_calls for s in p.proposed),policy_revision=a.policy_revision)
    except SpecialistDenied:
        raise
    except Exception as exc:
        raise SpecialistDenied('Access denied') from exc

class EvidenceAnchor(Strict):
    repo_ref: str
    revision: str
    file_path: str
    line: int=Field(ge=1,le=1000000)
    file_sha256: str
    @model_validator(mode='after')
    def valid(self):
        if not KEY.fullmatch(self.repo_ref) or not KEY.fullmatch(self.revision) or not SHA.fullmatch(self.file_sha256):
            raise ValueError('bad anchor references')
        if not PATH.fullmatch(self.file_path) or self.file_path.startswith('/') or '..' in self.file_path:
            raise ValueError('bad anchor path')
        return self

class Finding(Strict):
    role: Literal['repository','security','compliance']
    finding_code: Literal['DEPENDENCY_MANIFEST','PUBLIC_BUCKET_FLAG','BROAD_WORKFLOW_PERMISSIONS','CONTROL_REVIEW_NEEDED']
    severity: Literal['INFO','LOW','MEDIUM','HIGH']
    anchor: EvidenceAnchor
    control_ref: str | None=None
    @model_validator(mode='after')
    def valid(self):
        if self.control_ref is not None and (not KEY.fullmatch(self.control_ref) or self.role!='compliance'):
            raise ValueError('untrusted control claim')
        return self

class RepoDocument(Strict):
    path: str
    contents: str=Field(max_length=12000)
    @model_validator(mode='after')
    def valid(self):
        if not PATH.fullmatch(self.path) or self.path.startswith('/') or '..' in self.path:
            raise ValueError('bad repo path')
        return self

class RepoSnapshot(Strict):
    repo_ref: str
    revision: str
    documents: tuple[RepoDocument,...]
    @model_validator(mode='after')
    def valid(self):
        if not KEY.fullmatch(self.repo_ref) or not KEY.fullmatch(self.revision) or len(self.documents)>20 or not self.documents:
            raise ValueError('invalid snapshot')
        if len({d.path for d in self.documents})!=len(self.documents):
            raise ValueError('duplicate file paths')
        return self

class ValidatedFindings(Strict):
    mode: Literal['OFFLINE_EVIDENCE_VALIDATION_ONLY']='OFFLINE_EVIDENCE_VALIDATION_ONLY'
    finding_count: int
    evidence_fingerprints: tuple[str,...]
    repo_read_live: Literal[False]=False
    crewai_invoked: Literal[False]=False
    report_certifies_compliance: Literal[False]=False
    live_authorization_verified: Literal[False]=False

def validate_findings(snapshot:RepoSnapshot,findings:tuple[Finding,...],principal:TrustedPrincipal)->ValidatedFindings:
    """Evidence *shape* and exact file SHA verified against the supplied snapshot.

    This does not prove the snapshot came from GitHub or model claims are true.
    """
    try:
        doc=strict(snapshot,RepoSnapshot);a=strict(principal,TrustedPrincipal)
        for d in doc.documents: strict(d,RepoDocument)
        if doc.repo_ref!=a.repo_ref or doc.revision!=a.repo_revision:
            raise SpecialistDenied('Access denied')
        bypath={d.path:d for d in doc.documents}
        if len(findings)>16:
            raise SpecialistDenied('Access denied')
        refs=[]
        for f in findings:
            # Validate nested object BEFORE model_dump/roundtrip: Pydantic may drop
            # model_copy(update=...) extras during serialization.
            if type(f) is not Finding:
                raise SpecialistDenied("Access denied")
            strict(f.anchor,EvidenceAnchor)
            f=strict(f,Finding)
            if f.anchor.repo_ref!=doc.repo_ref or f.anchor.revision!=doc.revision:
                raise SpecialistDenied('Access denied')
            d=bypath.get(f.anchor.file_path)
            if d is None or d.path not in a.allowed_paths or f.anchor.line>len(d.contents.splitlines()) or f.anchor.file_sha256!=hashlib.sha256(d.contents.encode()).hexdigest():
                raise SpecialistDenied('Access denied')
            refs.append(hashlib.sha256(json.dumps(f.model_dump(mode='json'),sort_keys=True,separators=(',',':')).encode()).hexdigest())
        if len(set(refs))!=len(refs):raise SpecialistDenied('Access denied')
        return ValidatedFindings(finding_count=len(findings),evidence_fingerprints=tuple(refs))
    except SpecialistDenied:
        raise
    except Exception as exc:
        raise SpecialistDenied('Access denied') from exc

def offline_specialists(snapshot:RepoSnapshot)->tuple[Finding,...]:
    """Small deterministic fixture scanners, not CrewAI agent output or a full SAST."""
    s=strict(snapshot,RepoSnapshot)
    result=[]
    rules=(('requirements.txt','repository','DEPENDENCY_MANIFEST','INFO',None,'requests=='),
           ('infra/storage.tf','security','PUBLIC_BUCKET_FLAG','HIGH',None,'public_read = true'),
           ('.github/workflows/build.yml','security','BROAD_WORKFLOW_PERMISSIONS','MEDIUM',None,'permissions: write-all'),
           ('infra/storage.tf','compliance','CONTROL_REVIEW_NEEDED','MEDIUM','Control_AC3','public_read = true'))
    for path,role,code,severity,control,needle in rules:
        d=next((d for d in s.documents if d.path==path),None)
        if d is None:continue
        for i,line in enumerate(d.contents.splitlines(),1):
            if needle in line:
                result.append(Finding(role=role,finding_code=code,severity=severity,
                    anchor=EvidenceAnchor(repo_ref=s.repo_ref,revision=s.revision,file_path=path,
                          line=i,file_sha256=hashlib.sha256(d.contents.encode()).hexdigest()),control_ref=control))
                break
    return tuple(result)

def lambda_handler(event,context):
    return {'decision':'DENIED','mode':'OFFLINE_CREW_SCOPE_REVIEW_ONLY'}

class CrewAgentRecipe(Strict):
    """Non-executable CrewAI construction settings requiring trusted model/tool adapters."""
    role: Literal['repository','security','compliance']
    max_iter: int=Field(ge=1,le=4)
    max_execution_time_seconds: int=Field(ge=1,le=120)
    allow_delegation: Literal[False]=False
    allow_code_execution: Literal[False]=False
    verbose: Literal[False]=False
    tools: tuple[()]=()
    model_client_created: Literal[False]=False
    broker_credentials_embedded: Literal[False]=False


def crew_blueprint(review:DelegationReview,plan:SpecialistPlan)->tuple[CrewAgentRecipe,...]:
    """Issue a zero-tool metadata blueprint, never CrewAI agents or permission."""
    r=strict(review,DelegationReview)
    p=strict(plan,SpecialistPlan)
    if r.specialist_count!=len(p.proposed) or r.total_call_ceiling!=sum(x.max_calls for x in p.proposed):
        raise SpecialistDenied('Access denied')
    return tuple(CrewAgentRecipe(role=s.role,max_iter=min(s.max_calls,4),
                 max_execution_time_seconds=30) for s in p.proposed)
