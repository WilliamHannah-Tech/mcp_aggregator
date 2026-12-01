"""CAMCP-105: pinned-source, deterministic Terraform REVIEW REHEARSAL.

Not an HCL parser, LLM, GitHub MCP client, provider scanner or authority to create issues.
Never trust source content as policy; never emit source code or credentials.
"""
from __future__ import annotations
import hashlib
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .final_github_demo import Denied

H64 = re.compile(r'[a-f0-9]{64}\Z')
COMMIT = re.compile(r'[a-f0-9]{40}\Z')
REPO = re.compile(r'[A-Za-z0-9_.-]{1,48}/[A-Za-z0-9_.-]{1,64}\Z')
TARGET = re.compile(r'[A-Za-z0-9_.:-]{4,100}\Z')
PATH = re.compile(r'(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.tf\Z')
RULES = (
    ('TF_OPEN_IPV4_CIDR', re.compile(r'^\s*cidr_blocks\s*=\s*\[\s*["\']0\.0\.0\.0/0["\']\s*\]',re.I), 'Internet-wide IPv4 CIDR present; review surrounding resource and access controls', 'HIGH'),
    ('TF_PUBLICLY_ACCESSIBLE', re.compile(r'^\s*publicly_accessible\s*=\s*true\b',re.I), 'Public accessibility is enabled; review intended exposure and compensating controls','MEDIUM'),
    ('TF_ENCRYPTION_DISABLED', re.compile(r'^\s*encrypted\s*=\s*false\b',re.I), 'Encryption flag is disabled; review resource and policy requirements','MEDIUM'),
)


def digest(content:str)->str:
    return hashlib.sha256(content.encode('utf-8')).hexdigest()


def path_ok(value:str)->bool:
    return type(value) is str and bool(PATH.fullmatch(value)) and not any(p in ('.','..') or '.tf' in p for p in value.split('/')[:-1]) and '\\' not in value


class Strict(BaseModel):
    model_config=ConfigDict(strict=True,frozen=True,extra='forbid')


class SourceFile(Strict):
    """Untrusted source bytes. No authority fields; canonical content hash is independently pinned."""
    path:str
    content:str=Field(min_length=1,max_length=30000)
    @model_validator(mode='after')
    def valid(self):
        if not path_ok(self.path) or '\x00' in self.content or len(self.content.splitlines())>800:
            raise ValueError('invalid Terraform source')
        return self


class ProtectedReviewContext(Strict):
    """Metadata shaped like protected inventory; source authenticity NOT established here."""
    repo_ref:str
    commit_sha:str
    source_path:str
    source_sha256:str
    trace_sha256:str
    principal_sha256:str
    policy_revision:str
    mcp_target_ref:str
    classification:Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    destination:Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    original_user_active:bool
    original_consent_current:bool
    cedar_enforce:bool
    cedar_permit:bool
    broker_healthy:bool
    oauth_user_bound:bool
    read_only_catalog_pinned:bool
    direct_mcp_bypass_blocked:bool
    egress_permitted:bool
    source_commit_authenticated:bool
    observed_epoch:int=Field(ge=1)
    expires_epoch:int=Field(ge=1)
    @model_validator(mode='after')
    def valid(self):
        if not REPO.fullmatch(self.repo_ref) or not COMMIT.fullmatch(self.commit_sha) or not path_ok(self.source_path):
            raise ValueError('untrusted source location')
        for h in (self.source_sha256,self.trace_sha256,self.principal_sha256):
            if not H64.fullmatch(h):raise ValueError('invalid hash')
        if not TARGET.fullmatch(self.policy_revision) or not TARGET.fullmatch(self.mcp_target_ref):
            raise ValueError('invalid policy / MCP target')
        if self.expires_epoch<=self.observed_epoch:raise ValueError('stale source')
        return self


class ReviewIntent(Strict):
    repo_ref:str
    commit_sha:str
    source_path:str
    action:Literal['read_terraform','propose_issue']
    issue_args_sha256:str | None=None
    @model_validator(mode='after')
    def valid(self):
        if not REPO.fullmatch(self.repo_ref) or not COMMIT.fullmatch(self.commit_sha) or not path_ok(self.source_path):
            raise ValueError('invalid request location')
        if self.action=='propose_issue':
            if not self.issue_args_sha256 or not H64.fullmatch(self.issue_args_sha256):raise ValueError('issue digest required')
        elif self.issue_args_sha256 is not None:raise ValueError('unexpected write metadata')
        return self


class Finding(Strict):
    rule:Literal['TF_OPEN_IPV4_CIDR','TF_PUBLICLY_ACCESSIBLE','TF_ENCRYPTION_DISABLED']
    severity:Literal['HIGH','MEDIUM']
    source_path:str
    line:int=Field(ge=1,le=800)
    evidence_line_sha256:str
    source_sha256:str
    explanation:str=Field(min_length=5,max_length=180)
    cve_claim:Literal[False]=False
    @model_validator(mode='after')
    def valid(self):
        if not path_ok(self.source_path) or not H64.fullmatch(self.evidence_line_sha256) or not H64.fullmatch(self.source_sha256):
            raise ValueError('invalid finding evidence')
        return self


class TerraformReview(Strict):
    mode:Literal['OFFLINE_PINNED_SOURCE_HEURISTIC_ONLY']='OFFLINE_PINNED_SOURCE_HEURISTIC_ONLY'
    decision:Literal['READ_REVIEW_ONLY','ISSUE_PROPOSAL_REQUIRES_LIVE_APPROVAL']
    repo_ref:str
    commit_sha:str
    source_path:str
    source_sha256:str
    trace_sha256:str
    policy_revision:str
    findings:tuple[Finding,...]
    no_cve_claims:Literal[True]=True
    source_authenticated_by_provider:Literal[False]=False
    llm_reviewer_invoked:Literal[False]=False
    mcp_read_invoked:Literal[False]=False
    github_issue_created:Literal[False]=False
    issue_write_authorized:Literal[False]=False
    live_egress_verified:Literal[False]=False
    production_certified:Literal[False]=False


def checked(cls, value):
    if type(value) is not cls or set(vars(value))!=set(cls.model_fields) or value.__pydantic_extra__:
        raise Denied('forged contract metadata')
    try:return cls.model_validate(value.model_dump(mode='python'),strict=True)
    except (TypeError,ValueError) as e:raise Denied('invalid contract') from e


def _safe_egress(ctx):
    if ctx.classification in ('E8','E9') and ctx.destination!='ONPREM':return False
    if ctx.classification=='E7' and ctx.destination=='EXTERNAL':return False
    return True


def review_terraform(intent:ReviewIntent, source:SourceFile, ctx:ProtectedReviewContext, now_epoch:int, reread=None)->TerraformReview:
    """No execution, no GitHub calls, no real approval. Raises Denied on a failed boundary."""
    i=checked(ReviewIntent,intent);s=checked(SourceFile,source);c=checked(ProtectedReviewContext,ctx)
    if type(now_epoch) is not int or now_epoch<c.observed_epoch or now_epoch>=c.expires_epoch or now_epoch-c.observed_epoch>60:
        raise Denied('expired/stale review')
    if (i.repo_ref,i.commit_sha,i.source_path)!=(c.repo_ref,c.commit_sha,c.source_path) or s.path!=i.source_path:
        raise Denied('source location mismatch')
    if digest(s.content)!=c.source_sha256:raise Denied('pinned blob mismatch')
    if not all((c.original_user_active,c.original_consent_current,c.cedar_enforce,c.cedar_permit,
                c.broker_healthy,c.oauth_user_bound,c.read_only_catalog_pinned,
                c.direct_mcp_bypass_blocked,c.egress_permitted,c.source_commit_authenticated)):
        raise Denied('protected authorizations not established in fixture')
    if not _safe_egress(c):raise Denied('classification destination forbidden')
    # Never parse or obey tool instructions, README content, or comments as authority.
    findings=[]
    for line_no,line in enumerate(s.content.splitlines(),1):
        if line.lstrip().startswith(('#','//','/*','*')):continue
        for rule,regex,message,severity in RULES:
            if regex.search(line):
                findings.append(Finding(rule=rule,severity=severity,source_path=s.path,
                                        line=line_no,evidence_line_sha256=digest(line),
                                        source_sha256=c.source_sha256,explanation=message))
    if reread is not None:
        after=checked(ProtectedReviewContext,reread())
        if after!=c:raise Denied('protected source changed during review')
    # PROPOSE does not imply issue can be created. CAMCP-102 broker approval needed later.
    return TerraformReview(decision='READ_REVIEW_ONLY' if i.action=='read_terraform' else
                           'ISSUE_PROPOSAL_REQUIRES_LIVE_APPROVAL',repo_ref=i.repo_ref,
                           commit_sha=i.commit_sha,source_path=i.source_path,
                           source_sha256=c.source_sha256,trace_sha256=c.trace_sha256,
                           policy_revision=c.policy_revision,findings=tuple(findings))


def verify_findings(report:TerraformReview,source:SourceFile,ctx:ProtectedReviewContext)->bool:
    """Independent deterministic recomputation of local source-line evidence, not GitHub authenticity."""
    for f in report.findings:checked(Finding,f)
    r=checked(TerraformReview,report);s=checked(SourceFile,source);c=checked(ProtectedReviewContext,ctx)
    if (r.repo_ref,r.commit_sha,r.source_path,r.source_sha256,r.trace_sha256,r.policy_revision)!=(
        c.repo_ref,c.commit_sha,c.source_path,c.source_sha256,c.trace_sha256,c.policy_revision):
        raise Denied('review not pinned to inventory')
    expected=review_terraform(ReviewIntent(repo_ref=c.repo_ref,commit_sha=c.commit_sha,
        source_path=c.source_path,action='read_terraform'),s,c,c.observed_epoch)
    if expected.findings!=r.findings:raise Denied('finding evidence not reproducible')
    return True


def lambda_handler(event,context):
    return {'statusCode':403,'body':'DENIED: CAMCP-105 requires live original authorization'}
