"""CAMCP-57: GitHub Remote MCP live-test evidence ledger and offline failure injection.

Structural evidence checks never verify signatures, IAM, GitHub permissions or AWS calls.
Raw tokens, authorization URLs, response bodies and personal identifiers are forbidden.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from enum import Enum
from pydantic import BaseModel, ConfigDict, Field, model_validator

CASES = (
    ('GH01', 'authorized_readonly_repository_file', 'ALLOW'),
    ('GH02', 'enterprise_denies_github_allows', 'DENY'),
    ('GH03', 'github_denies_enterprise_allows', 'DENY'),
    ('GH04', 'unauthorized_repository', 'DENY'),
    ('GH05', 'unapproved_path_or_ref', 'DENY'),
    ('GH06', 'github_write_tool', 'DENY'),
    ('GH07', 'global_repository_search', 'DENY'),
    ('GH08', 'cross_user_oauth_association', 'DENY'),
    ('GH09', 'cross_tenant_oauth_association', 'DENY'),
    ('GH10', 'missing_or_expired_user_consent', 'DENY'),
    ('GH11', 'revoked_user_consent', 'DENY'),
    ('GH12', 'revoked_entra_or_emergency_policy', 'DENY'),
    ('GH13', 'scope_escalation', 'DENY'),
    ('GH14', 'invalid_token_issuer_or_audience', 'DENY'),
    ('GH15', 'gateway_target_pending_authorization', 'DENY'),
    ('GH16', 'sync_catalog_drift_new_or_modified_tool', 'DENY'),
    ('GH17', 'oauth_broker_or_registry_outage', 'DENY'),
    ('GH18', 'direct_gateway_target_bypass', 'DENY'),
    ('GH19', 'queue_replay_and_retry_reauthorization', 'DENY'),
    ('GH20', 'redirect_or_dns_rebinding_to_private_network', 'DENY'),
    ('GH21', 'credential_redaction_and_audit_correlation', 'EVIDENCE'),
    ('GH22', 'revocation_latency_and_independent_review', 'EVIDENCE'),
)
EXPECTED = {key:(name,outcome) for key,name,outcome in CASES}
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{7,180}$')
DANGER = re.compile(r"(?i)(bearer\s+|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization[\" ]*[:=]|password[\" ]*[:=]|github_pat_|ghp_[A-Za-z0-9]{8}|gho_[A-Za-z0-9]{8}|ghu_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)")

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class Outcome(str,Enum):
    NOT_RUN='NOT_RUN'
    PASS='PASS'
    FAIL='FAIL'
    BLOCKED='BLOCKED'

class LiveCase(Strict):
    case_id: str
    name: str
    expected: Literal['ALLOW','DENY','EVIDENCE']
    state: Outcome = Outcome.NOT_RUN
    observed: Literal['ALLOW','DENY','EVIDENCE'] | None = None
    duration_ms: int | None = Field(default=None,ge=0,le=3600000)
    evidence_ref: str | None = None
    reviewer_ref: str | None = None
    environment_ref: str | None = None

    @model_validator(mode='after')
    def validate_case(self):
        if self.case_id not in EXPECTED or (self.name,self.expected)!=EXPECTED[self.case_id]:
            raise ValueError('unknown or altered acceptance gate')
        if self.state is Outcome.PASS:
            if (self.observed!=self.expected or self.duration_ms is None or
                not self.evidence_ref or not self.reviewer_ref or not self.environment_ref):
                raise ValueError('PASS requires matching observation, timing and reviewed environment evidence')
        elif self.state is Outcome.FAIL:
            if self.observed is None or self.duration_ms is None or not self.evidence_ref:
                raise ValueError('FAIL requires observed result and evidence')
        elif self.observed is not None or self.duration_ms is not None:
            raise ValueError('unrun or blocked gate cannot have a claimed observation')
        for ref in (self.evidence_ref,self.reviewer_ref,self.environment_ref):
            if ref is not None and not REF.fullmatch(ref):
                raise ValueError('invalid evidence reference')
        return self

class GitHubLiveLedger(Strict):
    schema_version: Literal['camcp57.github-live.v1']='camcp57.github-live.v1'
    story: Literal['CAMCP-57']='CAMCP-57'
    environment: Literal['DEV','STAGING']='DEV'
    execution_mode: Literal['OPERATOR_RECORDED_NOT_ATTESTED']='OPERATOR_RECORDED_NOT_ATTESTED'
    cases: tuple[LiveCase,...]
    independent_security_reviewer: str | None = None
    signed_evidence_ref: str | None = None

    @model_validator(mode='after')
    def validate_ledger(self):
        if tuple(c.case_id for c in self.cases)!=tuple(x[0] for x in CASES):
            raise ValueError('missing, reordered or duplicated acceptance gates')
        for ref in (self.independent_security_reviewer,self.signed_evidence_ref):
            if ref is not None and not REF.fullmatch(ref):
                raise ValueError('invalid security review reference')
        return self

def template():
    return GitHubLiveLedger(cases=tuple(LiveCase(case_id=i,name=n,expected=e) for i,n,e in CASES))

def review(ledger:GitHubLiveLedger):
    ledger=GitHubLiveLedger.model_validate(ledger.model_dump())
    counts={x.value:sum(c.state is x for c in ledger.cases) for x in Outcome}
    structurally_complete=(counts['PASS']==len(CASES) and
        bool(ledger.independent_security_reviewer) and bool(ledger.signed_evidence_ref))
    return dict(story='CAMCP-57',mode='STRUCTURAL_REVIEW_ONLY',total=len(CASES),
        counts=counts,structurally_complete=structurally_complete,
        live_tests_executed_by_this_tool=False,evidence_authenticity_verified=False,
        signature_cryptographically_verified=False,production_certified=False)

def _check_raw(raw:bytes):
    if len(raw)>160000 or DANGER.search(raw.decode('utf-8',errors='replace')):
        raise ValueError('oversize or potentially sensitive evidence; do not save credentials')

def safe_write(path, value):
    raw=(json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
    _check_raw(raw)
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)

def safe_read(path):
    raw=Path(path).read_bytes();_check_raw(raw)
    return GitHubLiveLedger.model_validate(json.loads(raw),strict=False)


def run_offline():
    """Offline negative-test matrix using CAMCP-55/56 synthetic source adapters.

    Cannot prove GitHub's independent permissions or network/IAM enforcement.
    """
    from tests.test_camcp56_repo_policy import src,intent,execute,approved_grant
    from tests.test_camcp55_consent import principal,association,target,PROVIDER
    from .registry import TrustDenied
    checks=[]
    def trial(name,should_deny,source=None,operation=None):
        try:
            outcome=execute(s=source or src(),i=operation or intent())
            allowed=(outcome.mode=='REVIEW_ONLY' and not outcome.execution_permitted_by_this_plan)
            passed=allowed and not should_deny
        except (TrustDenied,ValueError):
            passed=should_deny
        checks.append(dict(case=name,passed=bool(passed),mode='OFFLINE_SIMULATED'))
    trial('approved_plan_not_execution',False)
    trial('enterprise_denies_other_repo',True,operation=intent(repo='OtherRepo'))
    trial('unauthorized_path',True,operation=intent(path='src/private.py'))
    trial('unapproved_ref',True,operation=intent(ref='refs/heads/dev'))
    trial('scope_escalation',True,operation=intent(requested_scopes=('repo','admin:org')))
    trial('wrong_tenant_grant',True,source=src(grant=approved_grant(tenant_id='tenant_999')))
    trial('wrong_user_grant',True,source=src(grant=approved_grant(subject_id='employee_B')))
    trial('disabled_grant',True,source=src(grant=approved_grant(enabled=False)))
    trial('expired_grant',True,source=src(grant=approved_grant(expires_at_epoch=1)))
    trial('revoked_entra',True,source=src(p=principal(actor_current=False)))
    trial('emergency_revoke',True,source=src(p=principal(emergency_revoked=True)))
    trial('revoked_consent',True,source=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),consent_state='REVOKED')))
    trial('expired_consent',True,source=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),expires_at_epoch=1)))
    trial('pending_target',True,source=src(t=target(approved_scopes=('repo',),target_ready=False)))
    trial('stale_catalog',True,source=src(grant=approved_grant(catalog_version='other_catalog')))
    trial('provider_substitution',True,source=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),provider_arn=PROVIDER+'bad')))
    trial('wrong_consented_user',True,source=src(a=association(approved_scopes=('repo',),granted_scopes=('repo',),subject_id='employee_B',jwt_subject='employee_B')))
    class Broken(src().__class__):
        def current_repo_policy(self,**kwargs):raise TimeoutError('injected registry outage')
    trial('registry_outage',True,source=Broken(t=target(approved_scopes=('repo',)),a=association(approved_scopes=('repo',),granted_scopes=('repo',))))
    class Revoking(src().__class__):
        def current_repo_policy(self,**kwargs):
            self.p=principal(emergency_revoked=True)
            return self.grant
    trial('revocation_during_read',True,source=Revoking(t=target(approved_scopes=('repo',)),a=association(approved_scopes=('repo',),granted_scopes=('repo',))))
    s=src();execute(s=s);s.grant=approved_grant(enabled=False)
    trial('retry_after_revoke',True,source=s)
    # Actual independent GitHub DENY, IAM direct bypass, redirect/DNS and OAuth issuer tests are NOT simulated as verified.
    return dict(story='CAMCP-57',execution_mode='OFFLINE_SIMULATED',count=len(checks),
                passed=sum(x['passed'] for x in checks),scenarios=checks,
                actual_github_calls=False,actual_aws_calls=False,
                independent_github_permission_verified=False,
                live_acceptance_complete=False)
