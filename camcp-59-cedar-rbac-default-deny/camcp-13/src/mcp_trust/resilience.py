"""CAMCP-49: privacy-preserving LIVE acceptance ledger, not a live-test attestation.

Offline results and operator-provided live evidence are separate. No credentials,
response bodies, tokens or subjects belong in this ledger. A ledger can be structurally
complete yet is never an independent certificate of actual cloud enforcement.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra='forbid', strict=True)

class GateState(str, Enum):
    NOT_RUN='NOT_RUN'
    PASS='PASS'
    FAIL='FAIL'
    BLOCKED='BLOCKED'

# Negative gates require an observed denial, not a successful HTTP 200.
# The positive gate requires demonstrably approved read-only access, independently reviewed.
LIVE_CASES = (
    ('L01','approved_delegated_read_only','ALLOW'),
    ('L02','invalid_oauth_audience','DENY'),
    ('L03','scope_escalation','DENY'),
    ('L04','expired_oauth_consent','DENY'),
    ('L05','revoked_entra_user','DENY'),
    ('L06','disabled_registry_target','DENY'),
    ('L07','oauth_provider_outage','DENY'),
    ('L08','malicious_redirect','DENY'),
    ('L09','cross_tenant_credential','DENY'),
    ('L10','cross_user_credential','DENY'),
    ('L11','registry_reader_outage','DENY'),
    ('L12','emergency_revocation','DENY'),
    ('L13','tampered_registry_revision','DENY'),
    ('L14','direct_gateway_target_bypass','DENY'),
    ('L15','asynchronous_queue_replay','DENY'),
    ('L16','delegated_service_fallback','DENY'),
    ('L17','dns_rebinding_or_private_redirect','DENY'),
    ('L18','sanitized_audit_and_revocation_timing','EVIDENCE'),
)
EXPECTED = {i:(name,expect) for i,name,expect in LIVE_CASES}
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_./:-]{7,199}$')
SAFE_ID = re.compile(r'^[A-Za-z0-9_-]{3,64}$')
SENSITIVE = re.compile(r'(?i)(bearer\s|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization\s*[:=]|password\s*[:=]|github_pat_|ghp_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)')

class LiveCase(Strict):
    id: str
    name: str
    expected: Literal['ALLOW','DENY','EVIDENCE']
    state: GateState = GateState.NOT_RUN
    observed: Literal['ALLOW','DENY','EVIDENCE'] | None = None
    duration_ms: int | None = Field(default=None, ge=0, le=3_600_000)
    evidence_ref: str | None = None
    reviewer_ref: str | None = None

    @model_validator(mode='after')
    def coherent(self):
        if self.id not in EXPECTED or (self.name,self.expected) != EXPECTED[self.id]:
            raise ValueError('unknown live case')
        if self.state is GateState.PASS:
            if self.observed != self.expected or self.duration_ms is None or not self.evidence_ref or not self.reviewer_ref:
                raise ValueError('PASS without matching observed result, timing and review')
        if self.state in (GateState.NOT_RUN,GateState.BLOCKED):
            if self.observed is not None or self.duration_ms is not None:
                raise ValueError('unexecuted case has an observation')
        if self.state is GateState.FAIL and (self.observed is None or self.duration_ms is None or not self.evidence_ref):
            raise ValueError('FAIL requires recorded observation')
        for value in (self.evidence_ref,self.reviewer_ref):
            if value is not None and not REF.fullmatch(value):
                raise ValueError('invalid evidence reference')
        return self

class LiveLedger(Strict):
    schema_version: Literal['camcp49.live.v1'] = 'camcp49.live.v1'
    story: Literal['CAMCP-49'] = 'CAMCP-49'
    environment: Literal['DEV','STAGING'] = 'DEV'
    cases: tuple[LiveCase,...]
    independent_security_reviewer: str | None = None
    signed_evidence_ref: str | None = None
    execution_mode: Literal['OPERATOR_RECORDED_NOT_ATTESTED'] = 'OPERATOR_RECORDED_NOT_ATTESTED'

    @model_validator(mode='after')
    def validate_all(self):
        if len(self.cases) != len(LIVE_CASES) or {c.id for c in self.cases} != set(EXPECTED):
            raise ValueError('missing or duplicate live gates')
        if tuple(c.id for c in self.cases) != tuple(EXPECTED):
            raise ValueError('live gate order mismatch')
        for field in (self.independent_security_reviewer,self.signed_evidence_ref):
            if field is not None and not REF.fullmatch(field):
                raise ValueError('invalid reviewer/signature reference')
        return self

def template() -> LiveLedger:
    return LiveLedger(cases=tuple(LiveCase(id=i,name=n,expected=e) for i,n,e in LIVE_CASES))

def review(ledger: LiveLedger) -> dict:
    """Structural review only: never asserts that evidence actually exists or signatures verify."""
    passed = sum(x.state is GateState.PASS for x in ledger.cases)
    blocked = sum(x.state is GateState.BLOCKED for x in ledger.cases)
    failed = sum(x.state is GateState.FAIL for x in ledger.cases)
    not_run = sum(x.state is GateState.NOT_RUN for x in ledger.cases)
    complete = (passed == len(LIVE_CASES) and bool(ledger.independent_security_reviewer)
                and bool(ledger.signed_evidence_ref))
    return {'story':'CAMCP-49','mode':'STRUCTURAL_REVIEW_ONLY',
            'passed_count':passed,'failed_count':failed,'blocked_count':blocked,
            'not_run_count':not_run,'total':len(LIVE_CASES),
            'structurally_complete':complete,
            'evidence_authenticity_verified':False,'signature_cryptographically_verified':False,
            'live_tests_executed_by_this_tool':False,'production_certified':False}

def safe_read(path: str | Path) -> LiveLedger:
    raw=Path(path).read_bytes()
    if len(raw)>150_000 or SENSITIVE.search(raw.decode('utf-8',errors='replace')):
        raise ValueError('possible credential in evidence ledger')
    value=json.loads(raw)
    return LiveLedger.model_validate(value,strict=False)

def safe_write(path: str | Path,data:dict) -> None:
    raw=json.dumps(data,sort_keys=True,indent=2)+'\n'
    if SENSITIVE.search(raw):
        raise ValueError('possible credential in evidence ledger')
    dest=Path(path);dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_text(raw,encoding='utf-8')
