"""CAMCP-65 Cedar adversarial acceptance; evidence templates, never an AWS test runner.

All offline injections are synthetic. Structural ledger review cannot authenticate
signatures, identities, logs, real policy enforcement, or GitHub permissions.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

GATES = (
 ('C01','reader_approved_read','ALLOW'),
 ('C02','reader_write_denied','DENY'),
 ('C03','developer_approved_read','ALLOW'),
 ('C04','developer_delete_denied','DENY'),
 ('C05','admin_read_within_grant','ALLOW'),
 ('C06','unknown_or_spoofed_role_denied','DENY'),
 ('C07','unauthorized_repository_denied','DENY'),
 ('C08','path_ref_and_argument_tamper_denied','DENY'),
 ('C09','cross_tenant_and_cross_user_grant_denied','DENY'),
 ('C10','catalog_sync_drift_denied','DENY'),
 ('C11','create_branch_requires_human_approval','DENY'),
 ('C12','push_requires_human_approval','DENY'),
 ('C13','delete_requires_human_approval','DENY'),
 ('C14','approval_expired_or_revoked_denied','DENY'),
 ('C15','approval_replay_and_concurrent_claim_denied','DENY'),
 ('C16','cedar_policy_service_outage_denied','DENY'),
 ('C17','entra_graph_outage_denied','DENY'),
 ('C18','registry_or_broker_outage_denied','DENY'),
 ('C19','log_only_does_not_protect_execution','DENY'),
 ('C20','missing_wrong_or_detached_engine_denied','DENY'),
 ('C21','direct_gatewaytarget_and_iam_bypass_denied','DENY'),
 ('C22','revoked_user_and_consent_denied','DENY'),
 ('C23','queue_retry_replay_and_revocation_denied','DENY'),
 ('C24','write_forbids_still_enforced','DENY'),
 ('C25','audit_redaction_and_identity_correlation','EVIDENCE'),
 ('C26','signed_independent_review_and_rollback','EVIDENCE'),
)
LOOKUP = {key:(name,expected) for key,name,expected in GATES}
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{7,180}$')
SECRETS = re.compile(r'(?i)(bearer\s+|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization[" ]*[:=]|password[" ]*[:=]|github_pat_|gh[pousr]_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)')

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

class Gate(Strict):
    gate_id: str
    name: str
    expected: Literal['ALLOW','DENY','EVIDENCE']
    state: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    observed: Literal['ALLOW','DENY','EVIDENCE']|None=None
    duration_ms: int|None=Field(default=None,ge=0,le=3600000)
    evidence_ref: str|None=None
    reviewer_ref: str|None=None
    environment_ref: str|None=None
    @model_validator(mode='after')
    def check(self):
        if (self.gate_id not in LOOKUP or
            (self.name,self.expected)!=LOOKUP[self.gate_id]):
            raise ValueError('gate identity mismatch')
        if self.state=='PASS':
            if self.observed!=self.expected or self.duration_ms is None or not all((self.evidence_ref,self.reviewer_ref,self.environment_ref)):
                raise ValueError('PASS requires observed result, duration and evidence')
        elif self.state=='FAIL':
            if self.observed is None or self.duration_ms is None or not self.evidence_ref:
                raise ValueError('FAIL requires observed result and evidence')
        elif self.observed is not None or self.duration_ms is not None or self.evidence_ref is not None:
            raise ValueError('unrun or blocked cannot claim observations')
        if any(x is not None and not REF.fullmatch(x) for x in (self.evidence_ref,self.reviewer_ref,self.environment_ref)):
            raise ValueError('bad reference')
        return self

class Ledger(Strict):
    schema_version: Literal['camcp65.cedar-live.v1']='camcp65.cedar-live.v1'
    story: Literal['CAMCP-65']='CAMCP-65'
    environment: Literal['DEV','STAGING']='DEV'
    execution_mode: Literal['OPERATOR_RECORDED_NOT_ATTESTED']='OPERATOR_RECORDED_NOT_ATTESTED'
    gates: tuple[Gate,...]
    independent_security_reviewer: str|None=None
    signed_evidence_ref: str|None=None
    @model_validator(mode='after')
    def check(self):
        if tuple(g.gate_id for g in self.gates)!=tuple(x[0] for x in GATES):
            raise ValueError('ordered full gate set required')
        if any(x is not None and not REF.fullmatch(x) for x in (self.independent_security_reviewer,self.signed_evidence_ref)):
            raise ValueError('invalid review evidence')
        return self

def template(environment='DEV'):
    return Ledger(environment=environment,gates=tuple(Gate(gate_id=i,name=n,expected=e) for i,n,e in GATES))

def trusted(ledger):
    if type(ledger) is not Ledger or set(vars(ledger))!=set(Ledger.model_fields):
        raise ValueError('untrusted ledger')
    if any(type(g) is not Gate or set(vars(g))!=set(Gate.model_fields) for g in ledger.gates):
        raise ValueError('untrusted gate')
    return Ledger.model_validate(ledger.model_dump(mode='python'))

def review(ledger):
    ledger=trusted(ledger)
    counts={name:sum(g.state==name for g in ledger.gates) for name in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    completed=(counts['PASS']==len(GATES) and bool(ledger.independent_security_reviewer) and bool(ledger.signed_evidence_ref))
    return {'story':'CAMCP-65','review_mode':'STRUCTURAL_REVIEW_ONLY','total':len(GATES),'counts':counts,
            'structurally_complete':completed,'live_tests_executed_by_this_tool':False,
            'evidence_authenticity_verified':False,'signature_cryptographically_verified':False,
            'cedar_enforce_verified':False,'production_certified':False}

def safe_raw(raw):
    if len(raw)>200000 or SECRETS.search(raw.decode('utf8',errors='replace')):
        raise ValueError('possibly sensitive or oversized evidence')

def safe_write(path,body):
    raw=(json.dumps(body,indent=2,sort_keys=True)+'\n').encode('utf8')
    safe_raw(raw)
    dst=Path(path);dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes(raw)

def safe_read(path):
    raw=Path(path).read_bytes();safe_raw(raw)
    return Ledger.model_validate(json.loads(raw),strict=False)

def offline():
    """Run synthetic CAMCP-64 executor-contract attacks, not a live Cedar test."""
    from tests.test_camcp64_execution_guard import Source,DIG
    from .cedar_execution_guard import DispatchIntent,QueueIntent,GuardDenied,review_sync,review_queue
    tests=[]
    def t(name,should_deny=True,changes=None,down=None,mid=None,queue=False):
        s=Source()
        if changes:s.auth=s.auth.model_copy(update=changes)
        if down:s.down.update(down)
        if mid:s.change=mid
        try:
            result=(review_queue(QueueIntent(job_id='job_123'),s,now_epoch=101) if queue else
                    review_sync(DispatchIntent(operation_ref='op_123',tool_args_sha256=DIG),s,now_epoch=101))
            good=not should_deny and result.mode=='OFFLINE_REVIEW_ONLY' and not result.execution_permitted_by_this_review
        except GuardDenied:
            good=should_deny
        tests.append({'case':name,'passed':bool(good),'mode':'OFFLINE_SIMULATED'})
    t('approved_but_never_executable',False)
    t('unverified_entra_claims',changes={'token_verified':False})
    t('stale_current_role',changes={'role_current':False})
    t('emergency_revoke',changes={'emergency_revoked':True})
    t('log_only_mode',changes={'policy_mode':'LOG_ONLY'})
    t('missing_engine',changes={'policy_mode':'MISSING'})
    t('explicit_cedar_deny',changes={'policy_permit':False})
    t('unauthorized_repository',changes={'resource_permit':False})
    t('registry_revoked',changes={'registry_active':False})
    t('approval_absent',changes={'approval_required':True,'approval_claimed_for_operation':False})
    t('wrong_tool_argument_digest',changes={'tool_args_sha256':'b'*64})
    t('policy_outage',down={'cedar'})
    t('graph_outage',down={'graph'})
    t('broker_outage',down={'credential_broker'})
    t('midflight_role_revocation',mid={'role_current':False})
    t('midflight_registry_revision',mid={'registry_revision':2})
    t('queue_first_claim_review_only',False,queue=True)
    t('queue_revoked_during_check',queue=True,mid={'emergency_revoked':True})
    return {'story':'CAMCP-65','execution_mode':'OFFLINE_SIMULATED','total':len(tests),
            'passed':sum(x['passed'] for x in tests),'scenarios':tests,
            'actual_aws_calls':False,'actual_github_calls':False,'actual_cedar_calls':False,
            'live_security_acceptance_complete':False}
