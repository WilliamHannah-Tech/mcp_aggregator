"""CAMCP-74 local-only operator review of CAMCP-73 paperwork.

The review never verifies real signatures, AWS events, Github authorization,
CDK deploys, or production readiness. All evidence is untrusted operator input.
"""
from __future__ import annotations
import json
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .live_acceptance import Ledger, trusted as trusted_live, SECRET, REF

CONTROLS=(
 ('O01','approved_environment_and_account_inventory'),
 ('O02','approved_cdk_change_ticket_and_diff'),
 ('O03','state_machine_definition_aws_validation'),
 ('O04','lambda_artifact_hash_and_runtime_ownership'),
 ('O05','state_machine_execution_role_scoped'),
 ('O06','lambda_iam_and_resource_policies_scoped'),
 ('O07','cedar_engine_enforce_and_direct_bypass_denial'),
 ('O08','entra_jwt_graph_user_consent_and_emergency_revoke'),
 ('O09','reviewer_mfa_separation_of_duties'),
 ('O10','task_token_vault_kms_same_account_dispatch'),
 ('O11','approval_callback_generation_expiry_and_heartbeat'),
 ('O12','eventbridge_bus_rule_source_policy'),
 ('O13','sqs_partial_failures_fifo_dlq_redrive'),
 ('O14','dynamodb_consistent_read_cas_ttl_revoke'),
 ('O15','s3_kms_object_version_and_recovery_validation'),
 ('O16','github_approved_target_and_repo_permission'),
 ('O17','write_ledger_reconciliation_no_blind_retry'),
 ('O18','step_functions_redrive_reevaluates_authorization'),
 ('O19','cloudwatch_no_execution_data_or_secrets'),
 ('O20','alarms_and_oncall_rollback_runbook'),
 ('O21','cost_budgets_transitions_lambda_sqs_logs'),
 ('O22','incident_rotation_and_replay_containment'),
 ('O23','cdk_destroy_retention_and_data_cleanup'),
 ('O24','independent_security_signoff_and_student_handoff'),
)
SECTIONS=(
 ('trust_boundaries',15),('standard_workflow_and_iam',15),
 ('human_approval_and_task_tokens',15),('event_ingress_and_replay',10),
 ('durable_checkpoint_and_recovery',15),('github_idempotency',15),
 ('observability_cost_rollback',10),('individual_oral_defense',5),
)
CONTROL_LOOKUP=dict(CONTROLS)

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)

class Control(Strict):
    control_id: str
    name: str
    state: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref: str|None=None
    reviewer_ref: str|None=None
    environment_ref: str|None=None
    @model_validator(mode='after')
    def verify(self):
        if CONTROL_LOOKUP.get(self.control_id)!=self.name: raise ValueError('unknown or renamed control')
        refs=(self.evidence_ref,self.reviewer_ref,self.environment_ref)
        if self.state=='PASS' and not all(refs): raise ValueError('PASS requires three references')
        if self.state=='FAIL' and not self.evidence_ref: raise ValueError('FAIL requires observed evidence')
        if self.state in ('NOT_RUN','BLOCKED') and any(x is not None for x in refs): raise ValueError('nonexecuted control cannot contain evidence')
        if any(x is not None and (not REF.fullmatch(x) or SECRET.search(x)) for x in refs): raise ValueError('unsafe evidence')
        return self

class Grade(Strict):
    section: str
    max_points: int
    earned: int=Field(default=0,ge=0)
    examiner_ref: str|None=None
    defense_evidence_ref: str|None=None
    @model_validator(mode='after')
    def verify(self):
        expected=dict(SECTIONS)
        if expected.get(self.section)!=self.max_points or self.earned>self.max_points: raise ValueError('invalid grading limit')
        refs=(self.examiner_ref,self.defense_evidence_ref)
        if self.earned and not all(refs): raise ValueError('grades require examiner and evidence')
        if (self.examiner_ref is None)!=(self.defense_evidence_ref is None): raise ValueError('incomplete grade evidence')
        if any(x is not None and (not REF.fullmatch(x) or SECRET.search(x)) for x in refs): raise ValueError('unsafe grading ref')
        return self

class OperatorManifest(Strict):
    schema_version: Literal['camcp74.workflow-operator.v1']='camcp74.workflow-operator.v1'
    story: Literal['CAMCP-74']='CAMCP-74'
    environment: Literal['DEV','STAGING']='DEV'
    recorded_mode: Literal['OPERATOR_ENTERED_NOT_ATTESTED']='OPERATOR_ENTERED_NOT_ATTESTED'
    controls: tuple[Control,...]
    grades: tuple[Grade,...]
    independent_security_reviewer: str|None=None
    signed_evidence_ref: str|None=None
    @model_validator(mode='after')
    def verify(self):
        if tuple(c.control_id for c in self.controls)!=tuple(c[0] for c in CONTROLS):raise ValueError('missing/reordered/duplicate controls')
        if tuple(g.section for g in self.grades)!=tuple(g[0] for g in SECTIONS):raise ValueError('missing/reordered/duplicate grades')
        for ref in (self.independent_security_reviewer,self.signed_evidence_ref):
            if ref is not None and (not REF.fullmatch(ref) or SECRET.search(ref)):raise ValueError('unsafe reviewer reference')
        return self

def template(environment='DEV'):
    return OperatorManifest(environment=environment,
      controls=tuple(Control(control_id=c,name=n) for c,n in CONTROLS),
      grades=tuple(Grade(section=s,max_points=p) for s,p in SECTIONS))

def _trusted_operator(m):
    if type(m) is not OperatorManifest or set(vars(m))!=set(OperatorManifest.model_fields):raise ValueError('untrusted manifest')
    if any(type(c) is not Control or set(vars(c))!=set(Control.model_fields) for c in m.controls):raise ValueError('untrusted control')
    if any(type(g) is not Grade or set(vars(g))!=set(Grade.model_fields) for g in m.grades):raise ValueError('untrusted grade')
    return OperatorManifest.model_validate(m.model_dump(mode='python'))

def review(operator:OperatorManifest,live:Ledger):
    op=_trusted_operator(operator); live=trusted_live(live)
    if op.environment!=live.environment:raise ValueError('environment mismatch')
    control_counts={s:sum(c.state==s for c in op.controls) for s in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    live_counts={s:sum(g.state==s for g in live.gates) for s in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    grade=sum(g.earned for g in op.grades)
    all_controls=control_counts['PASS']==len(CONTROLS)
    all_live=live_counts['PASS']==len(live.gates)
    complete=all_controls and all_live and grade>=80 and all((op.independent_security_reviewer,op.signed_evidence_ref,live.independent_security_reviewer,live.signed_evidence_ref))
    return {
      'story':'CAMCP-74','mode':'STRUCTURAL_REVIEW_ONLY','environment':op.environment,
      'operator_total':len(CONTROLS),'operator_counts':control_counts,
      'live_gate_total':len(live.gates),'live_gate_counts':live_counts,
      'student_score':grade,'student_total_possible':sum(p for _,p in SECTIONS),
      'student_threshold_met':grade>=80,'structurally_complete':bool(complete),
      'aws_evidence_authenticated':False,'github_evidence_authenticated':False,
      'signature_cryptographically_verified':False,'cdk_deployed_by_this_tool':False,
      'actual_callback_verified':False,'actual_write_verified':False,
      'production_certified':False,
    }

def safe_read(path):
    from .live_acceptance import LIMIT, safe_raw
    raw=Path(path).read_bytes();safe_raw(raw)
    return OperatorManifest.model_validate(json.loads(raw),strict=False)

def safe_write(path,data):
    from .live_acceptance import safe_write as write
    write(path,data)
