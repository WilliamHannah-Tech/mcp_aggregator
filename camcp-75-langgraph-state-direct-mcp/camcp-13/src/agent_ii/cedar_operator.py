"""CAMCP-66 paperwork-only Cedar operator and architecture-defense handoff.

Never runs cloud operations, signs evidence or certifies production security.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .cedar_acceptance import Ledger, review as review_live, safe_read as read_live

CONTROLS = (
 'aws_environment_owner_budget_and_service_quotas',
 'jwt_issuer_audience_signature_entra_role_and_graph_revocation',
 'current_reader_developer_admin_role_mapping',
 'registry_iam_separation_grant_revisions_and_emergency_deny',
 'actual_gateway_tool_schema_and_catalog_hash_review',
 'exact_cedar_gateway_actions_resource_and_repository_context',
 'cedar_schema_semantic_validation_fail_on_any_findings',
 'cedar_policy_version_pin_and_independent_change_review',
 'engine_iam_authorize_actions_and_get_policy_engine',
 'update_gateway_iam_admin_only_and_mode_drift_detection',
 'log_only_canary_and_enforce_negative_tests',
 'human_approval_issuer_mfa_separation_and_atomic_claim',
 'github_readonly_and_privileged_write_separation',
 'per_user_oauth_repository_access_and_credential_storage',
 'execution_and_sqs_retry_current_authorization_no_fallback',
 'direct_target_bypass_iam_and_network_egress_controls',
 'cedar_graph_registry_broker_outage_monitoring_and_redaction',
 'cost_alarm_retention_incident_quarantine_and_rollback',
 'independent_security_review_and_evidence_authenticity',
 'individual_student_architecture_defense_and_examiner',
)
RUBRIC = (
 ('trust_boundaries',15),('rbac_and_cedar',15),('repository_context',15),
 ('privileged_approval',15),('enforce_change_control',10),
 ('outage_queue_revocation',10),('operator_incident_cost',10),('oral_defense',10),
)
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{7,180}$')
DANGER = re.compile(r'(?i)(bearer\s+|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization[" ]*[:=]|password[" ]*[:=]|github_pat_|gh[pousr]_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)')

class Strict(BaseModel):
    model_config=ConfigDict(extra='forbid',frozen=True,strict=True)

def valid_ref(value):
    return value is None or bool(REF.fullmatch(value) and not DANGER.search(value))

class Control(Strict):
    id: str
    status: Literal['NOT_RUN','PASS','FAIL','BLOCKED']='NOT_RUN'
    evidence_ref: str|None=None
    reviewer_ref: str|None=None
    @model_validator(mode='after')
    def checked(self):
        if self.id not in CONTROLS:raise ValueError('invalid control')
        if not all(valid_ref(x) for x in (self.evidence_ref,self.reviewer_ref)):raise ValueError('invalid evidence reference')
        if self.status=='PASS' and not (self.evidence_ref and self.reviewer_ref):raise ValueError('PASS needs evidence and reviewer')
        if self.status=='NOT_RUN' and (self.evidence_ref or self.reviewer_ref):raise ValueError('NOT_RUN cannot carry evidence')
        return self

class Score(Strict):
    section: str
    points: int=Field(ge=0,le=100)
    examiner_ref: str|None=None
    evidence_ref: str|None=None
    @model_validator(mode='after')
    def checked(self):
        rubric=dict(RUBRIC)
        if self.section not in rubric or self.points>rubric[self.section]:raise ValueError('score outside rubric')
        if not valid_ref(self.examiner_ref) or not valid_ref(self.evidence_ref):raise ValueError('unsafe exam refs')
        if self.points>0 and not (self.examiner_ref and self.evidence_ref):raise ValueError('positive score needs examiner and evidence')
        return self

class Manifest(Strict):
    schema_version: Literal['camcp66.cedar-operator.v1']='camcp66.cedar-operator.v1'
    story: Literal['CAMCP-66']='CAMCP-66'
    environment: Literal['DEV','STAGING']='DEV'
    controls: tuple[Control,...]
    defense: tuple[Score,...]
    student_ref: str|None=None
    independent_security_reviewer: str|None=None
    signed_security_evidence_ref: str|None=None
    change_ticket_ref: str|None=None
    @model_validator(mode='after')
    def checked(self):
        if tuple(x.id for x in self.controls)!=CONTROLS:raise ValueError('complete ordered controls required')
        if tuple(x.section for x in self.defense)!=tuple(k for k,_ in RUBRIC):raise ValueError('complete ordered rubric required')
        if not all(valid_ref(x) for x in (self.student_ref,self.independent_security_reviewer,self.signed_security_evidence_ref,self.change_ticket_ref)):
            raise ValueError('unsafe attestation refs')
        return self

def template(environment='DEV'):
    return Manifest(environment=environment,
        controls=tuple(Control(id=x) for x in CONTROLS),
        defense=tuple(Score(section=k,points=0) for k,_ in RUBRIC))

def trusted(obj,cls):
    if type(obj) is not cls or set(vars(obj))!=set(cls.model_fields) or obj.__pydantic_extra__:
        raise ValueError('untrusted model')
    return cls.model_validate(obj.model_dump(mode='python'))

def review(manifest:Manifest,live:Ledger):
    if type(manifest) is not Manifest or set(vars(manifest))!=set(Manifest.model_fields):
        raise ValueError('untrusted manifest')
    for x in manifest.controls: trusted(x,Control)
    for x in manifest.defense: trusted(x,Score)
    manifest=trusted(manifest,Manifest)
    live_report=review_live(live)
    counts={k:sum(c.status==k for c in manifest.controls) for k in ('NOT_RUN','PASS','FAIL','BLOCKED')}
    points=sum(s.points for s in manifest.defense)
    same_env=manifest.environment==live.environment
    # 80/100 and positive evidence for each critical section; scoring is paperwork, never proof.
    defense_complete=bool(points>=80 and all(s.points>0 for s in manifest.defense) and manifest.student_ref)
    operator_complete=bool(counts['PASS']==len(CONTROLS) and manifest.independent_security_reviewer and
        manifest.signed_security_evidence_ref and manifest.change_ticket_ref)
    structural_complete=bool(operator_complete and defense_complete and same_env and live_report['structurally_complete'])
    return {'story':'CAMCP-66','epic':'CAMCP-7','review_mode':'STRUCTURAL_REVIEW_ONLY',
        'operator_controls':len(CONTROLS),'operator_counts':counts,
        'cedar_live_gates':live_report['total'],'cedar_live_counts':live_report['counts'],
        'environment_matches_live_ledger':same_env,'exam_points':points,'exam_max_points':100,
        'defense_paperwork_complete':defense_complete,'operator_paperwork_complete':operator_complete,
        'handoff_structurally_complete':structural_complete,
        'live_tests_performed_by_this_tool':False,'aws_calls_performed':False,
        'evidence_authenticity_verified':False,'reviewer_identity_verified':False,
        'signature_cryptographically_verified':False,'production_certified':False}

def safe_bytes(raw:bytes):
    if len(raw)>180000 or DANGER.search(raw.decode('utf8',errors='replace')):
        raise ValueError('oversized or sensitive evidence')

def save(path,data):
    raw=(json.dumps(data,indent=2,sort_keys=True)+'\n').encode('utf8'); safe_bytes(raw)
    p=Path(path); p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)

def load(path):
    raw=Path(path).read_bytes();safe_bytes(raw)
    return Manifest.model_validate_json(raw)

def load_live(path):return read_live(path)
