"""CAMCP-58 offline structural GitHub MCP handoff; never certifies live security.

Records evidence references, not secrets. Caller supplied records are untrusted paperwork,
not cryptographic attestations or proof that GitHub/AWS/Entra tests occurred.
"""
from __future__ import annotations
import json
import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, model_validator
from .github_live_acceptance import GitHubLiveLedger, review as review_live, safe_read as read_live

CONTROLS = (
    'aws_account_region_owner_and_budget',
    'entra_jwt_roles_and_emergency_revocation',
    'mcp_trust_registry_iam_writer_reader_and_audit',
    'github_oauth_app_secret_storage_and_unique_callback',
    'approved_scopes_provider_and_app_return_url',
    'per_user_jwt_bound_oauth_consent_and_revocation',
    'readonly_endpoint_and_network_egress',
    'gateway_target_status_creation_and_rollback',
    'mcp_tools_list_review_and_schema_fingerprints',
    'sync_pending_auth_drift_quarantine_and_policy_deny',
    'agent_ii_cedar_enforce_tools_and_repository_arguments',
    'github_independent_repo_permissions_two_users',
    'direct_target_worker_retry_and_replay_denials',
    'logging_redaction_retention_and_cost_alarms',
    'credential_rotation_incident_disable_and_recovery',
    'signed_independent_security_review_and_student_defense',
)
REF = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_./:-]{7,180}$')
DANGER = re.compile(r'(?i)(bearer\s+|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization[" ]*[:=]|password[" ]*[:=]|github_pat_|ghp_[A-Za-z0-9]{8}|gho_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)')

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class OperatorControl(Strict):
    id: str
    status: Literal['NOT_RUN','PASS','FAIL','BLOCKED'] = 'NOT_RUN'
    evidence_ref: str | None = None
    reviewer_ref: str | None = None

    @model_validator(mode='after')
    def check(self):
        if self.id not in CONTROLS:
            raise ValueError('unknown operator control')
        for r in (self.evidence_ref,self.reviewer_ref):
            if r is not None and (not REF.fullmatch(r) or DANGER.search(r)):
                raise ValueError('unsafe evidence reference')
        if self.status == 'PASS' and (not self.evidence_ref or not self.reviewer_ref):
            raise ValueError('PASS needs both evidence and reviewer references')
        if self.status == 'NOT_RUN' and (self.evidence_ref or self.reviewer_ref):
            raise ValueError('unrun control cannot carry evidence')
        return self

class GitHubOperatorManifest(Strict):
    schema_version: Literal['camcp58.github-operator.v1'] = 'camcp58.github-operator.v1'
    epic: Literal['CAMCP-6'] = 'CAMCP-6'
    story: Literal['CAMCP-58'] = 'CAMCP-58'
    environment: Literal['DEV','STAGING'] = 'DEV'
    controls: tuple[OperatorControl, ...]
    independent_security_reviewer: str | None = None
    signed_operator_evidence_ref: str | None = None
    defense_examiner_ref: str | None = None

    @model_validator(mode='after')
    def check(self):
        if tuple(x.id for x in self.controls) != CONTROLS:
            raise ValueError('missing, duplicate or reordered controls')
        for r in (self.independent_security_reviewer,self.signed_operator_evidence_ref,self.defense_examiner_ref):
            if r is not None and (not REF.fullmatch(r) or DANGER.search(r)):
                raise ValueError('unsafe reviewer or signature ref')
        return self


def template() -> GitHubOperatorManifest:
    return GitHubOperatorManifest(controls=tuple(OperatorControl(id=x) for x in CONTROLS))


def review(operator: GitHubOperatorManifest, live: GitHubLiveLedger) -> dict:
    # Validate even if the Pydantic object was produced via model_copy(update=...).
    operator = GitHubOperatorManifest.model_validate_json(operator.model_dump_json())
    live = GitHubLiveLedger.model_validate_json(live.model_dump_json())
    live_report = review_live(live)
    counts = {k: sum(c.status == k for c in operator.controls)
              for k in ('PASS','FAIL','BLOCKED','NOT_RUN')}
    same_environment = operator.environment == live.environment
    operator_complete = bool(counts['PASS'] == len(CONTROLS)
                             and operator.independent_security_reviewer
                             and operator.signed_operator_evidence_ref
                             and operator.defense_examiner_ref)
    structural_complete = bool(operator_complete and same_environment
                               and live_report['structurally_complete'])
    return {
        'story':'CAMCP-58', 'epic':'CAMCP-6',
        'mode':'STRUCTURAL_REVIEW_ONLY',
        'environment_matches_live_ledger':same_environment,
        'operator_controls':len(CONTROLS),
        'operator_counts':counts,
        'github_live_gates':live_report['total'],
        'github_live_counts':live_report['counts'],
        'operator_structurally_complete':operator_complete,
        'handoff_structurally_complete':structural_complete,
        'ready_for_independent_security_review':structural_complete,
        'actual_github_calls':False,
        'actual_aws_calls':False,
        'actual_entra_calls':False,
        'evidence_authenticity_verified':False,
        'signature_cryptographically_verified':False,
        'operator_identity_verified':False,
        'production_certified':False,
    }


def load_manifest(path: str | Path) -> GitHubOperatorManifest:
    raw = Path(path).read_bytes()
    if len(raw) > 120_000 or DANGER.search(raw.decode('utf-8',errors='replace')):
        raise ValueError('operator manifest potentially contains secrets')
    return GitHubOperatorManifest.model_validate_json(raw)


def load_live(path: str | Path) -> GitHubLiveLedger:
    return read_live(path)
