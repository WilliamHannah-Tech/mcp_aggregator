"""CAMCP-50: structural operations handoff; never certifies a cloud deployment.

This module checks *references to* independently gathered evidence. It neither
fetches nor verifies cloud evidence, signatures, credential-provider configuration,
nor IAM grants. Caller-supplied references are not attestations.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.mcp_trust.resilience import LiveLedger, review as review_live, safe_read

SENSITIVE = re.compile(r"(?i)(bearer\s|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization\s*[:=]|password\s*[:=]|github_pat_|ghp_[A-Za-z0-9]{8}|eyJ[A-Za-z0-9_-]{15,}\.)")
REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./:-]{7,199}$")
REQUIRED_CONTROLS = (
    "aws_account_region_and_owner",
    "entra_and_gateway_interceptor",
    "registry_reader_admin_writer_iam",
    "registry_revision_and_audit_sink",
    "github_oauth_app_provider_callback",
    "delegated_consent_and_scope_isolation",
    "explicit_service_identity_no_fallback",
    "gateway_target_and_policy_enforce",
    "credential_rotation_and_recovery",
    "direct_invocation_and_queue_bypass",
    "tls_dns_egress_and_redirects",
    "cost_alarms_and_log_retention",
    "incident_disable_and_rollback",
    "independent_signature_validation",
)

class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",frozen=True,strict=True)

class Control(Strict):
    id: str
    state: Literal["NOT_RUN","PASS","FAIL","BLOCKED"] = "NOT_RUN"
    evidence_ref: str | None = None
    reviewer_ref: str | None = None

    @model_validator(mode="after")
    def validate_control(self):
        if self.id not in REQUIRED_CONTROLS:
            raise ValueError("unknown control")
        for value in (self.evidence_ref,self.reviewer_ref):
            if value is not None and (not REFERENCE.fullmatch(value) or SENSITIVE.search(value)):
                raise ValueError("unsafe evidence reference")
        if self.state == "PASS" and (not self.evidence_ref or not self.reviewer_ref):
            raise ValueError("PASS needs evidence and reviewer references")
        if self.state == "NOT_RUN" and (self.evidence_ref or self.reviewer_ref):
            raise ValueError("NOT_RUN cannot include evidence")
        return self

class OperatorManifest(Strict):
    schema_version: Literal["camcp50.operator.v1"] = "camcp50.operator.v1"
    epic: Literal["CAMCP-5"] = "CAMCP-5"
    story: Literal["CAMCP-50"] = "CAMCP-50"
    environment: Literal["DEV","STAGING"] = "DEV"
    controls: tuple[Control,...]
    independent_security_reviewer: str | None = None
    signed_operator_evidence_ref: str | None = None

    @model_validator(mode="after")
    def validate_all(self):
        if tuple(c.id for c in self.controls) != REQUIRED_CONTROLS:
            raise ValueError("control list must exactly match known ordering")
        for v in (self.independent_security_reviewer,self.signed_operator_evidence_ref):
            if v is not None and (not REFERENCE.fullmatch(v) or SENSITIVE.search(v)):
                raise ValueError("unsafe reviewer/signature reference")
        return self

def template() -> OperatorManifest:
    return OperatorManifest(controls=tuple(Control(id=i) for i in REQUIRED_CONTROLS))

def review(operator: OperatorManifest, live: LiveLedger) -> dict:
    live_report=review_live(live)
    passed=sum(c.state == "PASS" for c in operator.controls)
    failed=sum(c.state == "FAIL" for c in operator.controls)
    blocked=sum(c.state == "BLOCKED" for c in operator.controls)
    not_run=sum(c.state == "NOT_RUN" for c in operator.controls)
    controls_complete=(passed == len(REQUIRED_CONTROLS) and bool(operator.independent_security_reviewer)
                       and bool(operator.signed_operator_evidence_ref))
    structurally_complete=bool(controls_complete and live_report["structurally_complete"])
    return {"story":"CAMCP-50", "epic":"CAMCP-5", "mode":"STRUCTURAL_HANDOFF_REVIEW_ONLY",
            "control_count":len(REQUIRED_CONTROLS),"control_passed":passed,"control_failed":failed,
            "control_blocked":blocked,"control_not_run":not_run,
            "camcp49_live_gates":live_report["total"],
            "camcp49_live_passed":live_report["passed_count"],
            "camcp49_live_not_run":live_report["not_run_count"],
            "camcp49_live_failed":live_report["failed_count"],
            "camcp49_live_blocked":live_report["blocked_count"],
            "operator_controls_structurally_complete":controls_complete,
            "handoff_structurally_complete":structurally_complete,
            "signature_verified_by_tool":False,"evidence_authenticity_verified_by_tool":False,
            "live_cloud_tested_by_tool":False,"production_certified":False,
            "ready_for_independent_security_review":structurally_complete}

def load_manifest(path: str | Path) -> OperatorManifest:
    import json
    b=Path(path).read_bytes()
    if len(b)>100000 or SENSITIVE.search(b.decode("utf-8",errors="replace")):
        raise ValueError("potential credential in operator manifest")
    return OperatorManifest.model_validate(json.loads(b),strict=False)
