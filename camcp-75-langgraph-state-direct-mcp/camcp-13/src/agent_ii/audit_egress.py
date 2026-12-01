"""CAMCP-42 audit and egress planning contracts. NOT live network enforcement.

All data here is sanitized metadata. Approval authenticity and actual network egress
must be proved by separate IAM/network controls with signed reviewer evidence.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import re
from enum import Enum
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from src.agent_ii.contracts import AIRoute, DataClassification, PolicyEffect

HEX = r"^[a-f0-9]{64}$"
TOKEN = r"^[A-Za-z0-9_.:-]{2,120}$"
class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

class AuditEnvelope(Strict):
    schema_version: Literal["camcp.audit.v1"] = "camcp.audit.v1"
    request_id: str = Field(pattern=TOKEN)
    policy_version: str = Field(pattern=TOKEN)
    policy_digest: str = Field(pattern=HEX)
    classification_lineage_digest: str = Field(pattern=HEX)
    tenant_reference_digest: str = Field(pattern=HEX)
    principal_reference_digest: str = Field(pattern=HEX)
    operation_digest: str = Field(pattern=HEX)
    effect: PolicyEffect
    reason_code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    route: AIRoute | None = None
    obligations: tuple[str, ...] = ()
    timestamp_epoch: int = Field(gt=0)

    @model_validator(mode="after")
    def secure(self):
        if self.effect in (PolicyEffect.DENY, PolicyEffect.INDETERMINATE) and self.route is not None:
            raise ValueError("Denied outcome cannot contain an execution route")
        if self.effect in (PolicyEffect.ALLOW, PolicyEffect.RESTRICT) and self.route is None:
            raise ValueError("Eligible outcome needs route")
        if len(set(self.obligations)) != len(self.obligations) or len(self.obligations) > 16:
            raise ValueError("Invalid obligations")
        if any(not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", x) for x in self.obligations):
            raise ValueError("Invalid obligation name")
        return self

def pseudonymize(identifier: str, *, secret_salt: bytes) -> str:
    """HMAC-like keyed digest; use high-entropy separately stored salt, never log the salt."""
    import hmac
    if not isinstance(identifier, str) or not identifier or not isinstance(secret_salt, bytes) or len(secret_salt) < 32:
        raise ValueError("Invalid pseudonymization configuration")
    return hmac.new(secret_salt, identifier.encode("utf-8"), hashlib.sha256).hexdigest()

def audit_canonical_json(audit: AuditEnvelope) -> str:
    if type(audit) is not AuditEnvelope:
        raise ValueError("Invalid audit envelope")
    data = audit.model_dump(mode="json")
    data["obligations"] = sorted(data["obligations"])
    return json.dumps(data, separators=(",", ":"), sort_keys=True)

def audit_digest(audit: AuditEnvelope) -> str:
    return hashlib.sha256(audit_canonical_json(audit).encode()).hexdigest()

class EgressScope(str, Enum):
    NO_NETWORK = "NO_NETWORK"
    APPROVED_PRIVATE = "APPROVED_PRIVATE"
    APPROVED_COMPANY_CLOUD = "APPROVED_COMPANY_CLOUD"
    APPROVED_EXTERNAL = "APPROVED_EXTERNAL"

class EgressRule(Strict):
    route: AIRoute
    scope: EgressScope
    # Only explicit HTTPS FQDNs for company cloud/external. No wildcard or IP literals.
    approved_hosts: tuple[str, ...] = ()
    policy_version: str = Field(pattern=TOKEN)
    network_control_reference: str = Field(pattern=TOKEN)

    @model_validator(mode="after")
    def enforce_shape(self):
        required = {AIRoute.COMPANY_ONPREM_LLM: EgressScope.APPROVED_PRIVATE,
                    AIRoute.COMPANY_CLOUD_LLM: EgressScope.APPROVED_COMPANY_CLOUD,
                    AIRoute.EXTERNAL_FM: EgressScope.APPROVED_EXTERNAL}
        if self.scope != required[self.route]:
            raise ValueError("Route and egress class inconsistent")
        if not self.approved_hosts or len(self.approved_hosts) > 16:
            raise ValueError("Explicit destination allowlist required")
        if len(self.approved_hosts) != len(set(self.approved_hosts)):
            raise ValueError("Duplicate destination")
        for host in self.approved_hosts:
            if not re.fullmatch(r"(?=.{4,253}$)[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?)+", host):
                raise ValueError("Invalid or wildcard destination")
            try: ipaddress.ip_address(host)
            except ValueError: pass
            else: raise ValueError("IP literal forbidden")
        return self

class EgressVerdict(Strict):
    eligible: bool
    reason_code: str
    approved_hosts: tuple[str, ...] = ()
    requires_live_network_proof: bool = True

def plan_egress(*, classification: DataClassification, route: AIRoute,
                rule: EgressRule, policy_version: str) -> EgressVerdict:
    """Pure policy preflight, NOT VPC/firewall/credential enforcement."""
    try:
        if not (type(classification) is DataClassification and type(route) is AIRoute
                and type(rule) is EgressRule and type(policy_version) is str
                and rule.route == route and rule.policy_version == policy_version):
            raise ValueError("Mismatch")
        rank = int(classification.value[1:])
        if (rank >= 8 and route != AIRoute.COMPANY_ONPREM_LLM) or (rank == 7 and route == AIRoute.EXTERNAL_FM):
            raise ValueError("Classification prohibits route")
        return EgressVerdict(eligible=True, reason_code="POLICY_ELIGIBLE_NOT_ENFORCED", approved_hosts=rule.approved_hosts)
    except Exception:
        return EgressVerdict(eligible=False, reason_code="EGRESS_DENIED")

class LiveGate(Strict):
    gate_id: str = Field(pattern=r"^L(?:0[1-9]|1[0-8])$")
    status: Literal["NOT_RUN", "PASS", "FAIL", "BLOCKED"] = "NOT_RUN"
    evidence_reference: str | None = None
    reviewer_reference: str | None = None

    @model_validator(mode="after")
    def verify(self):
        if self.status == "PASS" and (not self.evidence_reference or not self.reviewer_reference):
            raise ValueError("Passing gate requires evidence and reviewer")
        for item in (self.evidence_reference, self.reviewer_reference):
            if item is not None and not re.fullmatch(TOKEN, item):
                raise ValueError("Invalid reference")
        return self

GATE_IDS = tuple(f"L{i:02}" for i in range(1,19))
class LiveLedger(Strict):
    schema_version: Literal["camcp.agent-ii.live.v1"] = "camcp.agent-ii.live.v1"
    gates: tuple[LiveGate, ...] = tuple(LiveGate(gate_id=x) for x in GATE_IDS)
    independent_security_reviewer: str | None = None
    signed_evidence_manifest_sha256: str | None = None
    signed_evidence_signature_reference: str | None = None

    @model_validator(mode="after")
    def verify(self):
        if tuple(g.gate_id for g in self.gates) != GATE_IDS:
            raise ValueError("Missing, reordered or duplicate gates")
        if self.signed_evidence_manifest_sha256 is not None and not re.fullmatch(HEX, self.signed_evidence_manifest_sha256):
            raise ValueError("Invalid signed evidence digest")
        return self

def assess_ledger(ledger: LiveLedger) -> dict:
    """Structural review only; does NOT verify signatures or evidence authenticity."""
    if type(ledger) is not LiveLedger:
        raise ValueError("Invalid ledger")
    statuses = {g.status for g in ledger.gates}
    refs = all(g.evidence_reference and g.reviewer_reference for g in ledger.gates)
    complete = statuses == {"PASS"} and bool(refs) and all((ledger.independent_security_reviewer,
        ledger.signed_evidence_manifest_sha256, ledger.signed_evidence_signature_reference))
    return {"structural_evidence_complete": bool(complete), "live_tests_performed_by_this_checker": False,
            "signature_verified_by_this_checker": False, "production_certified": False,
            "gate_counts": {s: sum(g.status == s for g in ledger.gates) for s in ("PASS","FAIL","BLOCKED","NOT_RUN")}}
