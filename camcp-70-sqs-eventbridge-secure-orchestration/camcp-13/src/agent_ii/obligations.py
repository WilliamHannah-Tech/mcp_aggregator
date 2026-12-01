"""CAMCP-39: protected obligation-verification reference boundary.

NOT a deployed execution enforcement point. Use exclusively inside an IAM-protected
executor with trusted verifiers backed by approved audit, egress, masking and
approval services. Never deserialize evidence or verifier from an MCP request.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.agent_ii.contracts import AIRoute, PolicyDecision, PolicyEffect, RoutingStatus
from src.agent_ii.contract_boundary import DecisionWireV1, decision_to_wire

MAX_EVIDENCE_AGE_SECONDS = 60

class Obligation(str, Enum):
    AUDIT_DECISION = 'AUDIT_DECISION'
    REDACT_SECRETS = 'REDACT_SECRETS'
    ONPREM_ONLY = 'ONPREM_ONLY'
    PROHIBIT_EXTERNAL_EGRESS = 'PROHIBIT_EXTERNAL_EGRESS'
    COMPANY_INFERENCE_ONLY = 'COMPANY_INFERENCE_ONLY'
    REQUIRE_APPROVAL = 'REQUIRE_APPROVAL'

class EnforcementDenied(PermissionError):
    """Generic failure: do not leak sensitive policy or evidence details to clients."""

class ExecutionContext(BaseModel):
    """Created inside trusted executor; never assembled from client JSON."""
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)
    request_id: str = Field(min_length=8, max_length=120, pattern=r'^[A-Za-z0-9_-]+$')
    policy_version: str = Field(min_length=1,max_length=80)
    organization_policy_digest: str = Field(pattern=r'^[0-9a-f]{64}$')
    lineage_digest: str = Field(pattern=r'^[0-9a-f]{64}$')
    tenant_id: str = Field(min_length=1,max_length=80)
    route: AIRoute
    tool_name: str = Field(min_length=1,max_length=150)
    operation_digest: str = Field(pattern=r'^[0-9a-f]{64}$')

class VerifiedEvidence(BaseModel):
    """Metadata returned by trusted verifier ONLY; cannot serve as bearer token."""
    model_config=ConfigDict(extra='forbid', frozen=True, strict=True)
    obligation: Obligation
    request_id: str
    policy_version: str
    operation_digest: str = Field(pattern=r'^[0-9a-f]{64}$')
    route: AIRoute
    verified_at_epoch: int = Field(ge=1)
    expires_at_epoch: int = Field(ge=1)
    evidence_reference: str = Field(min_length=3, max_length=128, pattern=r'^[A-Za-z0-9_.:-]+$')

    @model_validator(mode='after')
    def chronology(self):
        if self.expires_at_epoch <= self.verified_at_epoch:
            raise ValueError('Evidence expiration invalid')
        return self

class ProtectedObligationVerifier(Protocol):
    """Implemented by protected executor-owned adapters, not MCP/LLM input.

    IMPORTANT: return evidence ONLY after performing the respective action/check:
    AUDIT_DECISION => durable audit write acknowledgement;
    REDACT_SECRETS => verified transformed output will be used for execution;
    REQUIRE_APPROVAL => approval record valid for exact operation/subject;
    COMPANY_INFERENCE_ONLY/ONPREM_ONLY/PROHIBIT_EXTERNAL_EGRESS =>
       actual provider credentials and network route enforce restriction.
    """
    def verify(self, obligation: Obligation, context: ExecutionContext) -> VerifiedEvidence: ...

@dataclass(frozen=True)
class EnforcementResult:
    """Decision for immediate trusted executor only, NOT a portable grant."""
    route: AIRoute
    request_id: str
    policy_version: str
    evidence_refs: tuple[str,...]
    # The operation must still be enforced atomically with the validated context.


def authorize_execution(*, decision: PolicyDecision, context: ExecutionContext,
                        verifier: ProtectedObligationVerifier, now_epoch: int) -> EnforcementResult:
    """Fail closed. Never accept client-supplied 'fulfilled obligations'.

    Enforces all declared obligations for BOTH ALLOW and RESTRICT, using only a
    protected verifier. This function does not implement actual egress blocking,
    secret masking or approval storage. Those must be supplied by production
    adapters in CAMCP-40/42 before invoking any model.
    """
    try:
        if (type(decision) is not PolicyDecision or type(context) is not ExecutionContext
            or type(now_epoch) is not int or now_epoch <= 0 or verifier is None):
            raise EnforcementDenied('Access denied')
        # Revalidate decision against strict public wire invariants.
        wire: DecisionWireV1 = decision_to_wire(decision)
        if (decision.effect not in (PolicyEffect.ALLOW, PolicyEffect.RESTRICT)
            or decision.routing_status != RoutingStatus.SELECTED
            or decision.selected_route is None
            or decision.selected_route != context.route
            or decision.request_id != context.request_id
            or decision.policy_version != context.policy_version):
            raise EnforcementDenied('Access denied')
        if not isinstance(decision.obligations, tuple) or not decision.obligations:
            # Every invocation must at least have the durable audit obligation.
            raise EnforcementDenied('Access denied')
        required = tuple(Obligation(o) for o in wire.obligations)
        if Obligation.AUDIT_DECISION not in required:
            raise EnforcementDenied('Access denied')
        if decision.effect == PolicyEffect.RESTRICT and not required:
            raise EnforcementDenied('Access denied')
        # Defense in depth: mandatory route guards even for malformed decisions.
        if Obligation.ONPREM_ONLY in required and context.route != AIRoute.COMPANY_ONPREM_LLM:
            raise EnforcementDenied('Access denied')
        if (Obligation.COMPANY_INFERENCE_ONLY in required
            and context.route == AIRoute.EXTERNAL_FM):
            raise EnforcementDenied('Access denied')
        if (Obligation.PROHIBIT_EXTERNAL_EGRESS in required
            and context.route != AIRoute.COMPANY_ONPREM_LLM):
            raise EnforcementDenied('Access denied')
        evidence_refs=[]
        for obligation in required:
            evidence = verifier.verify(obligation, context)
            if (type(evidence) is not VerifiedEvidence
                or evidence.obligation != obligation
                or evidence.request_id != context.request_id
                or evidence.policy_version != context.policy_version
                or evidence.route != context.route
                or evidence.operation_digest != context.operation_digest
                or evidence.verified_at_epoch > now_epoch
                or now_epoch >= evidence.expires_at_epoch
                or now_epoch - evidence.verified_at_epoch > MAX_EVIDENCE_AGE_SECONDS):
                raise EnforcementDenied('Access denied')
            evidence_refs.append(evidence.evidence_reference)
        if len(evidence_refs) != len(set(evidence_refs)):
            raise EnforcementDenied('Access denied')
        return EnforcementResult(route=context.route, request_id=context.request_id,
                                 policy_version=context.policy_version,
                                 evidence_refs=tuple(evidence_refs))
    except Exception as exc:
        raise EnforcementDenied('Access denied') from exc
