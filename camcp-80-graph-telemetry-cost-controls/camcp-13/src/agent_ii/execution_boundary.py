"""CAMCP-40 SDK-neutral trusted execution REFERENCE boundary (NOT deployed).

The queue message carries only a job_id. External JSON never supplies principal,
classification, entitlements, policies, approvals, route, or execution grant.
Production must implement the TrustedServices interface with IAM-isolated adapters,
a conditional durable job claim, authenticated token validation, and real egress
controls. Fail closed on every dependency error. No model or tool invoked by default.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Callable, Protocol

from pydantic import BaseModel, ConfigDict, Field

from src.agent_ii.contract_boundary import UntrustedToolIntent, ApprovedPolicySnapshot, TrustedProviderSnapshot
from src.agent_ii.classification import ResolvedClassification
from src.agent_ii.intersection import TenantPolicy, intersect
from src.agent_ii.obligations import ExecutionContext, ProtectedObligationVerifier, authorize_execution
from src.agent_ii.contracts import AIRoute, DataClassification
from src.identity.entitlement_freshness import FreshEntitlement
from src.identity.verified_principal import VerifiedPrincipal

_JOB = re.compile(r'^[A-Za-z0-9_-]{12,100}$')

class ExecutionDenied(PermissionError):
    """Never expose token, subject, policy details or operation payload."""

class GatewayIntent(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    intent: UntrustedToolIntent
    resource_ids: tuple[str, ...] = Field(min_length=1, max_length=32)
    # No principal, labels, user roles, provider health or caller policy override.

class QueueReference(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    job_id: str = Field(min_length=12, max_length=100, pattern=r'^[A-Za-z0-9_-]+$')

@dataclass(frozen=True)
class StoredJob:
    """Returned ONLY from an authenticated, immutable job store, never SQS JSON."""
    job_id: str
    tenant_id: str
    user_object_id: str
    intent: UntrustedToolIntent
    resource_ids: tuple[str, ...]
    payload_digest: str
    # JWTs and old policy decisions must not be embedded in durable job records.

@dataclass(frozen=True)
class PreparedExecution:
    """In-process dispatch metadata, NOT a portable authorization credential."""
    request_id: str
    route: AIRoute
    tool_name: str
    policy_version: str
    classification: DataClassification
    operation_digest: str

class TrustedServices(Protocol):
    """Implement within the IAM-protected execution process, not by caller injection.

    authenticate_gateway performs CAMCP-24 JWT signature + CAMCP-25 current Graph
    role + strongly-consistent Dynamo revoke check; reauthorize_job must obtain
    a *fresh* delegated user authorization from a protected auth/identity service
    (not a cached queue role or expired JWT) and recheck current role/revoke.
    """
    def authenticate_gateway(self, raw_token: str) -> FreshEntitlement: ...
    def reauthorize_job(self, job: StoredJob) -> FreshEntitlement: ...
    def read_job(self, job_id: str) -> StoredJob: ...
    def claim_job_once(self, job_id: str) -> bool: ...
    def resolve_classification(self, tenant_id: str, resource_ids: tuple[str, ...]) -> ResolvedClassification: ...
    def provider_snapshot(self, tenant_id: str) -> TrustedProviderSnapshot: ...
    def policy_snapshots(self, tenant_id: str) -> tuple[ApprovedPolicySnapshot, TenantPolicy]: ...
    def obligation_verifier(self) -> ProtectedObligationVerifier: ...
    def dispatch(self, prepared: PreparedExecution) -> object: ...

def _digest(job_id: str, intent: UntrustedToolIntent, resources: tuple[str, ...],
            classification: ResolvedClassification, subject: VerifiedPrincipal,
            payload_digest: str = '') -> str:
    # The classification lineage and principal are bound to the operation.
    payload = dict(job_id=job_id, request_id=intent.request_id, tenant_id=subject.tenant_id,
                   subject=subject.user_object_id, tool=intent.requested_tool,
                   capability=intent.capability, preference=intent.preference.value,
                   fallback=intent.fallback.value,
                   preferred_route=intent.preferred_route.value if intent.preferred_route else None,
                   resources=list(resources), lineage=classification.lineage_digest,
                   payload_digest=payload_digest)
    return sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()

class ExecutionBoundary:
    def __init__(self, services: TrustedServices, *, execution_enabled: bool = False):
        if services is None or type(execution_enabled) is not bool:
            raise ValueError('Protected runtime and deliberate execution switch required')
        self._services = services
        self._execution_enabled = execution_enabled

    def gateway(self, *, bearer: str, request: GatewayIntent, now_epoch: int):
        """Invoke only from protected Lambda after Gateway inbound auth + interceptor.

        Re-authenticates independently; direct Lambda invoke without a bearer cannot
        inherit any Gateway authorization. IAM must ALSO prevent direct invocations.
        """
        if type(bearer) is not str or not bearer or len(bearer) > 16384 or type(request) is not GatewayIntent:
            raise ExecutionDenied('Access denied')
        try:
            entitlement = self._services.authenticate_gateway(bearer)
            return self._run(entitlement=entitlement, intent=request.intent,
                             resources=request.resource_ids, job_id='',
                             payload_digest='', now_epoch=now_epoch)
        except Exception as exc:
            raise ExecutionDenied('Access denied') from exc

    def queue(self, *, message: QueueReference, now_epoch: int):
        """Atomic durable claim happens BEFORE independent execution-time authorization.

        A failed claim/retry is denied. A claimed job is deliberately not requeued
        automatically; an operator-controlled new job must pass authorization again.
        """
        if type(message) is not QueueReference:
            raise ExecutionDenied('Access denied')
        try:
            job = self._services.read_job(message.job_id)
            if (type(job) is not StoredJob or job.job_id != message.job_id
                or not _JOB.fullmatch(job.job_id) or not isinstance(job.intent, UntrustedToolIntent)
                or not job.tenant_id or not job.user_object_id or not job.resource_ids
                or type(job.payload_digest) is not str
                or not re.fullmatch('[0-9a-f]{64}', job.payload_digest)):
                raise ExecutionDenied('Access denied')
            if self._services.claim_job_once(job.job_id) is not True:
                raise ExecutionDenied('Access denied')
            entitlement = self._services.reauthorize_job(job)
            principal = entitlement.principal
            if (principal.tenant_id != job.tenant_id or principal.user_object_id != job.user_object_id):
                raise ExecutionDenied('Access denied')
            return self._run(entitlement=entitlement, intent=job.intent,
                             resources=job.resource_ids, job_id=job.job_id,
                             payload_digest=job.payload_digest, now_epoch=now_epoch)
        except Exception as exc:
            raise ExecutionDenied('Access denied') from exc

    def _run(self, *, entitlement: FreshEntitlement, intent: UntrustedToolIntent,
             resources: tuple[str, ...], job_id: str, payload_digest: str, now_epoch: int):
        if (not self._execution_enabled or type(entitlement) is not FreshEntitlement
            or type(entitlement.principal) is not VerifiedPrincipal
            or type(resources) is not tuple or not resources
            or type(now_epoch) is not int or now_epoch <= 0):
            raise ExecutionDenied('Access denied')
        principal = entitlement.principal
        # Live adapters MUST check revocation and obtain fresh Graph roles for every call.
        classification = self._services.resolve_classification(principal.tenant_id, resources)
        providers = self._services.provider_snapshot(principal.tenant_id)
        org, tenant = self._services.policy_snapshots(principal.tenant_id)
        result = intersect(intent=intent, entitlement=entitlement,classification=classification,
                           providers=providers,organization=org,tenant_policy=tenant)
        decision = result.decision
        if decision.selected_route is None:
            raise ExecutionDenied('Access denied')
        digest = _digest(job_id, intent, resources, classification, principal, payload_digest)
        context = ExecutionContext(request_id=intent.request_id, policy_version=decision.policy_version,
              organization_policy_digest=result.organization_policy_digest,
              lineage_digest=result.classification_lineage_digest,
              tenant_id=principal.tenant_id,route=decision.selected_route,
              tool_name=intent.requested_tool,operation_digest=digest)
        authorize_execution(decision=decision, context=context,
                            verifier=self._services.obligation_verifier(),now_epoch=now_epoch)
        # Dispatch is server-side only and MUST enforce network/IAM egress and bind
        # actual sanitized payload to the checked digest. This is not deployed.
        prepared = PreparedExecution(request_id=intent.request_id,route=context.route,
                           tool_name=intent.requested_tool,policy_version=context.policy_version,
                           classification=classification.label,operation_digest=digest)
        return self._services.dispatch(prepared)


def lambda_gateway_deny_default(event, context):
    """Safe deployable placeholder, deliberately never dispatches. No event logging."""
    return {'statusCode': 403, 'body': '{"error":"Access denied"}'}


def lambda_queue_deny_default(event, context):
    """Safe deployable placeholder: no queue side effects or execution."""
    raise ExecutionDenied('Access denied')
