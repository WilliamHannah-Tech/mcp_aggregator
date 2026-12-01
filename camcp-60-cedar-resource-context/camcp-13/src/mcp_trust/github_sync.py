"""CAMCP-54 review-only synchronization reconciliation for GitHub remote MCP.

All inputs are trusted-ADAPTER contracts only, and type validation is not a
substitute for IAM authorization. Never fetches credentials or invokes sync.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import TrustDenied
from .github_catalog import ApprovedGitHubCatalog, DiscoveredGitHubCatalog, ToolEvidence, compare_catalog
from .github_remote import GITHUB_REMOTE_READONLY

_GW = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):gateway/([A-Za-z0-9-]{4,128})$')
_PENDING = frozenset({'CREATE_PENDING_AUTH','UPDATE_PENDING_AUTH','SYNCHRONIZE_PENDING_AUTH'})
_UNSAFE = frozenset({'FAILED','UPDATE_UNSUCCESSFUL','SYNCHRONIZE_UNSUCCESSFUL','DELETING','CREATING','UPDATING','SYNCHRONIZING'})

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class SyncTargetObservation(Strict):
    """Nonsecret projection of GetGatewayTarget and reviewed tools/list.

    IAM-isolated collectors must attest to the provenance. This DTO cannot.
    """
    gateway_arn: str
    target_id: str
    status: str
    listing_mode: str
    endpoint: str
    has_static_mcp_tool_schema: bool
    has_authorization_data: bool = False
    credential_provider_arn: str
    approved_provider_arn: str
    current_registry_revision: int = Field(ge=1)
    current_catalog_version: str
    consent_admin_complete: bool = False
    observed_tool_schemas: tuple[ToolEvidence, ...] = ()
    observed_headers: tuple[tuple[str, str], ...] = ()

    @model_validator(mode='after')
    def safe(self):
        if (not _GW.fullmatch(self.gateway_arn) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{2,63}', self.target_id)
            or self.endpoint != GITHUB_REMOTE_READONLY or
            self.status not in _PENDING | _UNSAFE | {'READY'} or
            self.listing_mode not in {'DEFAULT','DYNAMIC'} or
            not self.credential_provider_arn.startswith('arn:aws:bedrock-agentcore:') or
            not self.approved_provider_arn.startswith('arn:aws:bedrock-agentcore:') or
            not self.current_catalog_version or len(self.current_catalog_version) > 100 or
            self.observed_headers):
            raise ValueError('invalid target observation')
        return self

class SyncReconciliation(Strict):
    mode: str = 'REVIEW_ONLY'
    decision: str
    reason: str
    gateway_identifier: str
    target_id: str
    catalog_fingerprint: str = ''
    synchronize_request: dict[str, Any] | None = None
    admin_authorized: bool = False
    actual_synchronization_performed: bool = False
    user_consent_verified: bool = False
    github_tool_invocation_authorized: bool = False
    production_ready: bool = False


def _deny(reason: str, gateway_id: str, target_id: str) -> SyncReconciliation:
    return SyncReconciliation(decision='DENY',reason=reason,gateway_identifier=gateway_id,target_id=target_id)


def reconcile_github_catalog(*, approved: ApprovedGitHubCatalog,
                             observed: SyncTargetObservation, now_epoch: int,
                             operator_reviewed_change: bool = False) -> SyncReconciliation:
    """Derive *non-executable* sync plan, never enable tools on discovery.

    Even with operator_reviewed_change=True there is no authenticated operator,
    hence the decision is at most REVIEW_REQUIRED and no API is invoked.
    """
    gateway_id = 'unverified'
    target_id = 'unverified'
    try:
        if not isinstance(approved, ApprovedGitHubCatalog) or not isinstance(observed, SyncTargetObservation):
            raise ValueError('wrong source types')
        # model_copy(update=...) skips validation; restore it at trust boundary.
        approved = ApprovedGitHubCatalog.model_validate(approved.model_dump())
        observed = SyncTargetObservation.model_validate(observed.model_dump())
        match = _GW.fullmatch(observed.gateway_arn)
        if not match: raise ValueError('bad gateway')
        gateway_id,target_id = match.group(3),observed.target_id
        if (type(now_epoch) is not int or now_epoch < 1 or now_epoch >= approved.expires_epoch
            or approved.gateway_arn != observed.gateway_arn or approved.target_id != observed.target_id
            or approved.endpoint != observed.endpoint or
            approved.registry_revision != observed.current_registry_revision or
            approved.version != observed.current_catalog_version or
            observed.credential_provider_arn != observed.approved_provider_arn):
            return _deny('TRUST_CONTEXT_MISMATCH',gateway_id,target_id)
        if observed.status in _PENDING:
            return _deny('OAUTH_AUTHORIZATION_PENDING',gateway_id,target_id)
        if observed.status != 'READY':
            return _deny('TARGET_NOT_READY',gateway_id,target_id)
        if observed.listing_mode != 'DEFAULT':
            return _deny('DYNAMIC_NOT_SUPPORTED_FOR_3LO',gateway_id,target_id)
        if observed.has_static_mcp_tool_schema:
            return _deny('STATIC_SCHEMA_NOT_SYNCHRONIZABLE',gateway_id,target_id)
        if observed.has_authorization_data or not observed.consent_admin_complete:
            return _deny('AUTHORIZATION_NOT_COMPLETE',gateway_id,target_id)
        if not observed.observed_tool_schemas:
            return _deny('NO_VERIFIED_DISCOVERY',gateway_id,target_id)
        discovered = DiscoveredGitHubCatalog(endpoint=observed.endpoint,target_id=observed.target_id,
            status=observed.status,listing_mode=observed.listing_mode,
            headers=observed.observed_headers,tools=observed.observed_tool_schemas)
        try:
            review = compare_catalog(approved,discovered,now_epoch=now_epoch)
        except TrustDenied:
            return _deny('CATALOG_DRIFT_QUARANTINED',gateway_id,target_id)
        request = {'gatewayIdentifier':gateway_id,'targetIdList':[target_id]}
        fingerprint=hashlib.sha256(json.dumps({'gateway':observed.gateway_arn,
            'target':target_id,'catalog':review.catalog_digest,'revision':approved.registry_revision},
            sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return SyncReconciliation(decision='REVIEW_REQUIRED',reason='CATALOG_MATCHES_APPROVAL',
            gateway_identifier=gateway_id,target_id=target_id,catalog_fingerprint=fingerprint,
            synchronize_request=request)
    except Exception:
        return _deny('UNTRUSTED_INPUT',gateway_id,target_id)


def validate_sync_request_shape(request: dict[str, Any]) -> None:
    """Optional botocore local model check; never sends a request."""
    from botocore.session import Session
    from botocore.validate import ParamValidator
    operation=Session().get_service_model('bedrock-agentcore-control').operation_model('SynchronizeGatewayTargets')
    report=ParamValidator().validate(request,operation.input_shape)
    if report.has_errors():
        raise ValueError('invalid AWS synchronize request')
