"""CAMCP-45: fail-closed metadata boundary for GitHub delegated OAuth.

This is NOT an OAuth token broker. AgentCore Identity owns provider secret and tokens.
Authenticated service adapters must supply actor, approved registry reader and receipts.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .registry import GrantMode, OutboundIntent, TargetRecord, TrustDenied, TrustState, TrustedActor, plan_outbound

_PROVIDER = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,49}$")
_CLIENT_ID = re.compile(r"^[A-Za-z0-9_]{8,128}$")
_SAFE_SCOPE = frozenset({"read:user", "user:email"})
_BROAD_SCOPE = "repo"  # GitHub OAuth App's repo scope allows writes, not read-only.

class Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

class GithubProviderSpec(Frozen):
    provider_name: str
    github_client_id: str
    tenant_id: str
    target_id: str
    requested_scopes: tuple[str, ...] = ("read:user",)
    broad_repo_scope_reviewed: bool = False

    @model_validator(mode="after")
    def valid(self):
        if not _PROVIDER.fullmatch(self.provider_name) or not _CLIENT_ID.fullmatch(self.github_client_id):
            raise ValueError("Invalid provider metadata")
        if not self.tenant_id or not self.target_id or len(self.requested_scopes) != len(set(self.requested_scopes)):
            raise ValueError("Invalid provider binding")
        scopes = set(self.requested_scopes)
        if not scopes or not scopes.issubset(_SAFE_SCOPE | {_BROAD_SCOPE}):
            raise ValueError("Unapproved GitHub OAuth scope")
        if _BROAD_SCOPE in scopes and not self.broad_repo_scope_reviewed:
            raise ValueError("GitHub repo scope requires explicit review")
        return self

class ProviderReceipt(Frozen):
    """Operator-attested metadata; do not construct from caller supplied request JSON."""
    provider_name: str
    provider_arn: str
    callback_url: str
    github_client_id: str
    aws_account: str
    aws_region: str
    registration_approved: bool
    callback_registered_exactly: bool

    @model_validator(mode="after")
    def valid(self):
        if not _PROVIDER.fullmatch(self.provider_name) or not _CLIENT_ID.fullmatch(self.github_client_id):
            raise ValueError("Invalid provider receipt")
        if not re.fullmatch(r"[0-9]{12}", self.aws_account) or not re.fullmatch(r"[a-z]{2}(?:-gov)?-[a-z]+-[0-9]", self.aws_region):
            raise ValueError("Invalid AWS location")
        pattern = (rf"arn:aws(?:-us-gov|-cn)?:bedrock-agentcore:{re.escape(self.aws_region)}:"
                   rf"{re.escape(self.aws_account)}:token-vault/[A-Za-z0-9_./-]+/oauth2credentialprovider/[A-Za-z0-9_-]+")
        if not re.fullmatch(pattern, self.provider_arn):
            raise ValueError("Wrong provider account or region")
        p = urlsplit(self.callback_url)
        if (p.scheme != "https" or p.hostname != f"bedrock-agentcore.{self.aws_region}.amazonaws.com"
            or p.port not in (None, 443) or p.username or p.password or p.query or p.fragment
            or not re.fullmatch(r"/identities/oauth2/callback/[A-Za-z0-9-]{20,100}", p.path)
            or p.netloc != p.hostname):
            raise ValueError("Callback is not exact AgentCore-managed callback")
        return self

class DelegationPlan(Frozen):
    tenant_id: str
    subject_id: str
    target_id: str
    provider_arn: str
    scopes: tuple[str, ...]
    grant_type: str = "AUTHORIZATION_CODE"
    registry_revision: int = Field(ge=1)
    endpoint: str
    callback_url: str
    needs_user_consent: bool = True
    inbound_token_passthrough: bool = False

class ProtectedReader(Protocol):
    def fetch(self, *, tenant_id: str, target_id: str, minimum_revision: int = 1): ...


def provider_creation_metadata(spec: GithubProviderSpec) -> dict:
    """Safe nonsecret plan; never includes GitHub client secret or token."""
    return {"name": spec.provider_name, "credentialProviderVendor": "GithubOauth2",
            "github_client_id": spec.github_client_id, "tenant_id": spec.tenant_id,
            "target_id": spec.target_id, "requested_scopes": sorted(spec.requested_scopes),
            "secret_required_at_provisioning": True, "mode": "REVIEW_ONLY"}


def plan_delegation(*, actor: TrustedActor, target_id: str, reader: ProtectedReader,
                    spec: GithubProviderSpec, receipt: ProviderReceipt,
                    approved_hosts: frozenset[str], approved_authorities: frozenset[str],
                    minimum_revision: int = 1, now_epoch: int | None = None) -> DelegationPlan:
    """Only metadata decision. Recheck actual registry+user permissions before token use."""
    try:
        if not isinstance(actor, TrustedActor) or not isinstance(spec, GithubProviderSpec) or not isinstance(receipt, ProviderReceipt):
            raise TrustDenied()
        if actor.revoked or not actor.user_currently_authorized or not actor.subject_id:
            raise TrustDenied()
        if actor.tenant_id != spec.tenant_id or spec.target_id != target_id or receipt.provider_name != spec.provider_name or receipt.github_client_id != spec.github_client_id:
            raise TrustDenied()
        if not receipt.registration_approved or not receipt.callback_registered_exactly or minimum_revision < 1:
            raise TrustDenied()
        contract = reader.fetch(tenant_id=actor.tenant_id, target_id=target_id, minimum_revision=minimum_revision)
        record = contract.record  # CAMCP-44 protected reader returns validated RegistryContractV1.
        if not isinstance(record, TargetRecord) or contract.registry_version < minimum_revision:
            raise TrustDenied()
        if record.credential_provider_arn != receipt.provider_arn or record.grant != GrantMode.DELEGATED_OAUTH:
            raise TrustDenied()
        if not set(spec.requested_scopes).issubset(record.scopes):
            raise TrustDenied()
        if set(spec.requested_scopes) - _SAFE_SCOPE and not spec.broad_repo_scope_reviewed:
            raise TrustDenied()
        p = plan_outbound(actor=actor, intent=OutboundIntent(target_id=target_id, requested_scopes=spec.requested_scopes, delegated=True),
                          reader=_RecordAdapter(record), approved_hosts=approved_hosts,
                          approved_authorities=approved_authorities, now_epoch=now_epoch)
        if p.user_binding != actor.subject_id or p.provider_arn != receipt.provider_arn:
            raise TrustDenied()
        return DelegationPlan(tenant_id=actor.tenant_id, subject_id=actor.subject_id,
                              target_id=target_id, provider_arn=receipt.provider_arn,
                              scopes=tuple(sorted(spec.requested_scopes)),
                              registry_revision=contract.registry_version, endpoint=p.endpoint,
                              callback_url=receipt.callback_url)
    except Exception:
        raise TrustDenied() from None

class _RecordAdapter:
    def __init__(self, record): self.record = record
    def fetch(self, *, tenant_id, target_id):
        if self.record.tenant_id != tenant_id or self.record.target_id != target_id:
            raise TrustDenied()
        return self.record


def validate_provider_result(*, aws_response: dict, provider_name: str, account: str, region: str,
                             github_client_id: str) -> ProviderReceipt:
    """Inspect only safe provider metadata returned by AWS; callback registration is separate."""
    try:
        return ProviderReceipt(provider_name=provider_name,
            provider_arn=aws_response["credentialProviderArn"], callback_url=aws_response["callbackUrl"],
            github_client_id=github_client_id, aws_account=account, aws_region=region,
            registration_approved=False, callback_registered_exactly=False)
    except Exception:
        raise TrustDenied() from None
