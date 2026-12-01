"""CAMCP-52 GitHub Remote MCP registration review; no cloud mutation or consent.

The protected registry reader, authenticated provider metadata, Gateway binding,
operator-approved catalog and observed tools/list are distinct trust sources.
A Python model/digest is NOT proof of administrative authentication.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .github_remote import GITHUB_REMOTE_READONLY
from .github_catalog import ApprovedGitHubCatalog, DiscoveredGitHubCatalog, compare_catalog
from .github_delegation import GithubProviderSpec, ProviderReceipt
from .gateway_binding import ApprovedGatewayBinding, TargetAttachmentIntent, compile_target
from .registry import GrantMode, TrustDenied

_GATEWAY = re.compile(r'^arn:aws:bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):gateway/[A-Za-z0-9-]{4,128}$')

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class GitHubRegistrationIntent(Strict):
    """Caller only chooses an already-approved target. No endpoint, grant or token."""
    target_id: str = Field(min_length=3, max_length=64)

    @model_validator(mode='after')
    def check(self):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{2,63}', self.target_id):
            raise ValueError('invalid target')
        return self

class GitHubRegistrationReview(Strict):
    mode: str = 'REVIEW_ONLY'
    target_id: str
    gateway_arn: str
    target_name: str
    registry_revision: int
    record_digest: str
    catalog_version: str
    catalog_digest: str
    plan_sha256: str
    credential_grant: str = 'AUTHORIZATION_CODE'
    provider_metadata_checked: bool = True
    callback_metadata_checked: bool = True
    registration_approved_in_metadata: bool = True
    requires_independent_admin_verification: bool = True
    github_consent_verified: bool = False
    live_schema_verified: bool = False
    gateway_target_created: bool = False
    credentials_retrieved: bool = False
    permitted_to_execute: bool = False

class ProtectedReader(Protocol):
    def fetch(self, *, tenant_id: str, target_id: str, minimum_revision: int = 1): ...


def review_github_registration(*, tenant_id: str, intent: GitHubRegistrationIntent,
                               registry: ProtectedReader, provider_spec: GithubProviderSpec,
                               provider_receipt: ProviderReceipt, binding: ApprovedGatewayBinding,
                               approved_catalog: ApprovedGitHubCatalog,
                               discovered_catalog: DiscoveredGitHubCatalog,
                               expected_gateway_arn: str, approved_hosts: frozenset[str],
                               approved_authorities: frozenset[str],
                               now_epoch: int | None = None) -> GitHubRegistrationReview:
    """Require one coherent, independently sourced registry/provider/target/catalog.

    The result is not a CreateGatewayTarget request or permission to invoke one.
    All source inputs MUST come from separate IAM-isolated authenticated adapters.
    """
    try:
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        if type(now) is not int or now <= 0:
            raise ValueError('invalid clock')
        if not all((isinstance(intent, GitHubRegistrationIntent),
                    isinstance(provider_spec, GithubProviderSpec),
                    isinstance(provider_receipt, ProviderReceipt),
                    isinstance(binding, ApprovedGatewayBinding),
                    isinstance(approved_catalog, ApprovedGitHubCatalog),
                    isinstance(discovered_catalog, DiscoveredGitHubCatalog))):
            raise ValueError('untrusted input')
        if (intent.target_id != provider_spec.target_id or intent.target_id != binding.target_id or
            intent.target_id != approved_catalog.target_id or
            tenant_id != provider_spec.tenant_id or tenant_id != binding.tenant_id or
            tenant_id != approved_catalog.tenant_id):
            raise ValueError('tenant or target mismatch')
        if (binding.gateway_arn != expected_gateway_arn or
            approved_catalog.gateway_arn != expected_gateway_arn or
            binding.approved_endpoint != GITHUB_REMOTE_READONLY or
            approved_catalog.endpoint != GITHUB_REMOTE_READONLY or
            binding.approved_grant != GrantMode.DELEGATED_OAUTH or
            approved_catalog.registry_revision != binding.registry_revision or
            approved_catalog.approval_ref != binding.change_ticket or
            now >= min(binding.expires_at_epoch, approved_catalog.expires_epoch)):
            raise ValueError('not approved or expired')
        if (not provider_receipt.registration_approved or
            not provider_receipt.callback_registered_exactly or
            provider_receipt.provider_name != provider_spec.provider_name or
            provider_receipt.github_client_id != provider_spec.github_client_id or
            provider_receipt.provider_arn != binding.approved_provider_arn):
            raise ValueError('provider not registered or mismatch')
        gw = _GATEWAY.fullmatch(expected_gateway_arn)
        if not gw or (gw.group(1), gw.group(2)) != (provider_receipt.aws_region, provider_receipt.aws_account):
            raise ValueError('provider/Gateway account or region mismatch')
        if (not provider_spec.requested_scopes or
            set(provider_spec.requested_scopes) != set(binding.approved_scopes) or
            ('repo' in provider_spec.requested_scopes and not provider_spec.broad_repo_scope_reviewed)):
            raise ValueError('scope mismatch or broad scope unreviewed')
        # No arbitrary optional headers, no alternate MCP endpoints.
        if urlsplit(binding.approved_endpoint).hostname not in approved_hosts:
            raise ValueError('unapproved GitHub host')
        # model_copy() and object construction in untrusted Python can bypass Pydantic validators.
        # Revalidate source payloads at this protected boundary.
        approved_catalog = ApprovedGitHubCatalog.model_validate(approved_catalog.model_dump())
        discovered_catalog = DiscoveredGitHubCatalog.model_validate(discovered_catalog.model_dump())
        provider_receipt = ProviderReceipt.model_validate(provider_receipt.model_dump())
        binding = ApprovedGatewayBinding.model_validate(binding.model_dump())
        provider_spec = GithubProviderSpec.model_validate(provider_spec.model_dump())
        catalog = compare_catalog(approved_catalog, discovered_catalog, now_epoch=now)
        target = compile_target(tenant_id=tenant_id, intent=TargetAttachmentIntent(target_id=intent.target_id),
            registry=registry, approved=binding, expected_gateway_arn=expected_gateway_arn,
            approved_hosts=approved_hosts, approved_authorities=approved_authorities,
            now_epoch=now)
        if (target.target_configuration['mcp']['mcpServer']['endpoint'] != GITHUB_REMOTE_READONLY or
            len(target.credential_provider_configurations) != 1 or
            target.credential_provider_configurations[0]['credentialProvider']['oauthCredentialProvider']['grantType'] != 'AUTHORIZATION_CODE'):
            raise ValueError('unapproved target grant')
        fingerprint = hashlib.sha256(json.dumps({
            'target_sha256':target.plan_sha256,
            'catalog_digest':catalog.catalog_digest,
            'provider_arn':provider_receipt.provider_arn,
            'callback':provider_receipt.callback_url,
            'client_id':provider_spec.github_client_id,
            'scopes':sorted(provider_spec.requested_scopes),
        },sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return GitHubRegistrationReview(target_id=intent.target_id,
            gateway_arn=expected_gateway_arn,target_name=target.name,
            registry_revision=target.registry_revision,record_digest=target.trust_record_digest,
            catalog_version=catalog.approved_version,catalog_digest=catalog.catalog_digest,
            plan_sha256=fingerprint)
    except Exception:
        raise TrustDenied() from None
