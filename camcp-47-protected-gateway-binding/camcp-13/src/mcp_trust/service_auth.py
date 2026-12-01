"""CAMCP-46: service-to-service authentication approval plan, not token issuance.

Never create a service grant as fallback from a delegated user grant.  Authoritative
service accounts, registry records, and approval snapshots MUST come from protected
IAM-isolated adapters.  This module has no credential or network access.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import GrantMode, TargetRecord, TrustDenied, TrustState
from .contract_v1 import RegistryContractV1, safe_endpoint

_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_AUD = re.compile(r'^https://[a-z0-9][a-z0-9.-]{2,252}(?:/[A-Za-z0-9_./-]{1,180})?$')
_ROLE_ARN = re.compile(r'^arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]{1,256}$')
_PROVIDER_ARN = re.compile(r'^arn:aws(?:-us-gov|-cn)?:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:token-vault/[A-Za-z0-9_./-]+/oauth2credentialprovider/[A-Za-z0-9_-]+$')
_SCOPE = re.compile(r'^[A-Za-z0-9._:/-]{1,150}$')

class Frozen(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class ServiceGrant(str, Enum):
    CLIENT_CREDENTIALS='CLIENT_CREDENTIALS'
    SIGV4='SIGV4'

class ServicePrincipal(Frozen):
    tenant_id: str = Field(min_length=3, max_length=64)
    workload_id: str = Field(min_length=3, max_length=64)
    currently_authorized: bool
    revoked: bool
    session_authority: str = Field(min_length=4, max_length=128)

    @model_validator(mode='after')
    def validate_ids(self):
        if not _ID.fullmatch(self.tenant_id) or not _ID.fullmatch(self.workload_id):
            raise ValueError('Invalid workload identity')
        return self

class ApprovedServiceBinding(Frozen):
    """Only protected configuration registry can supply this to the service executor."""
    tenant_id: str
    target_id: str
    workload_id: str
    grant: ServiceGrant
    audience: str  # exact recipient identity; OAuth token must be checked by the target
    scopes: tuple[str, ...] = ()
    provider_arn: str | None = None
    gateway_role_arn: str | None = None
    sigv4_service: str | None = None
    sigv4_region: str | None = None
    approved_by_ref: str
    policy_revision: int = Field(ge=1)
    registry_revision: int = Field(ge=1)
    approved_at_epoch: int = Field(ge=1)
    expires_at_epoch: int = Field(ge=1)
    enabled: bool

    @model_validator(mode='after')
    def validate_grant(self):
        if not all(_ID.fullmatch(s) for s in (self.tenant_id,self.target_id,self.workload_id)):
            raise ValueError('Invalid binding IDs')
        if not _ID.fullmatch(self.approved_by_ref):
            raise ValueError('Invalid approval authority')
        if not self.approved_at_epoch < self.expires_at_epoch:
            raise ValueError('Invalid approval period')
        if not _AUD.fullmatch(self.audience) or safe_endpoint(self.audience) != self.audience:
            raise ValueError('Noncanonical audience')
        if self.grant == ServiceGrant.CLIENT_CREDENTIALS:
            if (not self.provider_arn or not _PROVIDER_ARN.fullmatch(self.provider_arn) or
                not self.scopes or len(self.scopes)!=len(set(self.scopes)) or
                not all(_SCOPE.fullmatch(s) for s in self.scopes) or
                self.gateway_role_arn or self.sigv4_service or self.sigv4_region):
                raise ValueError('Invalid OAuth service grant')
        elif self.grant == ServiceGrant.SIGV4:
            if (self.provider_arn or self.scopes or not self.gateway_role_arn or
                not _ROLE_ARN.fullmatch(self.gateway_role_arn) or not self.sigv4_service or
                not re.fullmatch(r'[a-z0-9-]{2,40}',self.sigv4_service) or
                not self.sigv4_region or not re.fullmatch(r'[a-z]{2}(?:-gov)?-[a-z]+-\d',self.sigv4_region)):
                raise ValueError('Invalid SigV4 service grant')
        return self

class ServiceIntent(Frozen):
    target_id: str
    requested_grant: ServiceGrant
    requested_scopes: tuple[str, ...] = ()
    # No principal, no secrets, no fallback grant, no user token, no endpoint override.

class ServiceAuthPlan(Frozen):
    tenant_id: str
    target_id: str
    workload_id: str
    grant: ServiceGrant
    audience: str
    scopes: tuple[str, ...]
    credential_provider_configuration: dict
    registry_revision: int
    policy_revision: int
    requires_live_audience_verification: bool = True
    requires_execution_time_reauthorization: bool = True
    credentials_acquired: bool = False
    live_security_verified: bool = False


def authorize_service(*, principal: ServicePrincipal, intent: ServiceIntent,
                      registry: RegistryContractV1, binding: ApprovedServiceBinding,
                      approved_authorities: frozenset[str], approved_hosts: frozenset[str],
                      expected_gateway_role_arn: str | None = None,
                      minimum_registry_revision: int = 1,
                      now_epoch: int | None = None) -> ServiceAuthPlan:
    """Require all protected inputs to agree; make no credentials or network calls.

    Deliberately does NOT accept a user-delegated context or a fallback grant.
    A protected executor must re-read registry and binding per dispatch.
    """
    try:
        if not isinstance(principal, ServicePrincipal) or not isinstance(intent, ServiceIntent) or not isinstance(registry, RegistryContractV1) or not isinstance(binding, ApprovedServiceBinding):
            raise ValueError('Untrusted service input')
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        r = registry.record
        if (principal.revoked or not principal.currently_authorized or not binding.enabled or
            not (binding.approved_at_epoch <= now < binding.expires_at_epoch) or
            not (r.approved_at_epoch <= now < r.expires_at_epoch) or r.state != TrustState.ACTIVE or
            registry.registry_version < minimum_registry_revision or
            registry.registry_version != binding.registry_revision or
            r.revision != binding.registry_revision):
            raise ValueError('Inactive identity or approval')
        if not (principal.tenant_id == binding.tenant_id == r.tenant_id and
                principal.workload_id == binding.workload_id and
                intent.target_id == binding.target_id == r.target_id and
                binding.grant == intent.requested_grant):
            raise ValueError('Tenant, workload, target or grant mismatch')
        if (r.issuer_authority not in approved_authorities or
            binding.approved_by_ref not in approved_authorities or
            urlsplit(r.endpoint).hostname not in approved_hosts or
            safe_endpoint(r.endpoint) != r.endpoint or binding.audience != r.endpoint):
            raise ValueError('Unapproved endpoint or authority')
        if binding.grant == ServiceGrant.CLIENT_CREDENTIALS:
            if (r.grant != GrantMode.SERVICE_OAUTH or r.credential_provider_arn != binding.provider_arn or
                not intent.requested_scopes or len(intent.requested_scopes) != len(set(intent.requested_scopes)) or
                not set(intent.requested_scopes).issubset(set(r.scopes).intersection(binding.scopes))):
                raise ValueError('OAuth scope/provider mismatch')
            provider = {'credentialProviderType':'OAUTH','credentialProvider':{'oauthCredentialProvider':{
                'providerArn':binding.provider_arn,'grantType':'CLIENT_CREDENTIALS',
                'scopes':sorted(intent.requested_scopes)}}}
        else:
            if (r.grant != GrantMode.IAM_SIGV4 or r.service_name != binding.sigv4_service or
                intent.requested_scopes or expected_gateway_role_arn != binding.gateway_role_arn or
                r.credential_provider_arn or r.scopes):
                raise ValueError('SigV4 identity/config mismatch')
            provider={'credentialProviderType':'GATEWAY_IAM_ROLE',
                'credentialProvider':{'iamCredentialProvider':{
                    'service':binding.sigv4_service,'region':binding.sigv4_region}}}
        return ServiceAuthPlan(tenant_id=r.tenant_id,target_id=r.target_id,workload_id=principal.workload_id,
            grant=binding.grant,audience=binding.audience,scopes=tuple(sorted(intent.requested_scopes)),
            credential_provider_configuration=provider, registry_revision=r.revision,
            policy_revision=binding.policy_revision)
    except Exception:
        raise TrustDenied() from None
