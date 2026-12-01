"""CAMCP-47 exact approved MCP target binding; NO deploy/token exchange.

The trust registry, service identity, approval and Gateway description MUST be
fetched by independent IAM-isolated adapters. No client may construct these
inputs and thereby certify itself. A plan is not an authorization credential.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator
from .contract_v1 import RegistryContractV1, safe_endpoint
from .registry import GrantMode, TrustDenied, TrustState

_GATEWAY = re.compile(r'^arn:(aws|aws-us-gov|aws-cn):bedrock-agentcore:([a-z0-9-]+):([0-9]{12}):gateway/([A-Za-z0-9-]{4,128})$')
_ROLE = re.compile(r'^arn:(aws|aws-us-gov|aws-cn):iam::([0-9]{12}):role/([A-Za-z0-9_+=,.@/-]{1,256})$')
_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,100}$')
_ALLOWED_SIGV4 = frozenset({'execute-api', 'bedrock-agentcore', 'lambda'})

class Frozen(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class ApprovedGatewayBinding(Frozen):
    tenant_id: str
    target_id: str
    gateway_arn: str
    gateway_role_arn: str
    gateway_target_name: str
    approved_endpoint: str
    approved_grant: GrantMode
    approved_provider_arn: str | None = None
    approved_scopes: tuple[str, ...] = ()
    approved_signing_service: str | None = None
    approved_signing_region: str | None = None
    registry_revision: int = Field(ge=1)
    change_ticket: str
    approved_by: str
    expires_at_epoch: int = Field(gt=0)

    @model_validator(mode='after')
    def valid(self):
        if not _ID.fullmatch(self.tenant_id) or not _ID.fullmatch(self.target_id):
            raise ValueError('invalid bound identifier')
        m = _GATEWAY.fullmatch(self.gateway_arn)
        r = _ROLE.fullmatch(self.gateway_role_arn)
        if not m or not r or m.group(1) != r.group(1) or m.group(3) != r.group(2):
            raise ValueError('gateway and execution role must share partition/account')
        if not _NAME.fullmatch(self.gateway_target_name) or self.approved_endpoint != safe_endpoint(self.approved_endpoint):
            raise ValueError('invalid target name or endpoint')
        if not _ID.fullmatch(self.approved_by) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{4,119}', self.change_ticket):
            raise ValueError('invalid change approval')
        if len(self.approved_scopes) != len(set(self.approved_scopes)):
            raise ValueError('duplicate scopes')
        if self.approved_grant in (GrantMode.DELEGATED_OAUTH, GrantMode.SERVICE_OAUTH):
            if not self.approved_provider_arn or self.approved_signing_service or self.approved_signing_region or not self.approved_scopes:
                raise ValueError('invalid oauth binding')
        elif self.approved_grant == GrantMode.IAM_SIGV4:
            if (self.approved_provider_arn or self.approved_scopes or self.approved_signing_service not in _ALLOWED_SIGV4 or
                self.approved_signing_region != m.group(2)):
                raise ValueError('invalid sigv4 binding')
        else:
            raise ValueError('unknown grant')
        return self

class TargetAttachmentIntent(Frozen):
    """Only a target_id is a request; no endpoint, scopes or credentials accepted."""
    target_id: str

class GatewayTargetPlan(Frozen):
    tenant_id: str
    target_id: str
    gateway_arn: str
    name: str
    registry_revision: int
    trust_record_digest: str
    target_configuration: dict
    credential_provider_configurations: tuple[dict, ...]
    plan_sha256: str
    mode: str = 'REVIEW_ONLY'
    live_authorization_verified: bool = False
    target_created: bool = False
    requires_iam_network_review: bool = True

class ApprovedRegistry(Protocol):
    def fetch(self, *, tenant_id: str, target_id: str, minimum_revision: int = 1) -> RegistryContractV1: ...


def compile_target(*, tenant_id: str, intent: TargetAttachmentIntent, registry: ApprovedRegistry,
                   approved: ApprovedGatewayBinding, expected_gateway_arn: str,
                   approved_hosts: frozenset[str], approved_authorities: frozenset[str],
                   now_epoch: int | None = None) -> GatewayTargetPlan:
    """Read approved current registry and produce an EXACT AWS CreateGatewayTarget payload fragment.

    No live AWS changes. The returned plan must never be accepted as proof of
    registry authenticity, consent, live revocation status, or network isolation.
    """
    try:
        if not isinstance(intent, TargetAttachmentIntent) or not isinstance(approved, ApprovedGatewayBinding):
            raise ValueError('untrusted plan inputs')
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        if (tenant_id != approved.tenant_id or intent.target_id != approved.target_id or
            expected_gateway_arn != approved.gateway_arn or now >= approved.expires_at_epoch or
            approved.approved_by not in approved_authorities):
            raise ValueError('unapproved gateway or tenant')
        record_contract = registry.fetch(tenant_id=tenant_id, target_id=intent.target_id,
                                         minimum_revision=approved.registry_revision)
        if not isinstance(record_contract, RegistryContractV1):
            raise ValueError('untrusted registry')
        r = record_contract.record
        if (r.tenant_id != tenant_id or r.target_id != intent.target_id or
            r.state != TrustState.ACTIVE or r.revision != approved.registry_revision or
            record_contract.registry_version != approved.registry_revision or
            record_contract.approval_ticket != approved.change_ticket or
            r.issuer_authority not in approved_authorities or
            not r.approved_at_epoch <= now < r.expires_at_epoch or
            r.endpoint != approved.approved_endpoint or safe_endpoint(r.endpoint) != r.endpoint or
            urlsplit(r.endpoint).hostname not in approved_hosts or r.grant != approved.approved_grant):
            raise ValueError('trust record/approval mismatch')
        gm = _GATEWAY.fullmatch(approved.gateway_arn)
        assert gm is not None
        if r.grant in (GrantMode.DELEGATED_OAUTH, GrantMode.SERVICE_OAUTH):
            provider = approved.approved_provider_arn
            if (r.credential_provider_arn != provider or not provider or
                not provider.startswith(f'arn:{gm.group(1)}:bedrock-agentcore:{gm.group(2)}:{gm.group(3)}:') or
                not set(approved.approved_scopes).issubset(set(r.scopes))):
                raise ValueError('unapproved provider/scope')
            oauth = {'providerArn':provider, 'grantType': ('AUTHORIZATION_CODE' if r.grant == GrantMode.DELEGATED_OAUTH else 'CLIENT_CREDENTIALS'),
                     'scopes':sorted(approved.approved_scopes)}
            creds = {'credentialProviderType':'OAUTH', 'credentialProvider':{'oauthCredentialProvider':oauth}}
        else:
            if r.service_name != approved.approved_signing_service:
                raise ValueError('sigv4 signing mismatch')
            creds = {'credentialProviderType':'GATEWAY_IAM_ROLE',
                     'credentialProvider':{'iamCredentialProvider':{
                         'service':approved.approved_signing_service,'region':approved.approved_signing_region}}}
        conf = {'mcp':{'mcpServer':{'endpoint':r.endpoint, 'listingMode':'DEFAULT'}}}
        # Never propagate identity or authorization headers via target metadata configuration.
        payload = {'targetConfiguration':conf, 'credentialProviderConfigurations':[creds],
                   'gatewayArn':approved.gateway_arn,'name':approved.gateway_target_name,
                   'revision':r.revision,'recordDigest':record_contract.record_digest}
        fingerprint = hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return GatewayTargetPlan(tenant_id=tenant_id,target_id=r.target_id,gateway_arn=approved.gateway_arn,
            name=approved.gateway_target_name,registry_revision=r.revision,
            trust_record_digest=record_contract.record_digest,target_configuration=conf,
            credential_provider_configurations=(creds,),plan_sha256=fingerprint)
    except Exception:
        raise TrustDenied() from None
