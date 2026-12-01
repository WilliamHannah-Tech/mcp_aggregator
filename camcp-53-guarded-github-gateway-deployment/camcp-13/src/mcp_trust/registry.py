"""CAMCP-5 reference boundary: trusted downstream MCP target metadata, never credentials.

Authority is established by an IAM-scoped registry adapter, not by constructing models.
This module deliberately does NOT make network calls to the target or obtain tokens.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Protocol
from urllib.parse import urlsplit
from pydantic import BaseModel, ConfigDict, Field, model_validator

_GUID = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{2,63}$")
_ARN = re.compile(r"^arn:aws(?:-us-gov|-cn)?:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:token-vault/[A-Za-z0-9_./-]+/oauth2credentialprovider/[A-Za-z0-9_-]+$")
_SCOPE = re.compile(r"^[A-Za-z0-9._:/-]{1,150}$")

class GrantMode(str, Enum):
    DELEGATED_OAUTH = "DELEGATED_OAUTH"
    SERVICE_OAUTH = "SERVICE_OAUTH"
    IAM_SIGV4 = "IAM_SIGV4"

class TrustState(str, Enum):
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

class TargetRecord(Strict):
    tenant_id: str = Field(min_length=3, max_length=64)
    target_id: str = Field(min_length=3, max_length=64)
    endpoint: str = Field(min_length=14, max_length=512)
    grant: GrantMode
    state: TrustState
    revision: int = Field(ge=1)
    issuer_authority: str = Field(min_length=8, max_length=120)
    credential_provider_arn: str | None = None
    service_name: str | None = None
    scopes: tuple[str, ...] = ()
    approved_subjects: tuple[str, ...] = ()
    approved_at_epoch: int = Field(gt=0)
    expires_at_epoch: int = Field(gt=0)

    @model_validator(mode="after")
    def validate_metadata(self):
        if not _GUID.fullmatch(self.tenant_id) or not _GUID.fullmatch(self.target_id):
            raise ValueError("Invalid tenant/target id")
        parts = urlsplit(self.endpoint)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.fragment or parts.query:
            raise ValueError("MCP endpoint must be a literal HTTPS origin/path without credentials/query/fragment")
        host = parts.hostname.lower()
        try:
            ipaddress.ip_address(host)
            raise ValueError("Literal IP targets forbidden")
        except ValueError as e:
            if str(e) == "Literal IP targets forbidden":
                raise
        if host in {"localhost", "metadata.google.internal"} or host.endswith((".local", ".internal", ".localhost")) or "." not in host:
            raise ValueError("Private or incomplete DNS hostname")
        if parts.port not in (None, 443):
            raise ValueError("Only HTTPS 443 is approved")
        if not all(_SCOPE.fullmatch(s) for s in self.scopes) or len(self.scopes) != len(set(self.scopes)):
            raise ValueError("Malformed or duplicate scopes")
        if not self.approved_at_epoch < self.expires_at_epoch:
            raise ValueError("Invalid approval expiry")
        if self.grant in (GrantMode.DELEGATED_OAUTH, GrantMode.SERVICE_OAUTH):
            if not self.credential_provider_arn or not _ARN.fullmatch(self.credential_provider_arn):
                raise ValueError("OAuth requires exact AgentCore credential provider ARN")
            if not self.scopes or self.service_name:
                raise ValueError("OAuth requires scoped provider and no SigV4 service")
        elif self.grant == GrantMode.IAM_SIGV4:
            if self.credential_provider_arn or self.scopes or not self.service_name:
                raise ValueError("SigV4 uses service role and service name, not OAuth")
            if not re.fullmatch(r"[a-z0-9-]{2,40}", self.service_name):
                raise ValueError("Invalid SigV4 service name")
        if self.grant == GrantMode.DELEGATED_OAUTH and not self.approved_subjects:
            raise ValueError("Delegated targets require explicit subject allowlist")
        if self.grant != GrantMode.DELEGATED_OAUTH and self.approved_subjects:
            raise ValueError("Service identities must not inherit user allowlists")
        return self

class TrustedActor(Strict):
    tenant_id: str = Field(min_length=3)
    subject_id: str = Field(min_length=8)
    user_currently_authorized: bool
    revoked: bool

class OutboundIntent(Strict):
    target_id: str
    requested_scopes: tuple[str, ...] = ()
    delegated: bool

class OutboundPlan(Strict):
    target_id: str
    endpoint: str
    grant: GrantMode
    provider_arn: str | None
    scopes: tuple[str, ...]
    user_binding: str | None
    service_name: str | None
    registry_revision: int
    credential_mode: str

class RegistryReader(Protocol):
    def fetch(self, *, tenant_id: str, target_id: str) -> TargetRecord: ...

class TrustDenied(Exception):
    """Constant error string; do not return provider/subject metadata to clients."""
    def __init__(self):
        super().__init__("DOWNSTREAM_TRUST_DENIED")

def plan_outbound(*, actor: TrustedActor, intent: OutboundIntent, reader: RegistryReader,
                  approved_hosts: frozenset[str], approved_authorities: frozenset[str],
                  now_epoch: int | None = None) -> OutboundPlan:
    """Fails closed; server adapters must supply actor and reader, never client JSON."""
    try:
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        if actor.revoked or not actor.user_currently_authorized:
            raise TrustDenied()
        record = reader.fetch(tenant_id=actor.tenant_id, target_id=intent.target_id)
        if not isinstance(record, TargetRecord) or record.tenant_id != actor.tenant_id or record.target_id != intent.target_id:
            raise TrustDenied()
        if record.state != TrustState.ACTIVE or not record.approved_at_epoch <= now < record.expires_at_epoch:
            raise TrustDenied()
        if record.issuer_authority not in approved_authorities or (urlsplit(record.endpoint).hostname or "").lower() not in approved_hosts:
            raise TrustDenied()
        if len(intent.requested_scopes) != len(set(intent.requested_scopes)) or not set(intent.requested_scopes).issubset(record.scopes):
            raise TrustDenied()
        if intent.delegated:
            if record.grant != GrantMode.DELEGATED_OAUTH or actor.subject_id not in record.approved_subjects:
                raise TrustDenied()
            user_binding = actor.subject_id
        else:
            # No silent fallback from delegated user to more privileged service identity.
            if record.grant == GrantMode.DELEGATED_OAUTH:
                raise TrustDenied()
            user_binding = None
        return OutboundPlan(target_id=record.target_id, endpoint=record.endpoint,
                            grant=record.grant, provider_arn=record.credential_provider_arn,
                            scopes=tuple(sorted(intent.requested_scopes)), user_binding=user_binding,
                            service_name=record.service_name, registry_revision=record.revision,
                            credential_mode="AGENTCORE_IDENTITY" if record.grant != GrantMode.IAM_SIGV4 else "GATEWAY_IAM_ROLE")
    except Exception as e:
        if isinstance(e, TrustDenied):
            raise
        raise TrustDenied() from None

class DynamoTrustReader:
    """Boto3 resource-like Table adapter. AWS IAM must restrict tenant-leading-key GetItem."""
    def __init__(self, table):
        self.table = table

    def fetch(self, *, tenant_id: str, target_id: str) -> TargetRecord:
        try:
            result = self.table.get_item(Key={"pk": f"TENANT#{tenant_id}", "sk": f"SERVER#{target_id}"}, ConsistentRead=True)
            item = result["Item"]
            # Reject extra untrusted attributes; Dynamo control fields are explicitly excluded.
            body = {k: v for k, v in item.items() if k not in {"pk", "sk"}}
            return TargetRecord.model_validate(body, strict=False)
        except Exception:
            raise TrustDenied() from None
