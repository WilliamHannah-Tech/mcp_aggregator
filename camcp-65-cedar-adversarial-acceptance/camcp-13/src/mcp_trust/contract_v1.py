"""CAMCP-43: versioned, canonical tenant-scoped downstream trust record contract.

This module validates *untrusted bytes*. Neither a digest nor a Pydantic type
attests to an administrator's approval. CAMCP-44 must supply authenticated
registry read/write permissions, signatures, and conditional revision updates.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .registry import GrantMode, TargetRecord, TrustDenied, TrustState

_VERSION = 'camcp.mcp-trust.v1'
_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_SENSITIVE = re.compile(r'(?:access.?token|refresh.?token|bearer|secret|password|private.?key|authorization|client.?secret)', re.I)

class Immutable(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)


def safe_endpoint(endpoint: str) -> str:
    """Return canonical HTTPS URL or fail; DNS/IP egress enforcement is separate."""
    if not isinstance(endpoint, str) or any(ord(ch) < 33 or ord(ch) > 126 for ch in endpoint):
        raise ValueError('Invalid endpoint characters')
    if '\\' in endpoint or '%' in endpoint or '#' in endpoint or '?' in endpoint or '@' in endpoint:
        raise ValueError('Ambiguous or credential-bearing endpoint')
    parts = urlsplit(endpoint)
    if parts.scheme != 'https' or not parts.netloc or not parts.hostname or parts.username or parts.password:
        raise ValueError('Endpoint must be HTTPS with no credentials')
    host = parts.hostname
    if host != host.lower() or host.endswith('.') or len(host) > 253:
        raise ValueError('Noncanonical DNS host')
    if any(not _LABEL.fullmatch(label) for label in host.split('.')) or '.' not in host:
        raise ValueError('Invalid DNS host')
    if host.endswith(('.local', '.localhost', '.internal', '.test', '.invalid', '.example')) or host in {'metadata.google.internal'}:
        # .example intentionally allowed for contract fixtures, never live targets
        if not host.endswith('.example') and not host.endswith('.example.com'):
            raise ValueError('Reserved or internal DNS name')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('IP endpoint forbidden')
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError('Invalid port') from exc
    if port not in (None, 443) or parts.netloc not in (host, f'{host}:443'):
        raise ValueError('Only canonical HTTPS port 443')
    path = parts.path or '/'
    if '//' in path or '/./' in path or '/../' in path or path.endswith(('/.', '/..')):
        raise ValueError('Ambiguous path')
    if parts.query or parts.fragment:
        raise ValueError('Query and fragment forbidden')
    return f'https://{host}{path}'


class RegistryContractV1(Immutable):
    schema_version: Literal['camcp.mcp-trust.v1'] = _VERSION
    pk: str
    sk: str
    record: TargetRecord
    approval_ticket: str = Field(min_length=5, max_length=120)
    approval_actor_ref: str = Field(min_length=4, max_length=120)
    registry_version: int = Field(ge=1)
    previous_revision: int = Field(ge=0)
    record_digest: str = Field(pattern=r'^[0-9a-f]{64}$')

    @model_validator(mode='after')
    def validate_envelope(self):
        r = self.record
        if self.pk != f'TENANT#{r.tenant_id}' or self.sk != f'SERVER#{r.target_id}':
            raise ValueError('Tenant/target key mismatch')
        if self.registry_version != r.revision or self.previous_revision != r.revision - 1:
            raise ValueError('Revision mismatch')
        if not _ID.fullmatch(self.approval_actor_ref) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{4,119}', self.approval_ticket):
            raise ValueError('Invalid approval reference')
        if safe_endpoint(r.endpoint) != r.endpoint:
            raise ValueError('Endpoint not canonical')
        if r.state != TrustState.ACTIVE and r.state != TrustState.DISABLED:
            raise ValueError('Unknown lifecycle')
        if r.grant == GrantMode.DELEGATED_OAUTH and len(set(r.approved_subjects)) != len(r.approved_subjects):
            raise ValueError('Duplicate subjects')
        if any(_SENSITIVE.search(key) for key in r.model_dump().keys()):
            raise ValueError('Sensitive record attribute')
        if self.record_digest != digest_record(r):
            raise ValueError('Record digest mismatch')
        return self


def digest_record(record: TargetRecord) -> str:
    obj = record.model_dump(mode='json')
    # These values behave as sets, so equivalent records hash identically.
    for field in ('scopes', 'approved_subjects'):
        obj[field] = sorted(obj[field])
    data = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    return hashlib.sha256(data).hexdigest()


def build_contract(record: TargetRecord, *, approval_ticket: str, approval_actor_ref: str) -> RegistryContractV1:
    return RegistryContractV1(pk=f'TENANT#{record.tenant_id}', sk=f'SERVER#{record.target_id}',
                              record=record, approval_ticket=approval_ticket, approval_actor_ref=approval_actor_ref,
                              registry_version=record.revision, previous_revision=record.revision - 1,
                              record_digest=digest_record(record))


def read_contract(item: dict, *, tenant_id: str, target_id: str, now_epoch: int | None = None,
                  minimum_revision: int = 1, approved_authorities: frozenset[str],
                  approved_hosts: frozenset[str]) -> RegistryContractV1:
    """Fail-closed exact-key validated contract; trusted reader must enforce IAM and GetItem.

    Disabled records are returned as DENY rather than being silently deleted.
    """
    try:
        if not isinstance(item, dict) or any(_SENSITIVE.search(k) for k in item):
            raise ValueError('Malformed record')
        c = RegistryContractV1.model_validate(item, strict=False)
        r = c.record
        now = int(datetime.now(timezone.utc).timestamp()) if now_epoch is None else now_epoch
        if (c.pk != f'TENANT#{tenant_id}' or c.sk != f'SERVER#{target_id}' or
            r.state != TrustState.ACTIVE or c.registry_version < minimum_revision or
            not (r.approved_at_epoch <= now < r.expires_at_epoch) or
            r.issuer_authority not in approved_authorities or
            urlsplit(r.endpoint).hostname not in approved_hosts):
            raise ValueError('Untrusted record')
        return c
    except Exception:
        raise TrustDenied() from None
