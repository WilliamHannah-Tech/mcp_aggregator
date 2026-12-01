"""CAMCP-36: fail-closed, tenant-scoped classification and lineage resolution.

Security boundary: RegistryReader MUST fetch records via an IAM protected registry
using trusted tenant context. Caller-supplied records, labels or parent lists are
NOT evidence of authorization. This module does not implement a registry service.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import re
from typing import Callable, Protocol

from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.agent_ii.contracts import AIRoute, DataClassification
from src.agent_ii.contract_boundary import ClassificationAuthority, TrustedClassification
from src.agent_ii.engine import CLASSIFICATION_ROUTES

_ID = r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'
_TENANT = r'^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'


class ClassificationDenied(PermissionError):
    """No classification resolution means no inference or tool execution."""


class ClassificationRecord(BaseModel):
    """Authenticated registry record; NOT accepted from network request JSON."""
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)
    tenant_id: str = Field(pattern=_TENANT)
    resource_id: str = Field(pattern=_ID)
    label: DataClassification
    authority: ClassificationAuthority
    authority_record_id: str = Field(min_length=1, max_length=160)
    revision: int = Field(ge=1)
    parent_ids: tuple[str, ...] = Field(default=(), max_length=32)

    @model_validator(mode='after')
    def validate_record(self):
        if self.resource_id in self.parent_ids or len(self.parent_ids) != len(set(self.parent_ids)):
            raise ValueError('Duplicate or self-referential parent')
        if any(not re.fullmatch(_ID, p) for p in self.parent_ids):
            raise ValueError('Invalid parent reference')
        return self


class RegistryReader(Protocol):
    """Must query an approved, authenticated catalog; no user-injected label."""
    def get_record(self, *, tenant_id: str, resource_id: str) -> ClassificationRecord | None: ...


def _rank(label: DataClassification) -> int:
    if type(label) is not DataClassification:
        raise ClassificationDenied('INVALID_CLASSIFICATION')
    return int(label.value[1:])


@dataclass(frozen=True)
class ResolvedClassification:
    tenant_id: str
    resource_ids: tuple[str, ...]
    label: DataClassification
    lineage_digest: str
    catalog_revision: tuple[tuple[str, int], ...]
    authority: ClassificationAuthority

    def to_trusted_classification(self) -> TrustedClassification:
        # Consumed only by a protected runtime that fetched and verified every
        # source record. This dataclass is not cryptographically unforgeable.
        return TrustedClassification(self.label, self.authority, 'lineage:sha256:' + self.lineage_digest)

    @property
    def allowed_routes(self) -> frozenset[AIRoute]:
        return CLASSIFICATION_ROUTES[self.label]


class ClassificationResolver:
    """Resolve classification using trusted record lineage, never model output.

    If derived record declares a lower label than any ancestor, reject rather
    than silently raising: the catalog itself is misconfigured or tampered with.
    Unknown, cross-tenant, cyclic, stale (optional min revision), and excessive
    lineage all fail closed. Reclassification/downgrade requires a separate
    governed workflow and is deliberately not exposed here.
    """
    def __init__(self, reader: RegistryReader, *, allowed_authorities: frozenset[ClassificationAuthority],
                 max_records: int = 128, max_depth: int = 16):
        if not allowed_authorities or not allowed_authorities.issubset(frozenset(ClassificationAuthority)):
            raise ValueError('Approved classification authorities required')
        if not 1 <= max_records <= 1024 or not 1 <= max_depth <= 64:
            raise ValueError('Unsafe lineage limits')
        self._reader = reader
        self._authorities = allowed_authorities
        self._max_records = max_records
        self._max_depth = max_depth

    def resolve(self, *, tenant_id: str, resource_ids: tuple[str, ...],
                minimum_revisions: dict[str, int] | None = None) -> ResolvedClassification:
        if (not isinstance(tenant_id, str) or not re.fullmatch(_TENANT, tenant_id)
                or type(resource_ids) is not tuple or not resource_ids
                or len(resource_ids) > 32 or len(resource_ids) != len(set(resource_ids))
                or any(not isinstance(r, str) or not re.fullmatch(_ID, r) for r in resource_ids)):
            raise ClassificationDenied('INVALID_RESOURCE_SCOPE')
        if minimum_revisions is not None and (not isinstance(minimum_revisions, dict)
                or any(not isinstance(k, str) or not isinstance(v, int) or v < 1
                       for k,v in minimum_revisions.items())):
            raise ClassificationDenied('INVALID_REVISION_FLOOR')
        records: dict[str, ClassificationRecord] = {}
        visiting: set[str] = set()
        resolved: dict[str, DataClassification] = {}

        def visit(resource_id: str, depth: int) -> DataClassification:
            if depth > self._max_depth:
                raise ClassificationDenied('LINEAGE_DEPTH_EXCEEDED')
            if resource_id in visiting:
                raise ClassificationDenied('LINEAGE_CYCLE')
            if resource_id in resolved:
                return resolved[resource_id]
            if len(records) >= self._max_records:
                raise ClassificationDenied('LINEAGE_SIZE_EXCEEDED')
            try:
                record = self._reader.get_record(tenant_id=tenant_id, resource_id=resource_id)
            except Exception as exc:
                raise ClassificationDenied('CATALOG_UNAVAILABLE') from exc
            if (type(record) is not ClassificationRecord or record.tenant_id != tenant_id
                    or record.resource_id != resource_id or record.authority not in self._authorities):
                raise ClassificationDenied('MISSING_OR_UNTRUSTED_RECORD')
            if minimum_revisions and record.revision < minimum_revisions.get(resource_id, 1):
                raise ClassificationDenied('STALE_CLASSIFICATION_REVISION')
            records[resource_id] = record
            visiting.add(resource_id)
            parent_labels = [visit(p, depth + 1) for p in record.parent_ids]
            visiting.remove(resource_id)
            if parent_labels and _rank(record.label) < max(map(_rank, parent_labels)):
                raise ClassificationDenied('UNAUTHORIZED_CLASSIFICATION_DOWNGRADE')
            resolved[resource_id] = record.label
            return record.label

        try:
            labels = [visit(rid, 0) for rid in resource_ids]
        except ClassificationDenied:
            raise
        except Exception as exc:
            raise ClassificationDenied('CLASSIFICATION_FAILURE') from exc
        highest = DataClassification(f'E{max(map(_rank, labels))}')
        # Canonical provenance digest: only catalog record ids, labels, revisions,
        # approved authorities and lineage; no document bytes or user identity.
        entries = [dict(resource_id=r.resource_id, tenant_id=r.tenant_id,
                        label=r.label.value, authority=r.authority.value,
                        authority_record_id=r.authority_record_id,
                        revision=r.revision, parent_ids=sorted(r.parent_ids))
                   for r in sorted(records.values(), key=lambda r:r.resource_id)]
        digest = sha256(json.dumps(entries, sort_keys=True, separators=(',',':')).encode()).hexdigest()
        return ResolvedClassification(tenant_id=tenant_id, resource_ids=tuple(sorted(resource_ids)),
                                      label=highest, lineage_digest=digest,
                                      catalog_revision=tuple((r['resource_id'],r['revision']) for r in entries),
                                      authority=ClassificationAuthority.TRUSTED_DATA_CATALOG)


def classification_for_derived_record(*, tenant_id: str, new_resource_id: str,
                                      parent_ids: tuple[str, ...], resolver: ClassificationResolver,
                                      authority_record_id: str, revision: int = 1) -> ClassificationRecord:
    """Prepare immutable inherited label; writing requires approved catalog IAM.

    Re-resolve source lineage in the trusted writer transaction to prevent TOCTOU.
    This method itself does NOT persist records or approve a downgrade.
    """
    if not parent_ids:
        raise ClassificationDenied('DERIVED_RESOURCE_REQUIRES_PARENTS')
    result = resolver.resolve(tenant_id=tenant_id, resource_ids=parent_ids)
    return ClassificationRecord(tenant_id=tenant_id, resource_id=new_resource_id,
                                label=result.label, authority=ClassificationAuthority.TRUSTED_DATA_CATALOG,
                                authority_record_id=authority_record_id, revision=revision,
                                parent_ids=parent_ids)
