"""CAMCP-51 offline, deny-by-default GitHub Remote MCP catalog seal.

The real tools/list response is never authoritative permission. Operator-approved
schema hashes must originate in a protected review workflow. This module does
not access GitHub, AWS or obtain credentials; returned results are REVIEW_ONLY.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import TrustDenied
from .github_remote import GITHUB_REMOTE_READONLY, READONLY_REPOSITORY_TOOLS

_NAME = re.compile(r"^[a-z][a-z0-9_]{1,100}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{2,100}$")
# No optional remote MCP header is needed in the deliberately narrow first lab.
# X-MCP-Toolsets, X-MCP-Tools, X-MCP-Readonly, X-MCP-Insiders and forwarding
# authorization headers are forbidden rather than depending on their defaults.

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class ToolEvidence(Strict):
    name: str
    schema_sha256: str
    read_only_hint: bool

    @model_validator(mode='after')
    def safe(self):
        if not _NAME.fullmatch(self.name) or not _SHA256.fullmatch(self.schema_sha256):
            raise ValueError('invalid tool evidence')
        return self

class ApprovedGitHubCatalog(Strict):
    """Approved, separately-authenticated operator source; model is NOT proof."""
    tenant_id: str
    target_id: str
    endpoint: str
    gateway_arn: str
    registry_revision: int = Field(ge=1)
    approval_ref: str
    version: str
    expires_epoch: int = Field(ge=1)
    tools: tuple[ToolEvidence, ...]

    @model_validator(mode='after')
    def safe(self):
        names = [t.name for t in self.tools]
        if (self.endpoint != GITHUB_REMOTE_READONLY or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{2,63}', self.tenant_id) or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{2,63}', self.target_id) or
            not self.gateway_arn.startswith('arn:aws:bedrock-agentcore:') or
            ':gateway/' not in self.gateway_arn or
            not _VERSION.fullmatch(self.version) or
            not _VERSION.fullmatch(self.approval_ref) or
            not names or len(set(names)) != len(names) or
            not set(names) <= READONLY_REPOSITORY_TOOLS or
            not all(t.read_only_hint for t in self.tools)):
            raise ValueError('unapproved GitHub catalog')
        return self

class DiscoveredGitHubCatalog(Strict):
    """Untrusted tools/list observation, to be compared against approval."""
    endpoint: str
    target_id: str
    status: str
    listing_mode: str
    headers: tuple[tuple[str, str], ...] = ()
    tools: tuple[ToolEvidence, ...]

    @model_validator(mode='after')
    def safe(self):
        names = [x.name for x in self.tools]
        if (self.endpoint != GITHUB_REMOTE_READONLY or
            self.status != 'READY' or self.listing_mode != 'DEFAULT' or
            self.headers or not names or len(set(names)) != len(names)):
            raise ValueError('unsafe GitHub MCP observation')
        return self

class CatalogReview(Strict):
    state: str = 'REVIEW_ONLY'
    endpoint: str
    target_id: str
    approved_version: str
    catalog_digest: str
    tool_names: tuple[str, ...]
    live_schema_verified: bool = False
    invocation_authorized: bool = False
    deployed: bool = False


def canonical_schema_hash(input_schema: dict[str, Any]) -> str:
    """Hash tool inputSchema as canonical JSON; not an authenticity signature."""
    if not isinstance(input_schema, dict) or not input_schema or len(json.dumps(input_schema)) > 64000:
        raise ValueError('invalid MCP schema')
    def reject_strings(obj: Any, depth: int = 0) -> None:
        if depth > 32:
            raise ValueError('overdeep schema')
        if isinstance(obj, dict):
            for key, value in obj.items():
                if not isinstance(key, str):
                    raise ValueError('nonstring schema key')
                reject_strings(value, depth + 1)
        elif isinstance(obj, list):
            for value in obj:
                reject_strings(value, depth + 1)
        elif not isinstance(obj, (str, bool, int, float, type(None))):
            raise ValueError('invalid schema value')
    reject_strings(input_schema)
    data = json.dumps(input_schema, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
    return hashlib.sha256(data).hexdigest()


def parse_remote_tools(tools: Any) -> tuple[ToolEvidence, ...]:
    """Strictly parse tools/list; annotations are advisory, never sufficient alone."""
    if not isinstance(tools, list) or not 1 <= len(tools) <= 256:
        raise TrustDenied()
    observed = []
    try:
        for item in tools:
            if not isinstance(item, dict) or not isinstance(item.get('name'), str):
                raise ValueError('bad tool')
            annotations = item.get('annotations', {})
            if not isinstance(annotations, dict):
                raise ValueError('bad annotation')
            readonly = annotations.get('readOnlyHint') is True
            observed.append(ToolEvidence(name=item['name'],
                schema_sha256=canonical_schema_hash(item['inputSchema']),
                read_only_hint=readonly))
        if len({t.name for t in observed}) != len(observed):
            raise ValueError('duplicate tool')
        return tuple(observed)
    except Exception:
        raise TrustDenied() from None


def compare_catalog(approved: ApprovedGitHubCatalog, discovered: DiscoveredGitHubCatalog,
                    *, now_epoch: int) -> CatalogReview:
    """Unknown/additional tools also deny; no autoapproval or dynamic listing."""
    try:
        if not isinstance(approved, ApprovedGitHubCatalog) or not isinstance(discovered, DiscoveredGitHubCatalog):
            raise ValueError('not verified objects')
        if (now_epoch < 1 or now_epoch >= approved.expires_epoch or
            discovered.endpoint != approved.endpoint or
            discovered.target_id != approved.target_id):
            raise ValueError('wrong trust context')
        expected = {t.name: t for t in approved.tools}
        actual = {t.name: t for t in discovered.tools}
        if expected != actual:
            raise ValueError('drift: new, missing, changed, or non-readonly tool')
        digest_input = {'endpoint':approved.endpoint, 'target':approved.target_id,
            'version':approved.version, 'revision':approved.registry_revision,
            'tools':[t.model_dump() for t in sorted(approved.tools,key=lambda t:t.name)]}
        digest = hashlib.sha256(json.dumps(digest_input,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return CatalogReview(endpoint=approved.endpoint,target_id=approved.target_id,
            approved_version=approved.version,catalog_digest=digest,
            tool_names=tuple(sorted(expected)))
    except Exception:
        raise TrustDenied() from None
