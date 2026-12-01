"""CAMCP-6 reference integration for official GitHub Remote MCP (NO network).

This is an offline proposal/authorization-boundary only. An IAM-isolated runtime
must obtain the exact approved trust record, current Entra principal and delegated
AgentCore Identity credential association at every execution. Never trust clients
or models to construct the TrustedGitHubSnapshot passed here.
"""
from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .registry import TrustDenied

GITHUB_REMOTE_READONLY = 'https://api.githubcopilot.com/mcp/readonly'
# Explicit review inventory. Actual tool discovery is version dependent and
# MUST be compared against the real remote tools/list before enabling execution.
READONLY_REPOSITORY_TOOLS = frozenset({'search_repositories', 'get_file_contents'})
_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$')
_REPO = re.compile(r'^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$')
_TOOL = re.compile(r'^[a-z][a-z0-9_]{1,100}$')

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True, strict=True)

class TargetSyncState(str, Enum):
    READY = 'READY'
    PENDING_AUTH = 'PENDING_AUTH'
    SYNCHRONIZING = 'SYNCHRONIZING'
    FAILED = 'FAILED'
    UNKNOWN = 'UNKNOWN'

class GitHubReadIntent(Strict):
    """Only client-controlled operation choice; cannot claim identity or consent."""
    tool: str
    repository: str
    operation_ref: str = Field(min_length=8, max_length=100)

    @model_validator(mode='after')
    def validate_input(self):
        if (self.tool not in READONLY_REPOSITORY_TOOLS or
            not _REPO.fullmatch(self.repository) or
            '..' in self.repository or
            not re.fullmatch(r'[A-Za-z0-9_.:-]{8,100}', self.operation_ref)):
            raise ValueError('invalid read-only GitHub operation')
        return self

class TrustedGitHubSnapshot(Strict):
    """Server-side evidence ONLY. Instance construction is NOT authentication."""
    tenant_id: str
    principal_id: str
    target_id: str
    registry_revision: int = Field(ge=1)
    gateway_arn: str
    endpoint: str
    grant_type: str
    credential_provider_arn: str
    credential_owner_id: str
    consent_current: bool
    current_entitlement: bool
    emergency_revoked: bool
    approved_scopes: tuple[str, ...]
    approved_repositories: tuple[str, ...]
    discovered_tools: tuple[str, ...]
    approved_tools: tuple[str, ...]
    sync_state: TargetSyncState
    catalog_version: str
    approved_catalog_version: str
    checked_at_epoch: int = Field(ge=1)
    approval_expires_epoch: int = Field(ge=1)

    @model_validator(mode='after')
    def validated(self):
        if (not all(_ID.fullmatch(s) for s in (self.tenant_id, self.principal_id, self.target_id, self.credential_owner_id)) or
            self.grant_type != 'AUTHORIZATION_CODE' or
            self.endpoint != GITHUB_REMOTE_READONLY or
            not self.gateway_arn.startswith('arn:aws:bedrock-agentcore:') or
            ':gateway/' not in self.gateway_arn or
            '/oauth2credentialprovider/' not in self.credential_provider_arn or
            not all(_REPO.fullmatch(r) and '..' not in r for r in self.approved_repositories) or
            not all(_TOOL.fullmatch(t) for t in self.discovered_tools + self.approved_tools) or
            len(set(self.approved_scopes)) != len(self.approved_scopes) or
            len(set(self.approved_repositories)) != len(self.approved_repositories) or
            len(set(self.discovered_tools)) != len(self.discovered_tools) or
            len(set(self.approved_tools)) != len(self.approved_tools)):
            raise ValueError('malformed trusted snapshot')
        return self

class GitHubRemotePlan(Strict):
    endpoint: str
    gateway_arn: str
    target_id: str
    tool: str
    repository: str
    registry_revision: int
    catalog_version: str
    plan_sha256: str
    mode: str = 'REVIEW_ONLY'
    live_github_access_verified: bool = False
    outbound_credential_retrieved: bool = False
    invocation_authorized_by_plan: bool = False


def prepare_readonly_plan(intent: GitHubReadIntent, trusted: TrustedGitHubSnapshot, *, now_epoch: int) -> GitHubRemotePlan:
    """Fail-closed preflight. Does NOT obtain credentials or authorize dispatch."""
    try:
        if not isinstance(intent, GitHubReadIntent) or not isinstance(trusted, TrustedGitHubSnapshot):
            raise ValueError('invalid source')
        if (not trusted.current_entitlement or trusted.emergency_revoked or not trusted.consent_current or
            trusted.credential_owner_id != trusted.principal_id or
            trusted.sync_state != TargetSyncState.READY or
            trusted.catalog_version != trusted.approved_catalog_version or
            now_epoch < trusted.checked_at_epoch or now_epoch - trusted.checked_at_epoch > 30 or
            now_epoch >= trusted.approval_expires_epoch or
            intent.tool not in READONLY_REPOSITORY_TOOLS or
            intent.tool not in trusted.approved_tools or intent.tool not in trusted.discovered_tools or
            intent.repository not in trusted.approved_repositories or
            not trusted.approved_scopes):
            raise ValueError('missing current trust')
        # Only review metadata is serialized; principal, consent and scopes stay
        # inside the server-side validation step, never in a bearer-style plan.
        serial = {'endpoint':trusted.endpoint, 'gateway':trusted.gateway_arn,
                  'target':trusted.target_id, 'tool':intent.tool,
                  'repository':intent.repository,'revision':trusted.registry_revision,
                  'catalog':trusted.catalog_version,'operation':intent.operation_ref}
        digest = hashlib.sha256(json.dumps(serial,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        return GitHubRemotePlan(endpoint=trusted.endpoint, gateway_arn=trusted.gateway_arn,
            target_id=trusted.target_id, tool=intent.tool, repository=intent.repository,
            registry_revision=trusted.registry_revision, catalog_version=trusted.catalog_version,
            plan_sha256=digest)
    except Exception:
        raise TrustDenied() from None
