"""CAMCP-59: trusted Entra role -> exact AgentCore action reference contract.

OFFLINE CONTRACT ONLY. This module never parses JWTs, validates Cedar schemas,
grants runtime permissions, or atomically consumes approval records.
"""
from __future__ import annotations
import hashlib
import json
import re
from enum import Enum
from types import MappingProxyType
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .cedar_rbac import Role, Action, ROLE_ACTIONS, PRIVILEGED, PolicyDenied

_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,95}$")
_APP_ROLE_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_SHA = re.compile(r"^[0-9a-f]{64}$")
_ARN = re.compile(r"^arn:(aws|aws-us-gov|aws-cn):bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/[A-Za-z0-9_-]+$")

class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)

class PolicyMode(str, Enum):
    LOG_ONLY='LOG_ONLY'
    ENFORCE='ENFORCE'

class RoleConfiguration(Strict):
    """Reviewed Entra appRole ID mapping; the runtime cannot accept a caller's roles."""
    tenant_id: str
    application_id: str
    reader_app_role_id: str
    developer_app_role_id: str
    admin_app_role_id: str
    revision: int = Field(ge=1)
    active: bool
    @model_validator(mode='after')
    def validate_values(self):
        if not self.tenant_id or not self.application_id:
            raise ValueError('missing identity binding')
        roles=(self.reader_app_role_id,self.developer_app_role_id,self.admin_app_role_id)
        if any(not _APP_ROLE_ID.fullmatch(x) for x in roles) or len(set(r.lower() for r in roles))!=3:
            raise ValueError('invalid or ambiguous role IDs')
        return self

class VerifiedRoleClaims(Strict):
    """Only a trusted JWT+Graph adapter may produce this structure."""
    tenant_id: str
    subject_id: str
    audience_app_id: str
    app_role_ids: tuple[str,...]
    signature_verified: bool
    issuer_verified: bool
    audience_verified: bool
    current_entitlements: bool
    revoked: bool
    observed_epoch: int = Field(ge=1)
    @model_validator(mode='after')
    def validate_values(self):
        if not self.tenant_id or not self.subject_id or not self.audience_app_id:
            raise ValueError('identity missing')
        if not self.app_role_ids or len(set(x.lower() for x in self.app_role_ids))!=len(self.app_role_ids):
            raise ValueError('missing or duplicate roles')
        if any(not _APP_ROLE_ID.fullmatch(x) for x in self.app_role_ids):
            raise ValueError('malformed role IDs')
        return self

class ExactActionCatalog(Strict):
    gateway_arn: str
    target_name: str
    enabled_actions: tuple[Action,...]
    revision: int = Field(ge=1)
    active: bool
    @model_validator(mode='after')
    def validate_values(self):
        if not _ARN.fullmatch(self.gateway_arn) or not _IDENTIFIER.fullmatch(self.target_name):
            raise ValueError('invalid gateway or target')
        if not self.enabled_actions or len(set(self.enabled_actions))!=len(self.enabled_actions):
            raise ValueError('duplicate / empty catalog')
        return self

class RoleToolIntent(Strict):
    """Client may submit only the action and target; no role/tenant/approval fields."""
    target_name: str
    action: Action
    operation_ref: str
    arguments_sha256: str
    @model_validator(mode='after')
    def validate_values(self):
        if not _IDENTIFIER.fullmatch(self.target_name) or not _IDENTIFIER.fullmatch(self.operation_ref):
            raise ValueError('invalid target or operation')
        if not _SHA.fullmatch(self.arguments_sha256):
            raise ValueError('invalid argument hash')
        return self

# Role permissions are intentionally bounded by the original CAMCP-7 matrix.
ROLE_MATRIX = MappingProxyType({r:frozenset(actions) for r,actions in ROLE_ACTIONS.items()})

class RoleDecision(Strict):
    decision: str = 'REVIEW_ONLY'
    qualified_action: str
    requested_action_digest: str
    role_config_revision: int
    catalog_revision: int
    requires_approval: bool
    requires_resource_authorization: bool = True
    cedar_policy_validated: bool = False
    live_gateway_enforced: bool = False
    execution_permitted: bool = False

class ProtectedRoleSource(Protocol):
    def current_claims(self) -> VerifiedRoleClaims: ...
    def approved_role_configuration(self, tenant_id: str) -> RoleConfiguration: ...
    def approved_catalog(self, tenant_id: str, target_name: str) -> ExactActionCatalog: ...
    def gateway_policy_mode(self) -> str: ...
    def policy_service_healthy(self) -> bool: ...

def _trusted(value, cls):
    if type(value) is not cls or set(vars(value)) != set(cls.model_fields):
        raise PolicyDenied()
    return cls.model_validate(vars(value))

def review_role_action(intent:RoleToolIntent, source:ProtectedRoleSource, *, now_epoch:int)->RoleDecision:
    """Default deny; an eligible role is NOT a Cedar permit or an execution permit."""
    try:
        intent=_trusted(intent,RoleToolIntent)
        if not isinstance(now_epoch,int) or isinstance(now_epoch,bool) or now_epoch<1:
            raise PolicyDenied()
        if source.gateway_policy_mode()!=PolicyMode.ENFORCE.value or not source.policy_service_healthy():
            raise PolicyDenied()
        claims=_trusted(source.current_claims(),VerifiedRoleClaims)
        if not all((claims.signature_verified,claims.issuer_verified,claims.audience_verified,claims.current_entitlements)):
            raise PolicyDenied()
        if claims.revoked or claims.observed_epoch>now_epoch or now_epoch-claims.observed_epoch>30:
            raise PolicyDenied()
        config=_trusted(source.approved_role_configuration(claims.tenant_id),RoleConfiguration)
        if not config.active or config.tenant_id!=claims.tenant_id or config.application_id!=claims.audience_app_id:
            raise PolicyDenied()
        mapping={config.reader_app_role_id.lower():Role.READER, config.developer_app_role_id.lower():Role.DEVELOPER,
                 config.admin_app_role_id.lower():Role.ADMIN}
        # Unknown roles are denied rather than silently ignored (prevent partial mapping confusion).
        if any(x.lower() not in mapping for x in claims.app_role_ids):
            raise PolicyDenied()
        roles=frozenset(mapping[x.lower()] for x in claims.app_role_ids)
        catalog=_trusted(source.approved_catalog(claims.tenant_id,intent.target_name),ExactActionCatalog)
        if not catalog.active or catalog.target_name!=intent.target_name or intent.action not in catalog.enabled_actions:
            raise PolicyDenied()
        if not any(intent.action in ROLE_MATRIX[role] for role in roles):
            raise PolicyDenied()
        # An action is always target-qualified; Cedar never accepts a wildcard.
        qualified=f'{catalog.target_name}___{intent.action.value}'
        if '*' in qualified:
            raise PolicyDenied()
        stable=json.dumps({'action':qualified,'gateway':catalog.gateway_arn,'op':intent.operation_ref,
                           'arguments':intent.arguments_sha256},sort_keys=True,separators=(',',':')).encode()
        return RoleDecision(qualified_action=qualified,requested_action_digest=hashlib.sha256(stable).hexdigest(),
                            role_config_revision=config.revision,catalog_revision=catalog.revision,
                            requires_approval=intent.action in PRIVILEGED)
    except (PolicyDenied,ValueError,TypeError,AttributeError,KeyError,RuntimeError,TimeoutError,ConnectionError,LookupError):
        raise PolicyDenied() from None
