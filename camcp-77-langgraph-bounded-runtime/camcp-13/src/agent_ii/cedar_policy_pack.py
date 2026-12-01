"""CAMCP-61: safe Cedar source generation, NOT AWS schema validation.

Compiles only individually approved principal + GitHub file read combinations.
Writes are explicitly forbidden pending CAMCP-62 atomic approval controls.
The real AgentCore tool schema/issuer/policy engine MUST be validated live.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .cedar_rbac import Action, PolicyDenied, Role, ROLE_ACTIONS
from .cedar_resource_context import _path_ok, _ref_ok

_ARN = re.compile(r'^arn:(?:aws|aws-us-gov|aws-cn):bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/[A-Za-z0-9_-]+$')
_IDENT = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,95}$')
_REPO = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')
_SUB = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:@-]{2,127}$')
_HEX = re.compile(r'^[0-9a-f]{64}$')

class Strict(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra='forbid')

class CedarRepoPermit(Strict):
    """Review-approved, exact principal/read-only grant; not request input."""
    principal_subject: str
    role: Role
    owner: str
    repo: str
    path: str
    ref: str
    active: bool
    revision: int = Field(ge=1)
    @model_validator(mode='after')
    def check(self):
        if not _SUB.fullmatch(self.principal_subject): raise ValueError('invalid principal')
        if any(not _REPO.fullmatch(x) or x in ('.','..') or '..' in x for x in (self.owner,self.repo)): raise ValueError('invalid repo')
        if not _path_ok(self.path) or not _ref_ok(self.ref): raise ValueError('invalid resource')
        if type(self.role) is not Role or Action.READ_FILE not in ROLE_ACTIONS[self.role]: raise ValueError('role cannot read')
        return self

class CedarPolicyManifest(Strict):
    gateway_arn: str
    target_name: str
    approved_tool_input_fields: tuple[str,...]
    catalog_sha256: str
    catalog_revision: int = Field(ge=1)
    grant_revision: int = Field(ge=1)
    approval_ticket: str
    grants: tuple[CedarRepoPermit,...]
    active: bool
    @model_validator(mode='after')
    def check(self):
        if not _ARN.fullmatch(self.gateway_arn) or not _IDENT.fullmatch(self.target_name): raise ValueError('unapproved gateway/target')
        if self.approved_tool_input_fields != ('owner','repo','path','ref'): raise ValueError('actual tool schema fields not approved')
        if not _HEX.fullmatch(self.catalog_sha256): raise ValueError('missing catalog fingerprint')
        if not _IDENT.fullmatch(self.approval_ticket): raise ValueError('bad ticket')
        if not self.grants or len(set((g.principal_subject,g.owner,g.repo,g.path,g.ref) for g in self.grants))!=len(self.grants): raise ValueError('missing/duplicate grant')
        if any(not g.active or g.revision != self.grant_revision for g in self.grants): raise ValueError('stale/inactive grant')
        return self

class CedarPolicyPack(Strict):
    status: Literal['LOCAL_STATIC_CHECK_ONLY']='LOCAL_STATIC_CHECK_ONLY'
    policies: tuple[str,...]
    source_sha256: str
    permit_count: int
    forbid_count: int
    exact_actions: tuple[str,...]
    approved_catalog_sha256: str
    aws_schema_validated: bool=False
    cedar_engine_evaluated: bool=False
    gateway_enforced: bool=False
    approved_for_deployment: bool=False
    execution_permitted: bool=False


def _revalidate(obj, cls):
    if type(obj) is not cls or set(vars(obj)) != set(cls.model_fields): raise PolicyDenied()
    return cls.model_validate(vars(obj))


def _quote(value: str) -> str:
    # JSON escaped strings are safe Cedar string literals for these bounded ASCII identifiers.
    return json.dumps(value, ensure_ascii=True)


def _action(target: str, tool: Action) -> str:
    return f'AgentCore::Action::{_quote(target+"___"+tool.value)}'


def _resource(gateway: str) -> str:
    return f'AgentCore::Gateway::{_quote(gateway)}'


def _static_scan(statement: str, *, gateway: str, target: str):
    # Static lint only, not Cedar grammar parse or type/schema validation.
    if not statement.endswith(';') or 'resource == '+_resource(gateway) not in statement:
        raise PolicyDenied()
    if any(marker in statement for marker in ('context.output','context.system','AgentCore::Action::"*"','resource is AgentCore::Gateway','context.input.approved','context.input.isAdmin')):
        raise PolicyDenied()
    if statement.count('{') != statement.count('}') or statement.count('(') != statement.count(')'):
        raise PolicyDenied()
    if target+'___' not in statement: raise PolicyDenied()


def compile_cedar_pack(manifest: CedarPolicyManifest) -> CedarPolicyPack:
    """Generate a Cedar review draft; never treat successful compilation as an AWS permit."""
    try:
        manifest=_revalidate(manifest,CedarPolicyManifest)
        if not manifest.active: raise PolicyDenied()
        for g in manifest.grants: _revalidate(g,CedarRepoPermit)
        policies=[]
        for g in sorted(manifest.grants,key=lambda x:(x.principal_subject,x.owner,x.repo,x.path,x.ref)):
            # Equality on real OAuthUser identity; per-user grants avoid trusting caller-provided role tags.
            cond=' &&\n    '.join(f'context.input has {x} && context.input.{x} == {_quote(getattr(g,x))}' for x in ('owner','repo','path','ref'))
            statement=(
                'permit(\n'
                f'    principal == AgentCore::OAuthUser::{_quote(g.principal_subject)},\n'
                f'    action == {_action(manifest.target_name,Action.READ_FILE)},\n'
                f'    resource == {_resource(manifest.gateway_arn)}\n'
                ') when {\n    '+cond+'\n};'
            )
            _static_scan(statement,gateway=manifest.gateway_arn,target=manifest.target_name)
            policies.append(statement)
        # Explicit forbid is a defense-in-depth safety brake. No privileged permits exist.
        for tool in (Action.CREATE_BRANCH,Action.PUSH_FILES,Action.DELETE_FILE,Action.SEARCH_REPOSITORIES):
            statement=(
                'forbid(\n'
                '    principal,\n'
                f'    action == {_action(manifest.target_name,tool)},\n'
                f'    resource == {_resource(manifest.gateway_arn)}\n'
                ');'
            )
            _static_scan(statement,gateway=manifest.gateway_arn,target=manifest.target_name)
            policies.append(statement)
        joined='\n\n'.join(policies)
        return CedarPolicyPack(policies=tuple(policies),source_sha256=hashlib.sha256(joined.encode()).hexdigest(),
                               permit_count=len(manifest.grants),forbid_count=4,
                               exact_actions=tuple(manifest.target_name+'___'+x.value for x in Action),
                               approved_catalog_sha256=manifest.catalog_sha256)
    except (ValueError,TypeError,AttributeError,KeyError,PolicyDenied):
        raise PolicyDenied() from None


def export_review_files(pack:CedarPolicyPack)->dict:
    pack=_revalidate(pack,CedarPolicyPack)
    if any((pack.aws_schema_validated,pack.cedar_engine_evaluated,pack.gateway_enforced,pack.approved_for_deployment,pack.execution_permitted)):
        raise PolicyDenied()
    return {f'camcp61_{i:02d}.cedar':source for i,source in enumerate(pack.policies,1)}
