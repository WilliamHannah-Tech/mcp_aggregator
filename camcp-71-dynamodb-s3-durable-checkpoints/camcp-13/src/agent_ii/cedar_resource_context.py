"""CAMCP-60: authoritative resource context for Cedar-bound Gateway tool calls.

OFFLINE REFERENCE ONLY: no Cedar evaluation, cryptographic JWT verification,
AWS invocation or execution permission. Protected adapters MUST authenticate all
source data and reauthorize immediately before dispatch/retry.
"""
from __future__ import annotations

import hashlib
import json
import re
from enum import Enum
from typing import Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator
from .cedar_rbac import Action, PolicyDenied, PRIVILEGED
from .cedar_role_contract import (RoleToolIntent, ProtectedRoleSource,
                                  review_role_action, VerifiedRoleClaims)

_SEGMENT = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')
_REF = re.compile(r'^refs/(?:heads|tags)/[A-Za-z0-9][A-Za-z0-9_./-]{0,127}$')
_OP = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{2,95}$')
_HEX = re.compile(r'^[0-9a-f]{64}$')
_BLOCK = ('%','\\','//','/./','/../','\x00','?','#')

class Strict(BaseModel):
    model_config=ConfigDict(strict=True,extra='forbid',frozen=True)

class Sensitivity(str,Enum):
    PUBLIC='PUBLIC'
    INTERNAL='INTERNAL'
    CONFIDENTIAL='CONFIDENTIAL'
    RESTRICTED='RESTRICTED'

class ResourceIntent(Strict):
    """Caller only supplies tool args, not identity, rights, approvals or policy."""
    target_name:str
    action:Action
    operation_ref:str
    owner:str
    repo:str
    path:str
    ref:str
    @model_validator(mode='after')
    def check(self):
        if not _OP.fullmatch(self.target_name) or not _OP.fullmatch(self.operation_ref):
            raise ValueError('invalid identifiers')
        if any(not _SEGMENT.fullmatch(x) or x in ('.','..') or '..' in x for x in (self.owner,self.repo)):
            raise ValueError('invalid repository')
        if not _path_ok(self.path) or not _ref_ok(self.ref):
            raise ValueError('invalid path or ref')
        return self

class VerifiedArguments(Strict):
    """A separately validated MCP tool-call payload, not caller asserted metadata."""
    target_name:str
    action:Action
    operation_ref:str
    owner:str
    repo:str
    path:str
    ref:str
    arguments_sha256:str
    observed_epoch:int=Field(ge=1)
    verified:bool
    @model_validator(mode='after')
    def check(self):
        if not _HEX.fullmatch(self.arguments_sha256):
            raise ValueError('invalid digest')
        # The same argument constraints must apply to the actual outgoing call.
        ResourceIntent(target_name=self.target_name,action=self.action,operation_ref=self.operation_ref,
                       owner=self.owner,repo=self.repo,path=self.path,ref=self.ref)
        return self

class ResourceGrant(Strict):
    tenant_id:str
    subject_id:str
    target_name:str
    owner:str
    repo:str
    allowed_paths:tuple[str,...]
    allowed_refs:tuple[str,...]
    allowed_actions:tuple[Action,...]
    sensitivity:Sensitivity
    maximum_sensitivity:Sensitivity
    catalog_revision:int=Field(ge=1)
    policy_revision:int=Field(ge=1)
    expires_epoch:int=Field(ge=1)
    active:bool
    @model_validator(mode='after')
    def check(self):
        if not self.tenant_id or not self.subject_id or not _OP.fullmatch(self.target_name):
            raise ValueError('invalid binding')
        if any(not _SEGMENT.fullmatch(x) or x in ('.','..') or '..' in x for x in (self.owner,self.repo)):
            raise ValueError('invalid repository')
        if not self.allowed_paths or len(set(self.allowed_paths))!=len(self.allowed_paths) or any(not _path_ok(x) for x in self.allowed_paths):
            raise ValueError('invalid path inventory')
        if not self.allowed_refs or len(set(self.allowed_refs))!=len(self.allowed_refs) or any(not _ref_ok(x) for x in self.allowed_refs):
            raise ValueError('invalid ref inventory')
        if not self.allowed_actions or len(set(self.allowed_actions))!=len(self.allowed_actions):
            raise ValueError('invalid tools')
        return self

class ResourceDecision(Strict):
    decision:str='OFFLINE_REVIEW_ONLY'
    qualified_action:str
    operation_digest:str
    context_sha256:str
    policy_revision:int
    catalog_revision:int
    role_config_revision:int
    requires_human_approval:bool
    cedar_source_validated:bool=False
    policy_executed:bool=False
    tool_args_bound_at_dispatch:bool=False
    invocation_permitted:bool=False

class ProtectedResourceSource(Protocol):
    """Must be backed by authenticated adapters, never prompt-provided structs."""
    def current_role_source(self)->ProtectedRoleSource: ...
    def verified_tool_arguments(self, operation_ref:str)->VerifiedArguments: ...
    def approved_resource(self, tenant_id:str, subject_id:str, target_name:str, owner:str, repo:str)->ResourceGrant: ...

def _path_ok(s:str)->bool:
    return (isinstance(s,str) and 1<=len(s)<=240 and not s.startswith('/')
            and not any(x in s for x in _BLOCK) and all(x not in ('.','..','') for x in s.split('/'))
            and all(_SEGMENT.fullmatch(x) is not None for x in s.split('/')))

def _ref_ok(s:str)->bool:
    return (isinstance(s,str) and bool(_REF.fullmatch(s)) and not any(x in s for x in _BLOCK)
            and all(x not in ('.','..','') for x in s.split('/')) and not s.endswith('.'))

def _trusted(v, cls):
    if type(v) is not cls or set(vars(v))!=set(cls.model_fields):
        raise PolicyDenied()
    return cls.model_validate(vars(v))

def canonical_arguments(intent:ResourceIntent)->dict:
    """The exact reference subset of the eventual call; no hidden extra keys."""
    return {'owner':intent.owner,'repo':intent.repo,'path':intent.path,'ref':intent.ref}

def canonical_sha256(arguments:dict)->str:
    return hashlib.sha256(json.dumps(arguments,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()

def review_resource_context(intent:ResourceIntent, source:ProtectedResourceSource, *, now_epoch:int)->ResourceDecision:
    """Build a non-executable resource decision; return only de-identified hashes."""
    try:
        intent=_trusted(intent,ResourceIntent)
        if type(now_epoch) is not int or now_epoch<1: raise PolicyDenied()
        role_source=source.current_role_source()
        claims=_trusted(role_source.current_claims(),VerifiedRoleClaims)
        actual=_trusted(source.verified_tool_arguments(intent.operation_ref),VerifiedArguments)
        if not actual.verified or actual.observed_epoch>now_epoch or now_epoch-actual.observed_epoch>30:
            raise PolicyDenied()
        expected=canonical_sha256(canonical_arguments(intent))
        if (actual.target_name,actual.action,actual.operation_ref,actual.owner,actual.repo,actual.path,actual.ref)!=(
            intent.target_name,intent.action,intent.operation_ref,intent.owner,intent.repo,intent.path,intent.ref):
            raise PolicyDenied()
        if actual.arguments_sha256!=expected: raise PolicyDenied()
        role_decision=review_role_action(RoleToolIntent(target_name=intent.target_name,action=intent.action,
            operation_ref=intent.operation_ref,arguments_sha256=expected),role_source,now_epoch=now_epoch)
        grant=_trusted(source.approved_resource(claims.tenant_id,claims.subject_id,intent.target_name,intent.owner,intent.repo),ResourceGrant)
        if not grant.active or grant.expires_epoch<=now_epoch or (grant.tenant_id,grant.subject_id,grant.target_name,grant.owner,grant.repo)!=(
            claims.tenant_id,claims.subject_id,intent.target_name,intent.owner,intent.repo):raise PolicyDenied()
        if intent.path not in grant.allowed_paths or intent.ref not in grant.allowed_refs or intent.action not in grant.allowed_actions:
            raise PolicyDenied()
        if grant.catalog_revision!=role_decision.catalog_revision:raise PolicyDenied()
        ranking={Sensitivity.PUBLIC:0,Sensitivity.INTERNAL:1,Sensitivity.CONFIDENTIAL:2,Sensitivity.RESTRICTED:3}
        if ranking[grant.sensitivity]>ranking[grant.maximum_sensitivity]:raise PolicyDenied()
        stable={'action':role_decision.qualified_action,'argsha':expected,
                'resource_revision':grant.policy_revision,'catalog_revision':grant.catalog_revision,
                'role_revision':role_decision.role_config_revision,'sensitivity':grant.sensitivity.value}
        digest=canonical_sha256(stable)
        return ResourceDecision(qualified_action=role_decision.qualified_action,
            operation_digest=hashlib.sha256(intent.operation_ref.encode()).hexdigest(),
            context_sha256=digest,policy_revision=grant.policy_revision,
            catalog_revision=grant.catalog_revision,role_config_revision=role_decision.role_config_revision,
            requires_human_approval=intent.action in PRIVILEGED)
    except Exception as exc:
        # Deliberate constant denial; never leak tenant/repo/approval in errors.
        raise PolicyDenied() from None
