"""CAMCP-93: offline, fail-closed classification / destination / fallback routing review.

All protected inputs are test fixtures, NOT an authenticated classification, network DLP,
MCP transport, cloud model policy, DNS control or execution authorization.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

SHA = re.compile(r'[0-9a-f]{64}\Z')
REF = re.compile(r'[A-Za-z][A-Za-z0-9_-]{2,95}\Z')
LEVELS = tuple(f'E{i}' for i in range(1, 10))
RANK = {x: i for i, x in enumerate(LEVELS, 1)}
SINKS = ('MODEL', 'MCP', 'STORAGE', 'LOG', 'QUEUE', 'EXPORT', 'CACHE', 'TELEMETRY', 'FALLBACK')
ZONES = ('ONPREM', 'COMPANY_CLOUD', 'EXTERNAL')

class EgressDenied(ValueError): pass

class Strict(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra='forbid')

class EgressStep(Strict):
    """Untrusted proposed step; never contains authorization or labels."""
    step_ref: str
    sink: Literal['MODEL','MCP','STORAGE','LOG','QUEUE','EXPORT','CACHE','TELEMETRY','FALLBACK']
    target_ref: str
    intended_zone: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    @model_validator(mode='after')
    def refs(self):
        if not REF.fullmatch(self.step_ref) or not REF.fullmatch(self.target_ref):
            raise ValueError('Invalid step reference')
        return self

class EgressIntent(Strict):
    operation_ref: str
    trace_sha256: str
    proposed: tuple[EgressStep, ...] = Field(min_length=1, max_length=12)
    @model_validator(mode='after')
    def refs(self):
        if not REF.fullmatch(self.operation_ref) or not SHA.fullmatch(self.trace_sha256):
            raise ValueError('Invalid intent reference')
        if len(set(s.step_ref for s in self.proposed)) != len(self.proposed):
            raise ValueError('Repeated step reference')
        return self

class TrustedRoute(Strict):
    """Protected-source *shape*; values are not self-authenticating."""
    step_ref: str
    sink: Literal['MODEL','MCP','STORAGE','LOG','QUEUE','EXPORT','CACHE','TELEMETRY','FALLBACK']
    target_ref: str
    zone: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    policy_revision: int = Field(ge=1)
    readonly: bool
    registered: bool
    attested_location: bool
    network_egress_guard: bool
    no_unapproved_forwarding: bool
    @model_validator(mode='after')
    def refs(self):
        if not REF.fullmatch(self.step_ref) or not REF.fullmatch(self.target_ref):
            raise ValueError('Invalid route ref')
        return self

class ProtectedEgressPolicy(Strict):
    operation_ref: str
    trace_sha256: str
    tenant_sha256: str
    principal_sha256: str
    source_sha256: str
    source_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    inherited_labels: tuple[Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9'], ...] = Field(max_length=12)
    policy_revision: int = Field(ge=1)
    observed_epoch: int = Field(ge=1)
    classification_authority_valid: bool
    inherited_provenance_verified: bool
    employee_authorized: bool
    delegated_consent_current: bool
    cedar_enforce: bool
    cedar_permit: bool
    broker_user_bound: bool
    direct_mcp_bypass_blocked: bool
    revoked: bool
    dependencies_healthy: bool
    routes: tuple[TrustedRoute, ...] = Field(min_length=1, max_length=12)
    @model_validator(mode='after')
    def refs(self):
        if not REF.fullmatch(self.operation_ref) or not all(SHA.fullmatch(v) for v in
            (self.trace_sha256, self.tenant_sha256, self.principal_sha256, self.source_sha256)):
            raise ValueError('Invalid protected reference')
        if len(set(s.step_ref for s in self.routes)) != len(self.routes):
            raise ValueError('Duplicate protected route')
        return self

class StepObservation(Strict):
    step_ref: str
    sink: Literal['MODEL','MCP','STORAGE','LOG','QUEUE','EXPORT','CACHE','TELEMETRY','FALLBACK']
    target_ref: str
    zone: Literal['ONPREM','COMPANY_CLOUD','EXTERNAL']
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    fingerprint: str
    mode: Literal['OFFLINE_ROUTE_OBSERVATION_ONLY'] = 'OFFLINE_ROUTE_OBSERVATION_ONLY'

class EgressReview(Strict):
    operation_ref: str
    trace_sha256: str
    effective_label: Literal['E1','E2','E3','E4','E5','E6','E7','E8','E9']
    steps: tuple[StepObservation, ...]
    review_sha256: str
    mode: Literal['OFFLINE_EGRESS_REVIEW_ONLY'] = 'OFFLINE_EGRESS_REVIEW_ONLY'
    execution_permitted: Literal[False] = False
    live_classification_verified: Literal[False] = False
    network_egress_verified: Literal[False] = False
    real_mcp_dispatched: Literal[False] = False
    provider_invoked: Literal[False] = False
    immutable_log_verified: Literal[False] = False
    production_certified: Literal[False] = False

def checked(obj, klass):
    try:
        if type(obj) is not klass or set(vars(obj)) != set(klass.model_fields) or obj.__pydantic_extra__:
            raise EgressDenied('Egress denied')
        if any(type(v) is bool for k, v in vars(obj).items() if k.endswith('_epoch') or k == 'policy_revision'):
            raise EgressDenied('Egress denied')
        return klass.model_validate(obj.model_dump(mode='python'))
    except Exception as exc:
        raise EgressDenied('Egress denied') from exc

def fingerprint(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()).hexdigest()

def review_egress(intent: EgressIntent, policy: ProtectedEgressPolicy, *, now_epoch: int) -> EgressReview:
    """Review ALL hops, fail closed if ANY hop (including failover) is forbidden."""
    try:
        # Inspect nested originals BEFORE Pydantic rebuild can silently strip model_copy extras.
        if type(intent) is not EgressIntent or type(policy) is not ProtectedEgressPolicy:
            raise EgressDenied('Egress denied')
        for s in intent.proposed:
            checked(s, EgressStep)
        for r in policy.routes:
            checked(r, TrustedRoute)
        i = checked(intent, EgressIntent); p = checked(policy, ProtectedEgressPolicy)
        if type(now_epoch) is not int or now_epoch < 1 or p.observed_epoch > now_epoch or now_epoch - p.observed_epoch > 5:
            raise EgressDenied('Egress denied')
        if (i.operation_ref, i.trace_sha256) != (p.operation_ref, p.trace_sha256):
            raise EgressDenied('Egress denied')
        if p.revoked or not all((p.classification_authority_valid, p.inherited_provenance_verified,
            p.employee_authorized, p.delegated_consent_current, p.cedar_enforce, p.cedar_permit,
            p.broker_user_bound, p.direct_mcp_bypass_blocked, p.dependencies_healthy)):
            raise EgressDenied('Egress denied')
        if len(i.proposed) != len(p.routes):
            raise EgressDenied('Egress denied')
        label = max((p.source_label,) + p.inherited_labels, key=RANK.__getitem__)
        results = []
        for raw_step, raw_route in zip(i.proposed, p.routes):
            step = checked(raw_step, EgressStep); route = checked(raw_route, TrustedRoute)
            if (step.step_ref, step.sink, step.target_ref, step.intended_zone) != (
                route.step_ref, route.sink, route.target_ref, route.zone):
                raise EgressDenied('Egress denied')
            if route.policy_revision != p.policy_revision or not all((route.registered,
                route.attested_location, route.network_egress_guard, route.no_unapproved_forwarding,
                route.readonly)):
                raise EgressDenied('Egress denied')
            if (RANK[label] >= 8 and route.zone != 'ONPREM') or (
                RANK[label] == 7 and route.zone == 'EXTERNAL'):
                raise EgressDenied('Egress denied')
            payload = {'operation':i.operation_ref,'trace':i.trace_sha256,'source':p.source_sha256,
                'policy_revision':p.policy_revision,'step':step.step_ref,'sink':step.sink,
                'target':step.target_ref,'zone':route.zone,'effective_label':label}
            results.append(StepObservation(step_ref=step.step_ref,sink=step.sink,
                target_ref=step.target_ref, zone=route.zone, effective_label=label,
                fingerprint=fingerprint(payload)))
        report = {'operation':i.operation_ref,'trace':i.trace_sha256,'policy':p.policy_revision,
                  'source':p.source_sha256,'label':label,'steps':[s.fingerprint for s in results]}
        return EgressReview(operation_ref=i.operation_ref,trace_sha256=i.trace_sha256,
            effective_label=label,steps=tuple(results),review_sha256=fingerprint(report))
    except EgressDenied:
        raise
    except Exception as exc:
        raise EgressDenied('Egress denied') from exc

def lambda_handler(event, context):
    return {'decision':'DENIED','mode':'NO_LIVE_EGRESS_ADAPTER','execution_permitted':False}
