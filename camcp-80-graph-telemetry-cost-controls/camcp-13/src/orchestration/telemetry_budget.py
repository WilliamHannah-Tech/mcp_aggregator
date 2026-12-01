"""CAMCP-80: fail-closed, metadata-only graph telemetry and budget *contracts*.

All decisions here are OFFLINE REVIEW, not authenticated IAM/Cedar permits,
not durable reservations, and not real provider-side cancellation. No client calls.
"""
from __future__ import annotations
import hashlib
import json
import re
from typing import Literal, Protocol
from pydantic import BaseModel, ConfigDict, Field, model_validator

HEX = re.compile(r"[0-9a-f]{32}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
REF = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,95}\Z")
NODES = frozenset({"route", "plan", "authorize_step", "respond", "model_invoke", "tool_review"})
STATUS = frozenset({"OK", "DENIED", "CANCELLED", "TIMED_OUT", "UNKNOWN_OUTCOME"})

class TelemetryDenied(ValueError):
    pass

class Strict(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

class MeterIntent(Strict):
    """Untrusted, reference-only request. No budget, role, cost or raw content."""
    operation_ref: str
    trace_id: str
    invocation_ref: str
    node: Literal["route", "plan", "authorize_step", "respond", "model_invoke", "tool_review"]
    @model_validator(mode="after")
    def validate_ref(self):
        if not all(REF.fullmatch(x) for x in (self.operation_ref, self.invocation_ref)) or not HEX.fullmatch(self.trace_id):
            raise ValueError("invalid tracing reference")
        return self

class UsageRecord(Strict):
    """Trusted-source *shape* for provider usage; never provided by an LLM."""
    input_tokens: int = Field(ge=0, le=1000000)
    output_tokens: int = Field(ge=0, le=1000000)
    total_tokens: int = Field(ge=0, le=2000000)
    billed_microusd: int = Field(ge=0, le=1000000000)
    elapsed_ms: int = Field(ge=0, le=600000)
    @model_validator(mode="after")
    def totals(self):
        if self.total_tokens != self.input_tokens + self.output_tokens:
            raise ValueError("inconsistent token usage")
        return self

class TrustedBudget(Strict):
    """Protected-source contract: these booleans are not verified identity claims."""
    operation_ref: str
    trace_id: str
    owner_subject: str
    tenant_id: str
    budget_revision: int = Field(ge=1)
    ledger_version: int = Field(ge=0)
    observed_epoch: int = Field(ge=1)
    deadline_epoch: int = Field(ge=1)
    cancelled: bool
    user_revoked: bool
    identity_verified: bool
    cedar_enforce: bool
    cedar_permit: bool
    registry_current: bool
    consent_current: bool
    dependencies_healthy: bool
    metadata_only_logs: bool
    provider_invocation_logging_reviewed: bool
    max_total_tokens: int = Field(ge=1, le=1000000)
    max_total_microusd: int = Field(ge=1, le=1000000000)
    max_user_tokens: int = Field(ge=1, le=10000000)
    max_user_microusd: int = Field(ge=1, le=10000000000)
    max_node_calls: int = Field(ge=1, le=1000)
    max_wall_ms: int = Field(ge=1, le=600000)
    spent_tokens: int = Field(ge=0, le=1000000)
    spent_microusd: int = Field(ge=0, le=1000000000)
    user_spent_tokens: int = Field(ge=0, le=10000000)
    user_spent_microusd: int = Field(ge=0, le=10000000000)
    node_calls: int = Field(ge=0, le=1000)
    @model_validator(mode="after")
    def bindings(self):
        if not REF.fullmatch(self.operation_ref) or not HEX.fullmatch(self.trace_id):
            raise ValueError("bad trace binding")
        if not self.tenant_id or not self.owner_subject or len(self.tenant_id)>120 or len(self.owner_subject)>120:
            raise ValueError("missing owner")
        return self

class BudgetSource(Protocol):
    def current_budget(self, operation_ref: str) -> TrustedBudget: ...

class ReservationDraft(Strict):
    """Review-only intended CAS; not proof any storage update happened."""
    trace_id: str
    invocation_ref: str
    operation_ref: str
    expected_ledger_version: int
    reserve_tokens: int
    reserve_microusd: int
    expires_epoch: int

class BudgetReview(Strict):
    mode: Literal["OFFLINE_TELEMETRY_REVIEW_ONLY"] = "OFFLINE_TELEMETRY_REVIEW_ONLY"
    trace_id: str
    event_fingerprint: str
    ledger_version: int
    proposed_reservation: ReservationDraft
    execution_permitted: Literal[False] = False
    budget_reserved_live: Literal[False] = False
    llm_invoked: Literal[False] = False
    mcp_dispatched: Literal[False] = False
    live_authorization_verified: Literal[False] = False

class AuditEvent(Strict):
    """Allowlisted structured metadata, never prompt/output/tool arguments."""
    schema_version: Literal["camcp80.audit.v1"] = "camcp80.audit.v1"
    trace_id: str
    event_fingerprint: str
    node: Literal["route", "plan", "authorize_step", "respond", "model_invoke", "tool_review"]
    result: Literal["OK", "DENIED", "CANCELLED", "TIMED_OUT", "UNKNOWN_OUTCOME"]
    input_tokens: int = Field(ge=0, le=1000000)
    output_tokens: int = Field(ge=0, le=1000000)
    elapsed_ms: int = Field(ge=0, le=600000)
    estimated_microusd: int = Field(ge=0, le=1000000000)
    @model_validator(mode="after")
    def identifiers(self):
        if not HEX.fullmatch(self.trace_id) or not SHA.fullmatch(self.event_fingerprint):
            raise ValueError("invalid audit fingerprints")
        return self


def checked(value, typ):
    if type(value) is not typ or set(vars(value)) != set(typ.model_fields) or value.__pydantic_extra__:
        raise TelemetryDenied("Access denied")
    try:
        return typ.model_validate(value.model_dump(mode="python"))
    except Exception as exc:
        raise TelemetryDenied("Access denied") from exc


def _validate_current(b: TrustedBudget, req: MeterIntent, now_epoch: int) -> None:
    if b.operation_ref != req.operation_ref or b.trace_id != req.trace_id:
        raise TelemetryDenied("Access denied")
    if b.observed_epoch > now_epoch or now_epoch - b.observed_epoch > 5 or now_epoch >= b.deadline_epoch:
        raise TelemetryDenied("Access denied")
    if b.cancelled or b.user_revoked or not all((b.identity_verified, b.cedar_enforce,
            b.cedar_permit, b.registry_current, b.consent_current, b.dependencies_healthy,
            b.metadata_only_logs, b.provider_invocation_logging_reviewed)):
        raise TelemetryDenied("Access denied")
    if (b.spent_tokens > b.max_total_tokens or b.spent_microusd > b.max_total_microusd or
        b.user_spent_tokens > b.max_user_tokens or b.user_spent_microusd > b.max_user_microusd):
        raise TelemetryDenied("Access denied")


def review_budget(intent: MeterIntent, source: BudgetSource, *, now_epoch: int,
                  reserve_tokens: int, reserve_microusd: int) -> BudgetReview:
    """Verify bounded reservation against protected state twice; never dispatch."""
    try:
        req = checked(intent, MeterIntent)
        if (type(now_epoch) is not int or now_epoch < 1 or type(reserve_tokens) is not int or
            type(reserve_microusd) is not int or reserve_tokens < 1 or reserve_microusd < 1 or
            reserve_tokens > 65536 or reserve_microusd > 200000000):
            raise TelemetryDenied("Access denied")
        first = checked(source.current_budget(req.operation_ref), TrustedBudget)
        _validate_current(first, req, now_epoch)
        if (first.node_calls >= first.max_node_calls or
            first.spent_tokens + reserve_tokens > first.max_total_tokens or
            first.spent_microusd + reserve_microusd > first.max_total_microusd or
            first.user_spent_tokens + reserve_tokens > first.max_user_tokens or
            first.user_spent_microusd + reserve_microusd > first.max_user_microusd or
            (first.deadline_epoch - now_epoch)*1000 > 0 and
            (first.deadline_epoch - now_epoch)*1000 < first.max_wall_ms):
            # max_wall_ms means the *required* operation budget; caller must
            # obtain a shorter explicit reservation from an upstream scheduler.
            raise TelemetryDenied("Access denied")
        again = checked(source.current_budget(req.operation_ref), TrustedBudget)
        _validate_current(again, req, now_epoch)
        if first != again:
            raise TelemetryDenied("Access denied")
        fp = hashlib.sha256(json.dumps({"operation":req.operation_ref,"trace":req.trace_id,
            "invocation":req.invocation_ref,"node":req.node,"ledger":first.ledger_version,
            "budget_revision":first.budget_revision,"tokens":reserve_tokens,
            "microusd":reserve_microusd},sort_keys=True,separators=(",",":")).encode()).hexdigest()
        return BudgetReview(trace_id=req.trace_id,event_fingerprint=fp,ledger_version=first.ledger_version,
            proposed_reservation=ReservationDraft(trace_id=req.trace_id,invocation_ref=req.invocation_ref,
                operation_ref=req.operation_ref,expected_ledger_version=first.ledger_version,
                reserve_tokens=reserve_tokens,reserve_microusd=reserve_microusd,expires_epoch=first.deadline_epoch))
    except TelemetryDenied:
        raise
    except Exception as exc:
        raise TelemetryDenied("Access denied") from exc


def metadata_event(review: BudgetReview, *, node: str, result: str,
                   usage: UsageRecord) -> AuditEvent:
    """Only small, vetted scalar usage fields; no external arbitrary message/event."""
    try:
        checked(review.proposed_reservation, ReservationDraft)
        r = checked(review, BudgetReview)
        u = checked(usage, UsageRecord)
        if node not in NODES or result not in STATUS:
            raise TelemetryDenied("Access denied")
        if u.total_tokens > r.proposed_reservation.reserve_tokens or u.billed_microusd > r.proposed_reservation.reserve_microusd:
            raise TelemetryDenied("Access denied")
        return AuditEvent(trace_id=r.trace_id,event_fingerprint=r.event_fingerprint,node=node,
            result=result,input_tokens=u.input_tokens,output_tokens=u.output_tokens,
            elapsed_ms=u.elapsed_ms,estimated_microusd=u.billed_microusd)
    except TelemetryDenied:
        raise
    except Exception as exc:
        raise TelemetryDenied("Access denied") from exc


def lambda_handler(event, context):
    return {"status":"DENIED", "reason":"CAMCP80_UNDEPLOYED_TELEMETRY_CONTRACT"}


class InjectedBudgetLedger:
    """DynamoDB conditional-write *shape* for mocked DEV lab dependencies.

    Passing a real table would call UpdateItem; DO NOT wire to real AWS until
    independent IAM, identity, reservation key uniqueness, atomic user+operation
    quotas, TTL, idempotent settlement, and cancellation checks are implemented.
    This update checks only an operation item; it cannot atomically cap a
    separate user-wide budget item. Never equate this mock with production safety.
    """
    def __init__(self, table):
        self._table = table

    def simulate_reservation(self, draft: ReservationDraft):
        d = checked(draft, ReservationDraft)
        if (d.expires_epoch < 1 or d.reserve_tokens < 1 or
                d.reserve_microusd < 1 or not HEX.fullmatch(d.trace_id) or
                not REF.fullmatch(d.operation_ref) or not REF.fullmatch(d.invocation_ref)):
            raise TelemetryDenied("Access denied")
        try:
            self._table.update_item(
                Key={'operation_ref': d.operation_ref},
                UpdateExpression='SET ledger_version = ledger_version + :one, reserved_tokens = reserved_tokens + :tokens, reserved_microusd = reserved_microusd + :cost, #invocation = :claimed',
                ConditionExpression='ledger_version = :version AND #status = :active AND deadline_epoch = :expiry AND attribute_not_exists(#invocation)',
                ExpressionAttributeNames={'#status': 'status', '#invocation': 'claim_' + d.invocation_ref},
                ExpressionAttributeValues={':version': d.expected_ledger_version, ':one': 1,
                    ':tokens': d.reserve_tokens, ':cost': d.reserve_microusd,
                    ':active': 'ACTIVE', ':expiry': d.expires_epoch, ':claimed': 'RESERVED'},
            )
        except Exception as exc:
            raise TelemetryDenied('Access denied') from exc
        # No live proof of durable reservation or current privileged access.
        return {'mode': 'MOCK_LEDGER_CALL_ONLY', 'live_reservation_verified': False,
                'provider_called': False, 'cost_enforced_live': False}
