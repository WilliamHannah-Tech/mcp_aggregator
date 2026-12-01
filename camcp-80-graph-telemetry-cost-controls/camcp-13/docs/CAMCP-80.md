# CAMCP-80 — LangGraph Telemetry, Token Budgets and Cost Controls

**Jira:** CAMCP-80 | **Stage:** CAMCP-9, story 6/8 | **Mode:** OFFLINE SOURCE CONTRACT ONLY | **Live status:** NOT_RUN

## Mission

Introduce **metadata-only per-node tracing**, **pre-inference token-and-cost reservation**, **post-inference usage accounting**, **user/operation quotas**, **cancellation/timeout review**, and **fail-closed audit emission**. None of these typed contracts authenticates a live identity, invokes LangChain or enforces a provider bill. The CAMCP-79 MCP read-only and CAMCP-61 Cedar write forbids remain active.

### Architecture and trust boundaries

```text
User request (operation_ref, trace_id, invocation_ref, node)
    |  NO raw prompt, credentials, role, model, price, permissions
    v
Protected service-owned state: Entra + Cedar ENFORCE + consent + tenant
    | current, nonrevoked budget record (source contract)
    v
CAMCP-80 review_budget(): stable two-read budget review
    | (OFFLINE, non-executable ReservationDraft)
    v
Production-only durable, operation+user atomic reservation (NOT built)
    | separately approved model/graph executor (NOT built)
    v
LangChain provider usage_metadata; authenticated provider billing (NOT built)
    | elapsed time, input/output/total tokens, billed micro-USD
    v
Idempotent settlement and failure/unknown-outcome reconciliation (NOT built)
    v
Allowlisted AuditEvent: trace hash, node, state, token counts, time and spend
    | NEVER raw prompt, response, tool args, OAuth/JWT or employee name
```

LangChain's `UsageMetadata` offers `input_tokens`, `output_tokens`, and `total_tokens`, with optional token details; it does **not**, by itself, establish authenticated billing, exact pre-invocation spend, or a provider-enforced hard limit. https://reference.langchain.com/python/langchain-core/messages/ai/UsageMetadata

**Important Bedrock logging warning:** `bedrock-runtime` model invocation logging, when enabled, can store full model inputs and outputs in CloudWatch Logs/S3. Metadata-only application audit does not disable independent provider logs. Explicitly review logging destination, retention, permissions, KMS and Region. https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html

### Exact source files

- `src/orchestration/telemetry_budget.py` — `MeterIntent`, `TrustedBudget`, `ReservationDraft`, `BudgetReview`, `UsageRecord`, `AuditEvent`, `review_budget()`, `metadata_event()`, `InjectedBudgetLedger` (mock only).
- `tests/test_camcp80_telemetry.py` — 51 tests for strict validation, denial paths, budgets, stale snapshots, opaque traces and safe audit.
- `scripts/camcp80_telemetry_demo.py` — 16 synthetic scenarios, `evidence/camcp80-offline.json`.

## Gate 01 — Scope and strict identifiers

1. Confirm student uses **DEV** fixture data and the previous CAMCP-79 baseline.
2. Read `MeterIntent`; it accepts only `operation_ref`, a 32-digit lowercase hexadecimal trace ID, an opaque `invocation_ref`, and a fixed node enum.
3. Attempt to add `api_key`, `role`, `max_total_tokens`, prompt and completion fields. All must be rejected.
4. Explain why tracing identifiers must be generated or independently bound by the protected server in the real system; client-provided hex format alone is NOT cryptographically strong or authenticated.

**Evidence:** screenshots of clean and denied schema tests. **Gate:** no content or caller policy privilege can enter public intent.

## Gate 02 — Budget policy, current authorization and cancellation

Review `TrustedBudget`. The protected adapter (NOT implemented) must independently prove: the current user/tenant; Cedar `ENFORCE` and permit; registry/consent validity; no revocation/cancellation; provider logging policy reviewed; healthy dependencies and budget record freshness (maximum 5 seconds).

- Deadline: reject expired execution; `max_wall_ms` expresses the time still needed to attempt the step, but only a supervisor can interrupt blocked calls.
- Limits: operation tokens and micro-USD, user tokens and micro-USD, graph node-call quota.
- Limits are **inclusive**: reservations may equal the limit but never exceed it.
- Source is reread before emitting a review receipt. These reads reduce but do not eliminate a race.

**Lab:** vary each current flag and quota in the fixtures; explain denial.

## Gate 03 — Reserve BEFORE inference

`review_budget()` calculates bounded proposed token and micro-USD reservation and an operation/trace/invocation/ledger-version fingerprint. It returns `OFFLINE_TELEMETRY_REVIEW_ONLY`, `execution_permitted=false` and `budget_reserved_live=false`.

`InjectedBudgetLedger` illustrates conditional DynamoDB `UpdateItem` on version/status/expiry and a per-invocation claim attribute. It uses an externally injected table and has only a mock test. **Do not connect it to AWS or claim it prevents overspend.** A production ledger needs: server-unique invocation claims; atomic per-user quotas shared across all operations; conditional cumulative totals; current policy before and after claim; attempt leases and fencing tokens; idempotent settlement; expiry/revocation checks at dispatch.

**Race exercise:** two model requests each fit a remaining per-user budget individually but jointly exceed it. Why can't a simple per-operation conditional update protect user-wide totals? Propose a single-item user reservation bottleneck, a transactional account ledger, or appropriately serialized/quota-partitioned admission.

## Gate 04 — Usage reconciliation and unknown outcomes

`UsageRecord` requires nonnegative integer input/output counts and exactly matching total. `metadata_event()` refuses observations exceeding the proposed reservation. **It does not record a real settlement.** In production:

1. Reconcile successful call with trusted provider usage and verified tariff version; account for cached input/reasoning tokens as supported.
2. Debit actual usage, release reserved remainder only after successful idempotent settlement.
3. If the request times out or usage is missing, mark UNKNOWN_OUTCOME, preserve reservation and reconcile bill/provider evidence; do not automatically grant refund or retry.
4. Track fallback invocations separately with their own budgets and idempotency keys.
5. Enforce rolling per-user and tenant budgets using durable state; reset windows must be protected from clock manipulation.

**Gate:** tokens arriving in a model-generated message are untrusted accounting input until verified by the protected provider adapter.

## Gate 05 — Confidentiality and observability

`AuditEvent` is an allowlist: schema version, opaque trace and fingerprint, node, result enum, input/output token counts, duration and estimated micro-USD. No raw prompts, model output, employee identity, GitHub path, chat content, request arguments or OAuth secrets. Test schema rejection of injected free-text fields.

The actual runtime must also restrict `print`, exception logging, LangSmith/OpenTelemetry exporter payloads, LangGraph checkpoint contents, model invocation logging and traces to approved data classification/retention. Avoid relying on regex-only redaction; use **default exclusion and allowlisted fields**. Protect hashes against correlation attacks where applicable.

**Gate:** demonstrate positive audit record and failed attempt to add `prompt`, `completion`, `access_token` and `tool_arguments`.

## Gate 06 — Operational acceptance (DEV/STAGING)

All tests **NOT_RUN**. Do not mark PASS without independent, time-stamped AWS/GCP, LangChain and policy-engine evidence. Suggested operator-led acceptance matrix:

| ID | Required live proof | Status |
|---|---|---|
| B01 | Real approved trace and current identity binding | NOT_RUN |
| B02 | Cedar `LOG_ONLY` rejected at dispatcher | NOT_RUN |
| B03 | Revocation during graph run denies next node | NOT_RUN |
| B04 | Same-invocation replay reserve denied | NOT_RUN |
| B05 | Concurrent cross-operation per-user quotas preserved | NOT_RUN |
| B06 | Concurrent operation quota update conflict denied | NOT_RUN |
| B07 | Hard timeout interrupts blocked provider work | NOT_RUN |
| B08 | Cancellation stops further model/tool dispatch | NOT_RUN |
| B09 | Actual model returns trusted usage metadata | NOT_RUN |
| B10 | Provider price and billed charges reconciled | NOT_RUN |
| B11 | Unknown response retains reservation safely | NOT_RUN |
| B12 | Fallback spends its own approved budget | NOT_RUN |
| B13 | LangSmith/OpenTelemetry excludes prompt/response | NOT_RUN |
| B14 | Bedrock CloudWatch/S3 invocation logging reviewed | NOT_RUN |
| B15 | Region/KMS/access/retention audit verified | NOT_RUN |
| B16 | Quota source outage fails closed | NOT_RUN |
| B17 | Per-user rate-limit/throttle measured under load | NOT_RUN |
| B18 | Operator rollback and independent security signoff | NOT_RUN |

## Gate 07 — Student architecture defense

Award **100 points**: source trust 15, operation+user ledgers 20, pre-inference reservation 15, provider usage reconciliation 15, cancellation/timeouts 10, secure tracing/logging 15, chaos/incident response 10. Critical security failures automatically fail: model chooses budget; logs leak credentials/prompts; a time-out triggers automatic free retry; per-user budget is assumed safe from a per-operation CAS; or mock approval is represented as deployed enforcement.

**Oral defense:** A model request times out after an unknown number of tokens. A duplicate SQS event launches a second invocation, and a second graph for the same user is already spending its quota. Explain exact admission state transitions, fail-closed behavior, metering settlement, what evidence to use, and why neither a graph recursion limit nor a token counter alone is sufficient.

## Run

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp80_telemetry -v
python -m unittest discover -s tests -q
python -m scripts.camcp80_telemetry_demo --out evidence/camcp80-offline.json
```

### Rollback and future work

No cloud deploy performed here; rollback is removal of an undeployed source adapter or deactivation of an eventual DEV trial. Before live integration, add IAM-locked budget ledgers, transactional user reservations, verified pricing and provider-billing reconciliation, a cancellation supervisor, safe telemetry exporters and independent signoff. Read-only GitHub scope and CAMCP-61 write prohibitions remain in force.
