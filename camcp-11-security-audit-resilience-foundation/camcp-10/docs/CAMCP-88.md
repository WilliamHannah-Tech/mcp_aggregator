# CAMCP-88 — Correlated Multi-Agent Telemetry and Cost Controls

**Jira:** CAMCP-88 · **Epic:** CAMCP-10 CrewAI Specialist Agents · **Delivery:** offline, in-process simulation only  
**Prerequisites:** CAMCP-83 delegated authorization; CAMCP-84 source evidence; CAMCP-85 security review; CAMCP-86 compliance relevance; CAMCP-87 three-specialist orchestration.

## What is built and what is not

- `src/crew_metering.py` provides Pydantic v2 strict `MeteringPolicy`, `BudgetRequest`, `ProviderUsage`, `BudgetReceipt`, `AuditRecord` and `InMemoryCrewLedger`.
- The ledger uses a **threading.RLock** to make reserve/settle/unknown/cancel transitions atomic **within the same process**. It is deliberately a *test double*, not an AWS DynamoDB/Step Functions/Redis durable quota implementation. Parallel workers and containers do not share its state.
- A bounded request contains `operation_ref`, `run_ref`, 64-char SHA-256 trace fingerprint, one of three specialist roles, task/invocation references, and proposed token/micro-USD reservation. No user roles, external credentials, prompts, endpoints, or policy grants are accepted from the caller.
- The protected policy defines exact principal/tenant, current Cedar and broker/consent conditions, no-write scope, deadline, role allocations, global and per-user envelopes. The model cannot raise these caps. **The typed protected policy's flags are fixtures, not authenticated JWT/Cedar evidence**.
- A successful reservation returns `OFFLINE_ATOMIC_MEMORY_SIMULATION` and `durable_claim=false`, `external_provider_called=false`, `live_authorization_verified=false`, `production_certified=false`. No token, MCP, model, GitHub or cloud service is called.
- Identical invocation retries are idempotent. An altered retry is denied. A provider result must fit within its prior reservation. Unknown outcomes retain the full hold. Cancelling rejects new reservations and **does not release uncertain holds**. Existing successful calls may still be reconciled after cancellation.
- Reconciliation intentionally keeps conservative full-size holds instead of recrediting unused token/cost allowance. This can underutilize budget, but prevents accidental overspend within this simulation.
- Audit events are strict *allowlisted metadata*: trace fingerprint, event fingerprint, specialist role, action, tokens, micro-USD and ledger version. Raw prompts, completion text, source contents, user identities and credentials are not present. Treat unhashed task IDs and trace correlations as sensitive in production logs.
- This version's **user limit is local to ONE ledger instance**, which corresponds to one sample run, *not* a real cross-run employee quota. A production service needs a transactional counter keyed by verified tenant and subject across all concurrent runs and workers.

## Stage integration design

```text
Verified employee+tenant, delegated Cedar ENFORCE and user-bound OAuth broker
       |
       v
Agent II protected run policy (CAMCP-87) and roles/revision
       |
       v
Protected persistent ledger: atomic per-user + per-run + per-agent reserve
       |
       +--> repository specialist ------+
       +--> security specialist --------+--> opaque correlated audit + reconciliation
       +--> compliance specialist ------+
       |
       v
Provider metering adapter, exact per-call usage and current model price book
       |
       v
Durable usage settlement, alert / quarantine uncertain outcomes, bounded retries
```

**Current code is only the in-memory simulation of the ledger transitions.** It is not connected into `review_offline_crew`, the LangGraph topology, CrewAI, or live provider/MCP APIs. No physical provider cost is incurred by these tests.

## Seven teaching gates

### Gate 01 — Establish identities, policy and trust boundaries

Read CAMCP-83 to CAMCP-87 and establish the exact operation/run/trace/task/agent chain. Describe why trace IDs are **correlation identifiers, not authentication**. Confirm protected principal, tenant, policy revision, delegated roles, current consent, broker, Cedar ENFORCE and read-only GitHub `/readonly`. Fail closed if any current authority cannot be verified. Keep CAMCP-61 write prohibitions.

**Evidence:** trust-boundary diagram, screenshot of `MeteringPolicy` validation and one rejected `api_key` field.

### Gate 02 — Define token and spend envelopes

Set role token/cost caps, per-agent calls, run total, verified per-user quotas, a deadline and current policy revision. Define micro-USD (`1 USD = 1,000,000 micro-USD`) and the currency used for billing estimates. Ensure sum of specialist allocations does not exceed the run's total. Every model call needs a **pre-inference reservation**; provider usage received afterward is not a substitute for early control.

**Evidence:** budget table and validation of excessive allocation denial.

### Gate 03 — Simulate atomic reservations and contention

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp88_metering -v
python -m unittest discover -s tests -q
```

Test 48 parallel retries sharing one invocation ID; only **one** quota claim is committed. Test 40 independent invocations under `max_calls=3`; exactly 3 succeed. Test simultaneous repository/security/compliance claims against a shared user total. This is thread-safe **within one Python interpreter only**. Explain why separate Lambda processes would defeat this implementation and why true DynamoDB conditional updates/transactions must atomically update user, run, agent and invocation claims.

**Evidence:** test output and prospective DynamoDB key/transaction design.

### Gate 04 — Settle usage and handle unknown outcomes

Provider usage is a **trusted-adapter input shape**, not LLM text. Check `input_tokens + output_tokens == total_tokens`; reject actual tokens or billed amount above reserved amount. An identical settlement retry is idempotent; a different usage result for the same invocation is denied. A timed-out or ambiguous provider response is `UNKNOWN_OUTCOME` and continues holding the full quota until independently reconciled. A cancellation may prevent new starts but cannot assume a remote model call was cancelled or was free.

**Evidence:** successful settlement, denied overage, unknown-response hold, cancellation without refund.

### Gate 05 — Protect audit and telemetry data

Demonstrate `AuditRecord`, which permits only fixed scalar fields and fingerprint references. Attempt to insert `prompt`, `response`, `api_key`, `access_token`, original employee identifier, or raw tool arguments; strict validation must reject these. Ensure cloud/provider-native invocation logging and collector/debug logging are independently reviewed: our allowlisted audit data cannot sanitize logs outside this module.

**Evidence:** redacted audit JSON, forbidden-field test, log transport and retention design.

### Gate 06 — Run the offline adversarial suite; prepare live tests

```bash
python -m scripts.camcp88_demo --out evidence/camcp88-offline.json
python -m compileall -q src scripts tests
```

The 19 synthetic demo scenarios check replay, quota contention, budget overages, unknown outcomes, cancellation, Cedar, revocation, consent, trace substitution and refusal of write tools. None are live DEV/STAGING acceptance.

**DEV/STAGING acceptance list — ALL NOT_RUN:**

| ID | Live validation requirement | Status |
|---|---|---|
| M01 | Verified employee JWT/tenant bound to current Cedar ENFORCE permit | NOT_RUN |
| M02 | Token/credential broker proves user-bound GitHub read-only scope | NOT_RUN |
| M03 | Real LangGraph run/agent/task IDs share a sanitized trace | NOT_RUN |
| M04 | Three CrewAI specialists run with independent scoped limits | NOT_RUN |
| M05 | Atomic cross-Lambda invocation idempotency/nonce claim | NOT_RUN |
| M06 | Concurrent user-wide quota spanning distinct operations | NOT_RUN |
| M07 | Atomic reservation of run, user, agent and invocation budgets | NOT_RUN |
| M08 | Provider token usage/streaming metering verified against actual billing | NOT_RUN |
| M09 | Signed/versioned provider price book and region/currency rates | NOT_RUN |
| M10 | Provider outage/timeout quarantines unknown spend without refund | NOT_RUN |
| M11 | Cancellation propagates to live graph/agent/provider and blocks new starts | NOT_RUN |
| M12 | Late response after cancellation reconciles or quarantines safely | NOT_RUN |
| M13 | SQS/Step Functions replay and partial failures preserve budget safety | NOT_RUN |
| M14 | Cedar revocation during queued/active run stops the next action | NOT_RUN |
| M15 | Cross-agent token/cost escalation and unexpected tool calls rejected | NOT_RUN |
| M16 | Audit exporters and native model invocation logging never leak secrets | NOT_RUN |
| M17 | Concurrency, retries and region failover respect total USD ceilings | NOT_RUN |
| M18 | Independent security, IAM, FinOps and operator signoff on real evidence | NOT_RUN |

To complete live M01–M18, retain original logs, provider bills, billing-window context, transaction IDs, genuine IAM decisions, masked audit captures, rollback results and reviewer signatures. Neither test fixtures nor manually entered PASS values establish a production security attestation.

### Gate 07 — Individual oral defense (100 points)

| Category | Points |
|---|---:|
| Original principal/tenant trust and Cedar ENFORCE | 15 |
| Exact run/agent/task trace and identity correlation | 10 |
| Token reservation versus post-call settlement | 15 |
| Durable cross-run, cross-worker transactional ledger design | 20 |
| Idempotency, unknown outcomes, retries and cancellation | 15 |
| Safe logs, provider billing and secret retention | 10 |
| Live failure scenarios, rollback and security review | 10 |
| Individual demonstration of forged field denial | 5 |
| **Total** | **100** |

**Automatic security defense failure:** candidate grants a provider/agent more permissions than principal, bypasses Cedar, uses plaintext broad credentials, allows unauthorized write tools, refunds unknown spend, reuses an invocation key with altered claims, or claims simulated tests are verified live cloud acceptance.

## Production implementation checklist

1. Provide a trusted, user-bound policy source; authenticate JWT signatures, issuer, audience, expiry, subject and tenant; enforce Cedar ENFORCE before each outbound API call.
2. Add DynamoDB `TransactWriteItems` or an equivalent transactional ledger with **idempotent invocation keys**, conditional user/run/agent quota updates and request-hash binding. Track `RESERVED`, `SETTLED`, `UNKNOWN`, `CANCELLED`; do not refund unknown operations without evidence.
3. Use real provider usage metadata, current signed price model/region/currency version, validated budgets for input/output tokens and streaming usage. Handle model/provider price differences and provider-side bill lag.
4. Enforce hard timeouts in the deployed worker, graph recursion caps, CrewAI task iteration caps, and cancellation on provider/tool boundary; stop accepted work before escalation.
5. Send allowlisted audit events to protected collector/logging storage with encryption, access control, retention, scrubbing and authenticated ingestion; disable unrestricted provider invocation content logging or document exceptional controls.
6. Test distinct simultaneous Lambda workers and users rather than in-process threads. Verify no cross-tenant leakage and budget safety during throttling, queue redrive, regional outage and rollback.
7. Run real M01–M18 and obtain independent security/FinOps approval. Until then, CAMCP-88 remains implementation-only.

## Source references

- Earlier lessons: `docs/CAMCP-83.md`, `docs/CAMCP-87.md`, `src/crew_orchestrator.py`.
- AWS DynamoDB transactions: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
- AWS DynamoDB optimistic locking: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/DynamoDBMapper.OptimisticLocking.html
- LangChain model usage metadata: https://docs.langchain.com/oss/python/langchain/messages#usage-metadata
