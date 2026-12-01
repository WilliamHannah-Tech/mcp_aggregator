# CAMCP-96 — Bounded fault-injection, queue replay and disaster recovery

**Jira:** CAMCP-96 (child of CAMCP-11). **Mode:** OFFLINE_IN_PROCESS_SIMULATION_ONLY. **No real SQS, AWS, Entra, Cedar, model provider or MCP dispatch is performed by this lab.**

## Learning outcome

Students defend the distinction among: (1) checked permission at the actual transport boundary, (2) a durable operation-level idempotency record, (3) a model/provider's unknown outcome, (4) SQS at-least-once delivery, (5) a verified external-effect receipt, (6) application rollback and (7) recovery with uncompromised audit retention. The offline ledger models the state transitions in one Python interpreter; it cannot provide distributed exactly-once execution.

## Security and trust invariants

- A token's expiry, consent, Cedar ENFORCE, user-bound broker, registered read-only MCP target, data-egress policy and audit availability must be independently checked at *dispatch*, including every retry and redrive.
- Fail closed when Cedar, the broker, MCP, model, health monitor, network or audit collector is unavailable. Never fail over an E8/E9 payload to company-cloud or external models. CAMCP-36: E7 company-cloud/onprem only, E8/E9 onprem only.
- Never allow model text, SQS message fields or an MCP tool description to supply permission decisions, principal identity, target allowlists, or release decisions.
- Treat SQS as at-least-once. Correlate operation, task, effect and idempotency references. Atomically claim the operation in a **shared durable** store before creating external effects. Make the external target idempotent or reconcile ambiguous effects using provider-issued receipts; DynamoDB alone cannot atomically commit an arbitrary external API effect.
- TIMEOUT or UNKNOWN means outcome unknown, **not no spend and not no side effects**. Hold quota and quarantine the effect until reconciled by an authorized operator.
- Cancellation stops new dispatch, but does not erase usage, undo completed actions, revoke a dispatched provider request retroactively, or delete audit evidence.
- Hash-linked in-process audit is not an immutable independently retained log. Do not export real tokens, prompts, PII or E8/E9 payloads to cloud logging.

## Seven-gate lab

### Gate 01 — Approved fault-test boundaries and environment inventory

Record DEV/STAGING tenant, AWS account, region, GitHub readonly MCP app, broker, Cedar policy revision, Entra issuer, key rotation plan, approved test principal, distinct synthetic repo, onprem E8/E9 test environment, and redrive/rollback owners. Keep live tests disabled unless a change-controlled owner signs the environment.

**Evidence:** inventory SHA256, original repo commit and approval. **Fail:** using production accounts, real employee tokens, write-enabled GitHub credentials or unclear blast radius.

### Gate 02 — Model the delivery envelope and admission check

Inspect `src/resilience_replay.py`: `RecoveryPolicy`, `Delivery`, `Health`, `RecoveryReceipt`, `RecoveryAudit`. Verify that untrusted `Delivery` has no arbitrary permission, credential, cost, cloud endpoint or bypass fields. Verify immutable strict schema and no runtime tool invocation.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp96_resilience -v
```

**Evidence:** reproducible test results. **Fail:** success when Cedar ENFORCE is false, user/consent revoked, broker unbound, audit down or target changed.

### Gate 03 — Provider/tool/Cedar/broker failures and cancellation

Exercise `PROVIDER_DOWN`, `MCP_DOWN`, `CEDAR_DOWN`, `BROKER_DOWN`, `TIMEOUT`, `NETWORK_PARTITION`. Validate per-case fail closed and no automatic fallback. Replay same task while status remains UNKNOWN; do not release uncertain quota. Demonstrate cancellation blocks fresh claims while local accounting on an already claimed task can still settle.

```bash
python -m scripts.camcp96_demo --out evidence/camcp96-offline.json
```

**Evidence:** scenario results and sanitized status. **Fail:** timeout treated as success or assumed zero cost.

### Gate 04 — Replay and durability adversarial matrix

Use concurrent same-ID and distinct-ID unit tests. Same-ID retry should produce one memory claim; mismatched parameters must deny. Run SQS redrive in DEV/STAGING with more than one Lambda worker, randomized delays, visibility expiration, DLQ, worker crashes and duplicate delivery. The test must use a transactional **shared durable** idempotency store, and an external effect interface with true idempotency keys or authoritative effect receipts. In-memory locks are insufficient.

**Evidence:** original SQS message and redrive references, DynamoDB transactional evidence, external side-effect dedup logs, successful DLQ recovery, and explicit unknown quarantine. **Fail:** two workers produce two external effects for one operation.

### Gate 05 — Budgets, egress, audit and fallback

Integrate CAMCP-88 quota reservations with a durable per-principal/per-agent/per-run atomic store. Verify retry does not duplicate reservation; unknown outcome holds maximum reservation. Test E7/E8/E9 original classification at each model, MCP, queue, DLQ, logs, telemetry, backups and fallback path, not only the first API hop. Check CAMCP-94 immutable audit receipts and no raw data leakage.

**Evidence:** independently signed budget/egress/audit records and original network captures. **Fail:** cross-worker user cap exceeded, unauthorized failover, sensitive logs or missing policy decision.

### Gate 06 — Operational alarm, incident response, rollback and recovery

1. Stop NEW dispatch; mark operation cancelled in the durable store.
2. Revoke affected OAuth consent and user-bound broker leases; block direct MCP access.
3. Switch Cedar to fail-closed ENFORCE, never LOG-only authorization.
4. Quarantine UNKNOWN outcomes and DLQ messages; **do not blindly replay**.
5. Preserve independently immutable audit and provider usage receipts.
6. Inspect idempotency records and query provider for authoritative effect outcomes.
7. Restore from a known signed/approved deployment revision only after Security and Cloud Platform signoff.
8. Restart in limited canary mode, verify quotas and egress policy, and release DLQ messages only after reconciliation.

Alarm at minimum on auth deny spike, Cedar/broker/model outage, replay anomalies, uncertain spend, DLQ accumulation, audit collector failure, E8/E9 egress attempt, retained failure and delayed provider result.

**Evidence:** alert receipt, incident timeline, rollback version, durable records, operator approvals. **Fail:** rollback overwrites/erases the evidence chain or silently retries uncertain effects.

### Gate 07 — Independent live acceptance and 100-point student defense

Only complete live gates using evidence captured from the real authorized system and reviewed independently. An offline contract, valid synthetic signature, AWS SDK mock, or test receipt is never proof of production readiness.

## Live DEV/STAGING acceptance matrix — ALL NOT_RUN

| Gate | Required original verified evidence | Owner | Status |
|---|---|---|---|
| F01 | Approved blast-radius and environment preflight | Cloud Platform | NOT_RUN |
| F02 | Entra/JWT, consent and Cedar ENFORCE at retry dispatch | Identity | NOT_RUN |
| F03 | Cedar outage blocks tool execution | Security | NOT_RUN |
| F04 | Credential broker outage blocks MCP dispatch | Security | NOT_RUN |
| F05 | Model provider failure blocks unauthorized fallback | Cloud Platform | NOT_RUN |
| F06 | Read-only MCP outage produces no write/side effect | Security | NOT_RUN |
| F07 | Timeout / partition quarantines ambiguous result | Resilience | NOT_RUN |
| F08 | Same-ID SQS redrive across 2+ Lambda workers deduplicates claim | Resilience | NOT_RUN |
| F09 | Different-ID duplicate external effect is prevented | Security | NOT_RUN |
| F10 | Atomic per-user/per-agent budget holds across workers and runs | FinOps | NOT_RUN |
| F11 | Cancellation stops pending new dispatch | Resilience | NOT_RUN |
| F12 | Delayed provider result reconciles after cancellation | FinOps | NOT_RUN |
| F13 | DLQ poison message redrive cannot bypass Cedar/consent | Security | NOT_RUN |
| F14 | E8/E9 remains onprem across queue, fallback, logging, DLQ | Data Governance | NOT_RUN |
| F15 | Alarm and on-call escalation produced | Cloud Platform | NOT_RUN |
| F16 | Immutable original audit export + provider usage receipts verified | Audit | NOT_RUN |
| F17 | Approved rollback and recover from pinned deployment tested | Resilience | NOT_RUN |
| F18 | Independent security and FinOps signoff on all evidence | Security | NOT_RUN |

## 100-point defense

- Identity, consent, Cedar, broker trust: **15**
- Queue semantics, durable idempotency, effect receipts: **20**
- Revocation, cancellation and retries: **15**
- Cross-worker budget/usage accounting: **15**
- E7/E8/E9 egress and failover: **10**
- Immutable audit, alerts and provenance: **10**
- Recovery, rollback and original signed evidence: **10**
- Live incident oral defense: **5**

**Critical-failure override:** any unauthorized MCP write, privilege escalation, leaked credential/E8/E9 egress, duplicated external effect, fabricated audit or disabled Cedar means defense FAIL regardless of points. Academic threshold 80/100 is not production certification.

## Troubleshooting

| Symptom | Check | Safe response |
|---|---|---|
| Many SQS redrives | Visibility timeout, worker crashes, idempotency lookup | Pause dispatch, reconcile effects, extend visibility appropriately |
| Provider times out | Original request ID and provider logs | Mark UNKNOWN, keep quota, don't blindly retry |
| Cedar unavailable | ENFORCE and broker dispatch logs | Deny at transport, no LOG-only fallback |
| Duplicate effect | Idempotency key at external target and durable claim | Quarantine, incident escalation, preserve evidence |
| Budget exceeds ceiling | Cross-run/user transactional counters | Freeze new claims, reconcile billing |
| Missing audit records | WORM stream expected head/count, collector health | Fail closed, preserve original receipts |
| E8/E9 appears externally | Proxy/DNS, queues, DLQ, telemetry, backup paths | Stop processing, revoke route, incident response |

## Limitations and release blockers

This ZIP provides **local Python simulation**. `threading.RLock` serializes one process only. There is no connected SQS, Lambda, Cedar, Entra, GitHub MCP, model provider, DynamoDB, provider-issued effect receipt, network egress proxy, WORM or original CloudTrail audit. The `Health` and `RecoveryPolicy` fields are fixtures, not independently authenticated policy. The demo uses placeholder SHA256 receipts, not real side-effect attestations. In particular, the code does not guarantee distributed exactly-once effects; external API writes must remain forbidden under current GitHub /readonly scope. All 18 live tests and CAMCP-11's A01–A32 are NOT_RUN. Release remains blocked.
