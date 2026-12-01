# CAMCP-39 — Enforce Policy Effects and Verified Obligations

**Status:** local reference implementation and synthetic acceptance only. **Not deployed to a trusted model executor.**

## Learning objective
A valid Entra user, successful classification, and `RESTRICT` decision never independently authorize a tool or model call. Only the protected execution service can check required obligations and perform the operation. Agent claims such as `"audit_done": true` or `"approval": true` must never be accepted as proof.

## Policy effect contract

| Decision effect | Immediate action |
|---|---|
| `DENY` | Block; never ask verifiers |
| `INDETERMINATE` | Block; never ask verifiers |
| `RESTRICT` | Check every required obligation before potential execution |
| `ALLOW` | Also check declared obligations: in our engine, audit/redaction are still mandatory |

`authorize_execution()` in `src/agent_ii/obligations.py` is **reference verification logic**, not a deployed pre-execution hook. It returns only a local `EnforcementResult`; no model calls, credential provisioning, network ACL changes, approval storage, sanitization or CloudWatch writes occur here.

## Obligation meanings and trusted adapters

| Obligation | What a real protected verifier must prove |
|---|---|
| `AUDIT_DECISION` | Write a durable, sanitized decision record and receive a storage acknowledgement before invocation; do not log prompt/token/PII |
| `REDACT_SECRETS` | Apply secret filtering to the actual payload to be sent; bind evidence to the transformed payload digest, use the transformed payload only |
| `REQUIRE_APPROVAL` | Retrieve a valid, unrevoked human approval for this *exact* subject, operation, data, provider and policy version; no self-approval |
| `ONPREM_ONLY` | Route credentials, DNS/network path and runtime policy physically prevent off-prem inference, not merely preference metadata |
| `PROHIBIT_EXTERNAL_EGRESS` | Executor egress/identity controls forbid external network paths including tool proxies, queues and fallback services |
| `COMPANY_INFERENCE_ONLY` | Credential/provider allowlist excludes third-party external FMs; confirm selected provider and its data-processing contract |

The table defines **requirements for future concrete adapters**, not claims that this package implements these enforcement mechanisms. Cryptographic, AWS-native or policy-signed verifiers may be necessary to prevent fake evidence if an attacker controls the executor process.

## Trust-bound execution flow

1. Verify Entra access JWT, approved client, fresh Graph role and strongly consistent emergency-revocation state (CAMCP-24/25/29/30).
2. Resolve authoritative classification and lineage from a protected registry (CAMCP-36).
3. Load authenticated, revision-checked organization/tenant policies and trusted provider health; recompute the intersection/routing immediately before invocation (CAMCP-37/38).
4. Construct `ExecutionContext` inside the trusted IAM-isolated executor, including request ID, policy version, tenant, selected route, exact operation digest, organization snapshot digest, classification lineage digest and tool name. **Do not accept this object from MCP/LLM JSON.**
5. Invoke `authorize_execution()` with the protected `ProtectedObligationVerifier` adapter. Its `verify()` method must actually check or perform the corresponding action in an independent service and return bound, time-limited `VerifiedEvidence` metadata.
6. Deny on verifier failure, missing evidence, duplicate evidence reference, stale proof, route/operation/request/policy mismatch, unknown obligation or inconsistent decision.
7. Only an authorized executor may perform the operation, with no time-of-check/time-of-use gap: freeze exact transformed bytes, approved provider, credentials and egress path. Enforce the maximum retry count; reauthorize on retries and queued operations.
8. Emit sanitized audit metadata and reviewer evidence; never emit bearer tokens, prompts, PII or authorization headers.

**Replay warning:** A matching `request_id` and `operation_digest` alone do not prevent replay. The deployment must use one-time authorization/operation state, idempotency and protected durable revalidation before every invocation. Evidence references are **not execution tokens**.

**Legacy migration warning:** `src/agent_ii/engine.py:enforce()` remains for previous educational tests and accepts `fulfilled_obligations` provided by the caller. **It must not be used in any production executor or network-facing Lambda.** CAMCP-40 must retire or quarantine that helper and enforce the protected adapter boundary exclusively. `ProtectedObligationVerifier` is a Python protocol, so it is NOT cryptographic or process-level source authentication.

## Seven-gate student implementation lab

### Gate 01 — Baseline and contracts

```bash
python -m unittest discover -s tests -v
python -m scripts.camcp39_obligation_demo --out evidence/camcp39-offline.json
```

Screenshot or capture test summary and report. Do **not** label them as live AWS execution.

### Gate 02 — Effects

Demonstrate `DENY` and `INDETERMINATE` do not query any verifier. For `ALLOW`, show mandatory audit verification still occurs. For `RESTRICT`, all declared obligations must be satisfied.

### Gate 03 — Evidence binding

Test wrong request, operation digest, policy version, route, and stale/expired proof. Explain why each fails, even if the nominal `REQUIRE_APPROVAL` is present.

### Gate 04 — External dependency failures

Simulate approval-service outage, audit storage timeout, network control unavailable, masking failure and invalid evidence type. All must block execution.

### Gate 05 — Classification invariant

Try E9 to external FM, E8 to company cloud, E7 to external FM, and a fallback after on-prem failure. Validate that the existing route planner never expands classification-approved routes. Demonstrate why `ONPREM_ONLY` and `PROHIBIT_EXTERNAL_EGRESS` must also be enforced at network and credential layers.

### Gate 06 — Live environment preparation (pending)

Build dedicated IAM roles and protected adapters, audit bucket/table durability, reviewer approvals, secret-masking pipeline, explicit provider inventory and actual egress verification. Confirm rejection of direct Lambda invoke and queue replay. Do not enable execution until supervised review.

### Gate 07 — Architecture defense and evidence

Explain policy/evidence expiry, TOCTOU, request-bound operation digests, independent verification, rollback, high-risk obligations, and how to monitor a failed service. Collect redacted CloudWatch or storage evidence only after approved AWS deployment. Independent reviewer must sign off.

## Offline demonstration

```bash
python -m scripts.camcp39_obligation_demo --out evidence/camcp39-offline.json
```

The first scenario yields `ELIGIBLE_IN_SYNTHETIC_TEST_ONLY`, while a synthetic approval outage and `DENY`/`INDETERMINATE`/missing-audit cases yield `DENY`. The evidence file states `live_enforcement_verified=false`, `live_audit_storage_verified=false`, `network_egress_verified=false`, and `approval_service_verified=false`.

## Handoffs

- **CAMCP-40:** actual protected Gateway Lambda and SQS/Step Functions executor adapters, IAM and current-revocation checks before every model/tool invocation, atomic operation and reauthorization on retries.
- **CAMCP-41:** compile compatible Cedar gateway rules; Cedar is only part of defense in depth, not a substitute for data/inference egress obligations.
- **CAMCP-42:** central policy publication authenticity, immutable audit ledger, evidence retention and practical live security acceptance.

## Definition of done

Local code, tests and documentation are source complete. The Jira story must remain **To Do** until protected adapters, actual AWS/Entra deployment, approved policy publications, masking, audit durability, live egress denial, revocation/fallback behavior, and independent security signoff are demonstrated. No proof from this offline lab alone authorizes model execution.
