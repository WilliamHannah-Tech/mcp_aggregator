# CAMCP-68 — Bounded Lambda authorization and execution tasks

**Jira:** CAMCP-68 · **Parent:** CAMCP-8 · **Stage:** 8 of 12 · **Status:** OFFLINE SOURCE CHECKPOINT ONLY

## Objective

The five dedicated Lambda roles named by CAMCP-67 (validation, human callback, reauthorization, reservation, and checkpoint) must not accept employee identity or authorization decisions from Step Functions' caller-supplied input. CAMCP-68 introduces a request/event boundary and a trusted authorization-snapshot interface. Source validation alone never grants execution. **All provided Lambda handlers fail closed**; working production adapters, AWS IAM, Cedar authorization, approvals, and persistence are later implementation steps.

## Gate 01 — Inspect reference-only ASL inputs

1. Run `python -m unittest tests.test_camcp68_lambda_tasks -v` and inspect `src/workflows/bounded_standard.py`.
2. The Task payload contains `OperationRef`, `ToolArgsSha256`, `CheckpointRef`, `PolicyRevision`, `CatalogSha256`, `WorkflowRevision`. It must not contain roles, tenant IDs, JWTs, consent assertions, GitHub tokens or callback tokens (except the **separate** approval callback Lambda's `TaskToken` parameter).
3. Reject unexpected keys, invalid digests, off-policy revisions and invalid opaque references. A SHA-256 fingerprint is only an equality check, **not** a bearer permit or signature.

**Evidence:** reviewed ASL task payload paths, tests, no secrets.

## Gate 02 — Protected trust-source adapter

`ProtectedTaskSource.current(operation_ref)` is an interface to an IAM-restricted current-operation store. It must not load a `TrustedAuthorization` object from caller JSON. Validate JWT signature/issuer/audience and fresh Entra/Graph entitlement, live Cedar policy engine in `ENFORCE`, current registry and catalog revisions, repository/path/ref allowlist, per-user GitHub consent, bound delegated broker credential and any independent human approval. Implement revocation and source-outage denial. This lab uses **synthetic doubles only**, which do not prove any of these properties.

**Evidence:** future signed identity, source IAM and independent replay/role-revocation tests; `NOT_RUN` in current package.

## Gate 03 — Safe Lambda deadlines and outputs

`assess_task()` checks current observation age (maximum 5 seconds in the source contract) against an explicitly supplied clock. Each actual Lambda must also respect `context.get_remaining_time_in_millis()`, be configured with CAMCP-67's task timeout, return a small sanitized response, and never print incoming request objects, credentials, callback tokens, GitHub file contents or exception details.

The provided `lambda_handler()` **always** responds `{ "decision": "DENIED", "mode": "OFFLINE_CONTRACT_REVIEW_ONLY" }`. This is intentional: `VALID`, `CURRENTLY_PERMITTED`, `RESERVED_ONCE`, or `CHECKPOINT_REFERENCE_STORED` would advance the ASL workflow; they must come only from real, independently authenticated adapters after a real durable outcome.

**Evidence:** strict response and redaction tests; real Lambda metrics pending.

## Gate 04 — Authorization immediately before dispatch

The execution adapter must independently retrieve the actual outbound tool arguments and compare their canonical digest to the approved grant; authenticate the user-bound broker credential; recheck current Entra role, Cedar `ENFORCE`, repo policy, callback approval, trust-registry status and emergency revocation **immediately before each dispatch and every queue retry**. Do not cache earlier `ALLOW` decisions or fall back to a service account. The current source never calls GitHub or AgentCore Gateway.

**Evidence:** same-user positive, another-user negative, revoked midflight, changed args and policy-service outage; live `NOT_RUN`.

## Gate 05 — Reserve and checkpoint side effects

CAMCP-67 deliberately omits automatic retries for `ReserveOperation` and `Checkpoint`. Before changing this, implement IAM-isolated DynamoDB conditional claims and versioned S3 checkpoint references (CAMCP-71), reason through a retry after an ambiguous response, and prove duplicate-worker safety. A DynamoDB claim does **not** make a remote GitHub write exactly-once. CAMCP-72 owns idempotent GitHub side effects. This source reports `approval_consumed=false` and `checkpoint_written=false` even when the synthetic contract matches.

**Evidence:** real DynamoDB race and S3 version/ACL encryption tests pending.

## Gate 06 — Offline attack demonstration and deployment checklist

```bash
python -m unittest tests.test_camcp68_lambda_tasks -v
python -m unittest discover -s tests -q
python -m scripts.camcp68_lambda_demo --out evidence/camcp68-offline.json
```

Run the current non-deploying CAMCP-67 ASL validation separately. Never use test harness snapshots as runtime authorization. Before deploying any Lambda: review dedicated execution IAM (read-only store keys, no UpdateGateway, no unauthorized GitHub target access), VPC/egress policy, CloudWatch redaction, KMS grants, artifact integrity, rollback, and bounded concurrent executions.

**Evidence:** offline reports; real AWS `ValidateStateMachineDefinition`, function deployment, invocation, IAM bypass, observability all `NOT_RUN`.

## Gate 07 — Architecture defense

Each student must explain:

1. Why Step Functions event input cannot authenticate an employee or an Admin role.
2. Why a matching SHA-256 hash cannot authorize a GitHub tool call.
3. Why `LOG_ONLY` can't serve as the enforcement boundary.
4. Why callback success must be reauthorized and cannot by itself be an approval.
5. Why an at-most-once reservation is not exactly-once GitHub mutation.
6. Why a queued retry must re-read consent and IAM-restricted operation records.
7. Why the demo handler returns `DENIED` for positive-looking synthetic tests.

### Required live acceptance before story completion

- [ ] Real Step Functions Standard ASL verified by AWS, and Lambda ARNs resolved.
- [ ] Deployed Lambda execution roles use minimum necessary IAM and strict outgoing network policy.
- [ ] Signed Entra JWT and fresh role/revocation checks with independent evidence.
- [ ] Actual AgentCore Cedar engine in `ENFORCE`, and direct-target bypass denied.
- [ ] Exact current repo/path/ref/tool bytes validated, and per-user GitHub OAuth enforced.
- [ ] Human callback token isolated from logs and protected by independent approval issuer.
- [ ] DynamoDB atomic reservation and encrypted durable checkpoint proved.
- [ ] Real revoke-between-check-and-dispatch and queue replay tested.
- [ ] No GitHub write attempts until reviewed write target and Cedar approval policies are enabled.
- [ ] Independent security reviewer verifies original live evidence.

### Operator conclusion

The **source contracts and unit tests can be complete while the application remains undeployed**. Do not mark CAMCP-68 or CAMCP-8 Done from synthetic evidence. Proceed next to CAMCP-69 human approval callback, then CAMCP-70 event/queue, CAMCP-71 persistent checkpoint, CAMCP-72 idempotent writes, and CAMCP-73 live end-to-end acceptance.

References: [AWS Step Functions optimized Lambda invocation](https://docs.aws.amazon.com/step-functions/latest/dg/connect-lambda.html), [AWS Step Functions integration patterns](https://docs.aws.amazon.com/step-functions/latest/dg/integrate-optimized.html), [Lambda idempotency guidance](https://docs.aws.amazon.com/powertools/python/latest/utilities/idempotency/).
