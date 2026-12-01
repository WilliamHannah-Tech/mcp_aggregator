# CAMCP-74 — Step Functions Operator Handbook (Seven-Gate Lab)

**Status:** SOURCE COMPLETE / OFFLINE CONTRACT TESTED; AWS DEPLOYMENT AND LIVE ACCEPTANCE **NOT RUN**. The exercises are a secure deployment *procedure*, not evidence that the referenced Lambda functions, state machines, queues, DynamoDB tables, S3 buckets, GitHub targets, or authorization engines exist.

## Architecture and non-negotiable invariants

`EventBridge → SQS → restricted ingestion Lambda → Standard Step Functions → protected authorization Lambda → optional human callback → NEW current authorization → operation reservation → versioned checkpoint reference → independently approved tool execution`.

- **Never promote the current CAMCP-67 blueprint directly as a working application.** It references placeholder Lambda ARNs. CAMCP-68 positive execution decisions are intentionally disabled; CAMCP-69 callback token dispatch is disabled; CAMCP-70 fail-all ingest is deliberately non-acknowledging; CAMCP-71 lacks live S3 VersionId verification and safe resume; CAMCP-72 write dispatch is disabled. These are deployment blockers, not bugs to bypass.
- CAMCP-61's explicit Cedar write forbids and the GitHub `/readonly` MCP target remain unchanged. Do not enable writes until a new reviewed write-capable target and *independent* live Cedar/approval review.
- Only opaque operation/checkpoint refs belong in Step Functions inputs/outputs. Do **not** put OAuth/Entra credentials, signed callbacks, raw task tokens, human approval records or private GitHub contents in events, execution histories, logs or tickets.
- No success is inferred from another stage's review-only output. No service credential fallback, no approval by requester's own role, no prior policy ALLOW cached at dispatch/redrive.

## Gate 01 — Evidence baseline and release change control

1. Inventory AWS account, Region, trusted Gateway ARN, Cedar engine ARN/mode, Entra tenant and app role mapping, GitHub remote target, KMS keys, approved Lambda artifact hashes and CDK stack owner. Keep these in the secure operator inventory, not student evidence.
2. Inspect `docs/CAMCP-73.md` and the existing `evidence/camcp73-live-ledger.json`. Expect **32 NOT_RUN** until actual authorized DEV/STAGING testing.
3. Verify the deployment change ticket, threat model, tenant isolation and rollback owner. Separate application runtime from administrators allowed `bedrock-agentcore:UpdateGateway`, `states:SendTaskSuccess`, KMS decrypt, and IAM policy edits.
4. Set explicit spending limits and a canary environment. Define approval/deny alarm thresholds and incident paging.

**Deliverable:** sanitized inventory references and a reviewed change request; never generate a fictional PASS.

## Gate 02 — Review CDK and exact AWS state-machine definition

1. Check `infrastructure` and `evidence/camcp67-standard.asl.json`. Review every `lambda:invoke` ARN for exact account and Region. Replace placeholders only after real protected handler implementation and privileged review.
2. Run **offline** checks first:

```bash
export PYTHONPATH=src:.
python -m unittest discover -s tests -q
python -m scripts.camcp73_acceptance --mode template --environment DEV --out evidence/camcp73-live-ledger.json
python -m scripts.camcp74_handoff --mode template --environment DEV --out evidence/camcp74-operator-manifest.json
```

3. With authorized DEV credentials, validate the ASL against AWS (this is **NOT performed by the source package**):

```bash
aws stepfunctions validate-state-machine-definition \
  --definition file://evidence/camcp67-standard.asl.json \
  --type STANDARD --severity WARNING
```

4. When a real CDK application exists, use the operator-controlled change path:

```bash
cd infrastructure  # adjust to the approved CDK app directory
npx cdk synth       # NO write if app supports synthesis
npx cdk diff        # review IAM, KMS, SQS, resource policies, log settings
# npx cdk deploy --require-approval broadening   # ONLY after approvals and blockers cleared
```

The `cdk` commands are deployment guidance, **not tested commands or an assertion that this repository has a usable CDK app**. Do not run the deploy command on the current placeholder application.

5. Use Step Functions **Standard**, explicit task/whole-workflow timeouts and a restricted execution role. Configure CloudWatch logs with `includeExecutionData=false`, appropriate log level, KMS restrictions and retention. Note that Standard has execution history even when CloudWatch logging is not enabled; redaction must therefore begin at the source/input boundary.

**Deliverable:** actual AWS validation result + reviewed diff; W01/W02/W03 gates pending live execution.

## Gate 03 — Restricted Lambda and human callback

1. Implement real IAM-isolated validation/reauthorization handlers that verify signed identity, current Graph role, active Cedar `ENFORCE`, target catalog, exact GitHub repo/path/ref and current consent per attempt. The current `lambda_handler` always denies; do not substitute optimistic dummy return values.
2. Store callback task tokens in a KMS-protected vault. Only the same-account callback dispatcher role can decrypt and call `states:SendTaskSuccess`, `SendTaskFailure`, or `SendTaskHeartbeat` on the approved execution. Never expose task token to reviewers, agents, workflow logs or tickets.
3. Require a distinct reviewer, verified MFA, a short-lived exact-operation approval, nonce and generation check. Timeout may change callback token generation: previous tokens and approval generations are invalid.
4. After callback completion, always reauthorize. A callback token is not authorization to write.

**Deliverable:** rejected self-approval/expired/replayed tokens, real denied IAM canaries and measured outcome references (W08–W12).

## Gate 04 — EventBridge, SQS, and bounded retries

1. Bind exact bus, rule and queue resource policy, `aws:SourceArn`/account as applicable, Lambda event-source mapping, and single approved producer. Event `source` strings are **not** authentication.
2. Configure bounded SQS retries and DLQ. If using partial-batch response, event-source mapping **must** set `ReportBatchItemFailures`; otherwise a fail-all return could be treated as success. CAMCP-70 currently fails every message and must not be pointed at a live queue.
3. Test duplicate/out-of-order delivery, poison message, DLQ redrive, FIFO partial-batch ordering and workflow correlation. Every re-delivery requires current authorization, not the permission originally attached to the event.

**Deliverable:** real W13–W16 evidence with sanitized event IDs and delivery timing.

## Gate 05 — DynamoDB/S3 checkpoints and idempotency

1. Enable KMS encryption with least-privilege key policy. Store only restricted immutable objects in S3; persist immutable object VersionId, hash, KMS context and narrow pointer in DynamoDB.
2. Require conditional version updates and independent verification of active grants/TTL/revocation. DynamoDB TTL deletion is asynchronous and cannot enforce authorization.
3. Simulate S3 success followed by DynamoDB conditional failure, then reconcile the orphaned object without a blind retry or unsafe resume. CAMCP-71's current source intentionally reports `resume_permitted=false`.
4. Treat GitHub unknown-outcome writes as **HOLD_UNKNOWN**. Correlate actual signed GitHub commit metadata, unique operation marker, branch lineage, and content hash before confirming an operation. Never infer success from matching content alone. GitHub writes are prohibited by the current `/readonly` target and CAMCP-61 policies.

**Deliverable:** W17–W26 actual DEV/STAGING evidence, only after an independently approved write target exists.

## Gate 06 — Operations, monitoring, cost, and incident recovery

1. Observe Step Functions Standard state transitions, timeouts, failures, redrives and execution history; Lambda error/concurrency, SQS age/DLQ, EventBridge failed invocations, DynamoDB conditional conflicts, S3/KMS calls and CloudWatch log ingestion. Tag all stacks.
2. Set budgets and alerts: Standard transition charges, Lambda duration/invocations, SQS requests, EventBridge events, KMS operations, storage, retained versioned S3 objects, CloudWatch logs and data transfer. **Do not invent prices**; use actual current AWS billing and measured canary volume.
3. On compromise: stop untrusted producers, suspend admissions, revoke current principal/approval/consent, quarantine the target, restrict privileged IAM/KMS, and retain evidence. Do **not** switch Cedar to `LOG_ONLY` as a security rollback.
4. During redrive, rerun current authorization and ledger reconciliation at each effect boundary; successful old steps and original input are not fresh authorization.
5. Teardown only by independently approved change control. Review `npx cdk diff` and stack dependencies; plan retention/export for CloudTrail, immutable evidence, S3 object versions, KMS keys, DDB data and DLQ messages. After approval and only with correct account/stack identified:

```bash
# npx cdk destroy <exact-approved-stack>  # DANGEROUS: only after independent approval
```

Never destroy a production stack, audit trail, KMS key, or protected data as an experiment.

**Deliverable:** W27–W31 evidence, signed incident tabletop, budget and teardown plan.

## Gate 07 — Independent release review and architecture defense

1. Complete **all 32** CAMCP-73 gates using genuine time-stamped outputs from the authorized DEV/STAGING account; record independent reviewer and source-evidence pointers. Synthetic fixtures remain `NOT_RUN`.
2. Complete all **24** CAMCP-74 operator controls, then grade each student's eight sections using `docs/CAMCP-74-STUDENT-DEFENSE.md`. Passing academic threshold: **80/100**, with critical fail conditions applying separately.
3. Execute:

```bash
python -m scripts.camcp74_handoff --mode review \
  --manifest evidence/camcp74-operator-manifest.json \
  --live-ledger evidence/camcp73-live-ledger.json \
  --out evidence/camcp74-review.json
```

An incomplete review exits **2**. A structurally complete review **still cannot authenticate AWS log provenance, validate reviewer signatures, authorize deployment, or certify production**. An independent human security owner must verify all original evidence.

**Deliverable:** signed independent security disposition and student architecture defense.

## Operational failure/runbook matrix

| Incident | Fail-safe response | Prohibited shortcut |
|---|---|---|
| Cedar outage, `LOG_ONLY` or detached | Deny, quarantine admissions, page on-call | Cache earlier ALLOW or remove policy engine |
| Callback token replay/expiry | Deny old generation, record evidence | Reuse task token or self-approve |
| SQS duplicate / DLQ redrive | Recheck current auth + durable claim | Assume first delivery or event body is authority |
| S3 wrote, DDB CAS failed | Hold, reconcile orphan object | Retry pointer update blindly |
| GitHub network timeout | HOLD_UNKNOWN; verify exact commit provenance | Submit second write |
| Step Functions redrive after revoke | Deny effects on fresh authorization | Reuse original input permission |
| Audit secrets discovered | Quarantine logs, rotate tokens, incident response | Copy raw token into a Jira ticket |
| CDK destroy request | Require owner, account/stack inventory, retention review | Execute blanket destroy |

## Live readiness blockers inherited from earlier stories

- Current Lambda contracts intentionally fail closed; no live success response adapter.
- Protected same-account callback token vault/dispatcher not deployed.
- SQS admission handler still fail-all; no durable atomic admission.
- Dynamo/S3 recovery reference is not version-pinned and authenticated live.
- GitHub write implementation is non-executable; exact-once external effects not proven.
- Cedar live schema/ENFORCE and direct-bypass tests are still outstanding.
- Independent original logs and signed evidence are missing.

## References

- AWS Step Functions best practices: https://docs.aws.amazon.com/step-functions/latest/dg/sfn-best-practices.html
- Step Functions log configuration: https://docs.aws.amazon.com/step-functions/latest/apireference/API_LoggingConfiguration.html
- AWS Step Functions redrive: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
- AWS Lambda SQS partial batches: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
- AWS CDK StateMachine log options: https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_stepfunctions.LogOptions.html
