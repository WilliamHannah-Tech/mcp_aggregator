# CAMCP-70 — SQS and EventBridge Secure Orchestration

**Stage:** CAMCP-8, Story CAMCP-70. **Classification:** SOURCE / OFFLINE CONTRACT ONLY. **Deployment status:** NOT_RUN. **Jira:** https://theowaf.atlassian.net/browse/CAMCP-70

## Goal and architectural trust model

Teach students how to relay bounded, reference-only EventBridge events through an AWS SQS queue to a Lambda admission handler, while preserving identity, authorization, order, replay defense and safe failure. This deliverable does **not** send or receive live events, provision queues, establish IAM trust, claim a durable record, start a Step Functions execution or call GitHub.

### Reference-only event schema

```json
{
  "event_id": "Event_123",
  "operation_ref": "Operation_123",
  "args_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "sequence": 1,
  "version": 1
}
```

Never accept tenant, subject, role, MFA, `approval_required`, callback token, OAuth credentials, tool payload, repository permission, signed authorization or AWS IAM attestation from a message body. **EventBridge `source` and `detail-type` are filters, not cryptographic origin authentication.** A protected adapter must corroborate EventBridge bus, expected producer principal/IAM policies, SQS queue ARN and rule ownership, tenant+subject stored operation, current Cedar ENFORCE and consent, and current monotonic sequence. The Pydantic `ProtectedEvent` contract only represents the attributes a trusted adapter needs; supplying a `ProtectedEvent` object does not prove the claims.

## Gate 01 — Inventory and trust boundaries

1. Identify the trusted EventBridge bus ARN, source rule, SQS queue ARN, DLQ ARN, Lambda function and Step Functions Standard state machine, all in the approved AWS account and Region.
2. Draw separate trust boundaries for EventBridge event content, Lambda runtime/IAM, DynamoDB durable admission store, authorization services and the Step Functions execution role.
3. Confirm existing CAMCP-59..69 role/repository/approval contracts. This story does not remove CAMCP-61 write forbids or modify GitHub `/readonly`.
4. Deny all principals except the reviewed producer the right to `events:PutEvents` on the bus. Restrict SQS `SendMessage` with `aws:SourceArn` for the exact rule plus principal/account conditions, considering service-principal rules and encryption policy.

## Gate 02 — Review bounded EventBridge-to-SQS topology

Run:

```bash
python -m scripts.camcp70_event_demo --out evidence/camcp70-offline.json
```

The JSON includes a review-only configuration requiring a distinct same-account dead-letter queue, bounded Lambda timeout, visibility timeout at least six times Lambda timeout, `maxReceiveCount` bounded 2–10 and partial-batch failure responses. It does not create the bus, queue, DLQ, event rule or Lambda event-source mapping.

## Gate 03 — Event admission and source integrity

Inspect `src/workflows/event_ingress.py`. `EventIntent` accepts only opaque IDs and an argument digest. `ProtectedEvent` must be provided by an IAM-isolated backend with fresh verified identity, registry, consent, Cedar and source-binding records. The offline `review_ingress` checks those field relationships but always returns `OFFLINE_INGRESS_REVIEW_ONLY`, never an execution/acknowledgment permit. SHA-256 is neither a signature nor an authorization token.

Apply a strict input-size bound in the real Lambda/queue admission handler, explicitly reject oversize messages, unknown keys and unsupported event versions, and never log raw event bodies or access credentials. AWS SQS limits and EventBridge maximum event sizes are broader than our classroom safety contract; choose much smaller application limits.

## Gate 04 — Duplicate, ordering and durable claim design

Standard SQS queues may deliver duplicate or out-of-order messages. In production, the protected DynamoDB store must atomically admit exactly one `(tenant, operation_ref, sequence, digest, event_id)` tuple and reject stale/revoked sequences using **conditional writes**; never substitute an in-memory set or a Step Functions execution name for the durable authorization store.

For FIFO queues, preserve per-group order and stop processing after the first failure in a group; include failed and unprocessed records in `batchItemFailures`. FIFO deduplication alone does not cover all replay windows or downstream side effects. The CAMCP-70 source is **not a durable DynamoDB implementation**. CAMCP-71 implements checkpoints, CAMCP-72 implements true write idempotency and reconciliation.

## Gate 05 — Partial batch failure, DLQ and recovery

The `sqs_lambda_handler` deliberately returns **every** syntactically valid message ID as failed (`batchItemFailures`), so no message can be treated as successfully consumed by this undeployed code. The event-source mapping **MUST** enable `FunctionResponseTypes=["ReportBatchItemFailures"]`; otherwise a function return of `batchItemFailures` can be ignored and the batch may be treated as successful. Until this feature and the real authorization/persistence adapter exist, **do not deploy this placeholder as an active queue consumer**. A malformed envelope raises an exception so the invocation fails rather than silently acknowledging messages.

Use a separate redrive DLQ with controlled `maxReceiveCount`, retention and CloudWatch alarms on `ApproximateAgeOfOldestMessage`, visible backlog, DLQ count, errors and throttles. Require explicit security review before manual replay. If an event may have caused an ambiguous Step Functions start, reconcile the execution ledger before retry; a duplicate start is not proof of an idempotent downstream GitHub write.

## Gate 06 — Live DEV/STAGING acceptance (ALL NOT_RUN)

Document sanitized UTC timestamps, expected/observed outcomes, IAM policy version, queue/event-rule/Step Functions ARNs, CloudWatch/CloudTrail refs, reviewer and rollback per case:

- E01 valid source event through reviewed bus/rule to SQS
- E02 unapproved event producer IAM denied
- E03 unapproved cross-account and cross-Region queue/event denied
- E04 body-forged Entra user, Admin, approval and AWS account denied
- E05 malformed/oversize payload denied without token logging
- E06 duplicated SQS delivery produces only one durable admission
- E07 out-of-order event sequence denied
- E08 revoked Entra user/Graph role denied at receipt
- E09 Cedar LOG_ONLY, DENY and engine outage all block admission
- E10 expired/canceled GitHub consent/approval blocks admission
- E11 Lambda partial batch failure retries only failed records
- E12 FIFO per-group failure behavior tested if FIFO is selected
- E13 queue visibility timeout, bounded redelivery and DLQ alarm verified
- E14 encrypted at rest/in transit with narrowly scoped KMS/IAM
- E15 Step Functions start outcome reconciliation on ambiguous error
- E16 emergency revocation and retry timing measured
- E17 no direct target/Gateway bypass via event producer role
- E18 rollback disables event rule/consumer safely, retaining evidence

Do **not** claim any case PASSED using the synthetic offline tests.

## Gate 07 — Student architecture defense and operator handoff

Ask each student to trace: (1) forged EventBridge `source`, (2) duplicate SQS message, (3) revoked role after queueing, (4) first batch item failure on FIFO, (5) partially failed batch without `ReportBatchItemFailures`, (6) ambiguous `StartExecution` response, and (7) emergency queue disable. The student must name the independent enforcing AWS service, protected state store, and deny/rollback path, rather than relying on a `source` string or local Python test.

**Commands:**

```bash
python -m unittest tests.test_camcp70_event_ingress -v
python -m unittest discover -s tests -q
python -m scripts.camcp70_event_demo --out evidence/camcp70-offline.json
```

**Source authority:** AWS documentation at https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html , https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html and https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html .

**Handoff:** CAMCP-71 implements durable DynamoDB/S3 checkpoint contracts. CAMCP-72 must enforce downstream idempotency, and CAMCP-73 measures live integration acceptance and signed evidence. No write is enabled in CAMCP-70.
