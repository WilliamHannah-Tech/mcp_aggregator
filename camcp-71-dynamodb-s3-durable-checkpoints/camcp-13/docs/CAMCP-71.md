# CAMCP-71 — Durable DynamoDB/S3 Workflow Checkpoints

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-71  
**Status:** source implementation / offline testing only. **AWS deployments and live acceptance: NOT_RUN.**  
**Goal:** teach durable, versioned, encrypted, authenticated workflow checkpoints without putting sensitive material in the state machine history or permitting replay after revocation.

## Architecture

```
Step Functions (opaque operation_ref/checkpoint_ref/version/digest)
          |
          v
Protected checkpoint Lambda — current Entra/Cedar ENFORCE/registry/consent/IAM
          |
          +--> immutable S3 object, SSE-KMS, versioning, If-None-Match: *
          |
          +--> DynamoDB record, conditional version compare-and-swap
          |
          +--> reference-only checkpoint outcome; no OAuth or task token
```

**Boundary:** The event is untrusted. An S3 key, SHA-256, Pydantic boolean, successful local test, or DDB row by itself is *not* an authorization proof. Verified runtime identity, current Cedar decision, current tenant/user repository grants, current per-user consent, and IAM authorization must be obtained outside of Step Functions event fields. This package never issues a runtime permission and does not call AWS by default. `InjectedCheckpointStorage` invokes only **injected** clients; it must never be connected to production clients without a separately built, verified protected authorization and dispatch gate.

The only event fields are `operation_ref`, `checkpoint_ref`, `expected_version`, `proposed_version`, and `payload_sha256`. No tokens, role assertions, tenant, or human approval is accepted. State should never hold raw payloads or token material.

## Gate 01 — Inventory and security boundaries

1. Locate CAMCP-67 workflow's Checkpoint task and CAMCP-68 trusted Lambda contracts. Identify the production Lambda execution role, region/account, checkpoint DDB table, encrypted S3 bucket and KMS key.
2. Diagram protection boundaries: Step Functions history vs trusted operation registry, S3 objects vs DynamoDB pointer, KMS encrypt/decrypt, and the resume executor.
3. Do not modify CAMCP-61 Cedar write forbids or the read-only GitHub target. Checkpoints are not external GitHub write idempotency (CAMCP-72).
4. Set IAM `s3:PutObject` to the checkpoint prefix, KMS encryption context and approved key, S3 `GetObject` to protected recovery worker only, DDB GetItem/UpdateItem only for protected workers. Deny public bucket access and enforce TLS and SSE-KMS via bucket policy. Enforce S3 Versioning and restrict delete/delete-marker operations.

## Gate 02 — Strict state and immutable S3 reference

Inspect `src/workflows/durable_checkpoint.py`. `CheckpointIntent` rejects unknown fields, forged identity/role, negative versions, nonconsecutive versions, and bad digests. `ProtectedCheckpoint` binds exact operation, tenant, subject, account, region, bucket, KMS ARN, expected/proposed version, object key and current policy revisions. It requires an object key in the form `camcp/{operation_ref}/v{version}/{sha256}.json`. **Do not treat this predictable path as a secret**.

For this initial student lab, the referenced object is a tiny JSON state marker with exactly four fields: `operation_ref`, `checkpoint_ref`, `state`, and `sequence`. Reject unknown keys, unbounded payloads, secrets and raw OAuth/approval task tokens. The JSON subset is intentionally narrower than a general-purpose checkpoint; actual noncredential payloads require separate reviewed schemas and PII classification.

## Gate 03 — KMS, immutable write, and conditional DynamoDB pointer

Review `InjectedCheckpointStorage.put_then_advance()` using injected mocks. The order is deliberate:

1. **S3 PutObject** with `ServerSideEncryption='aws:kms'`, exact `SSEKMSKeyId`, `IfNoneMatch='*'`. An existing key must not be overwritten.
2. **DynamoDB UpdateItem** with `ConditionExpression` comparing stored version, current status/TTL, tenant, subject and policy revision. Advance the pointer only when the row still has the expected version.
3. A failed pointer update after a successful S3 write leaves an **orphaned immutable object**. A retry is not automatically safe; reconcile stored version and object metadata before any operator action. Do not delete orphaned objects until retention and audit policy permit.
4. The adapter's mockable method is **not a permission boundary**: it must be callable only from a real authenticated Lambda using restricted IAM credentials and a final dispatch-time reauthorization. This source package does not establish that property.

AWS documents version compare-and-swap as optimistic locking and documents S3 `If-None-Match` as an overwrite-prevention condition. Conditional success in one service does not make a cross-service transaction atomic.

## Gate 04 — TTL and revocation

Never trust DynamoDB TTL to delete data exactly when a user's permission expires; TTL is asynchronous. Every protected read and write must explicitly check `ttl_epoch > now`, `status=ACTIVE`, current policy revision and current user authorization. Implement emergency revocation as a strongly consistent write to status/policy epoch so recovered executions cannot proceed. In a multiple-Region design, do **not** assume DynamoDB Global Tables' last-writer-wins model preserves a single-region optimistic lock; assign a single writer or use a reviewed conflict protocol.

## Gate 05 — Safe recovery, version mismatch and replay

1. Read the DDB row **strongly consistently**, verify operation, tenant, subject, version, status and TTL. `recovery_reference` only returns a fingerprint/version and always `resume_permitted=false`.
2. A real recovery Lambda must independently authenticate user+tenant and reauthorize Cedar `ENFORCE`, resource grants, current OAuth consent, callback approval and dispatcher IAM, then fetch the pinned S3 object **version ID** and validate KMS, key provenance, content SHA-256 and object-to-row consistency.
3. Deny stale versions, old checkpoints, revoked operations, cross-user requests, expired records, differing policy revision or catalog, and ambiguous external write outcomes. `StartExecution` or Step Functions resume must be independently idempotent.
4. Include object-version ID and bucket security metadata in the production reference schema before activating live recovery; the current source reference schema omits an S3 VersionId and therefore **is not deployable as a secure resume implementation**.

## Gate 06 — Local tests and live DEV/STAGING acceptance

Run:

```bash
python -m unittest tests.test_camcp71_checkpoints -v
python -m unittest discover -s tests -q
python -m scripts.camcp71_checkpoint_demo --out evidence/camcp71-offline.json
```

These validate only **offline contracts and injected mock API calls**. Record live evidence for each test below with operator, time, AWS account/region, sanitized CloudTrail/CloudWatch refs, expected/actual result, rollback, and independent reviewer. All are `NOT_RUN` in the supplied package.

- D01 initial checkpoint stores pinned SSE-KMS, versioned S3 object and DDB version+reference
- D02 S3 overwrite rejected by `If-None-Match`
- D03 two concurrent writers: only one DynamoDB CAS wins
- D04 failed S3 put: DDB pointer unchanged
- D05 successful S3 put then failed DDB CAS: orphan reconciled safely
- D06 missing KMS `Encrypt` or S3 Put permission blocks write
- D07 bucket policy enforces TLS, expected KMS key and public-access block
- D08 DDB wrong tenant/subject/version/policy revision rejected
- D09 expiration denies read/write before background TTL deletion
- D10 emergency revocation blocks recovery and queued retries
- D11 stale Cedar/Graph/registry/consent blocks checkpoint and recovery
- D12 changed policy/catalog causes conditional rejection or fail-closed recovery
- D13 rejected credentials and raw callback tokens do not enter Step Functions history or CloudWatch logs
- D14 S3 object version+checksum verified against strongly-consistent DDB row
- D15 direct S3/DDB writes from agent or event-producer roles denied by IAM
- D16 object and row recovery after Lambda crash validated, including ambiguous success
- D17 retention, KMS rotation, backup/restore and incident rollback independently reviewed
- D18 real Step Functions task receives only a small reference, never raw payload

## Gate 07 — Individual architecture defense and operator handoff

Ask students: Why does S3 put before DDB update yield an orphan? Why does TTL not imply denial? What prevents an old checkpoint being used to bypass revoked Cedar grants? How does S3 VersionId relate to a mutable bucket? Does the DynamoDB conditional update make an external GitHub write exactly once? What happens if the authorization lookup is unavailable during recovery? Which identity can call S3, DDB and KMS directly? Each answer must identify **the actual AWS enforcing service**, not a Python boolean.

**Deployment blocker:** Before going live build authenticated actual Lambda adapters, a complete DDB table conditional-create/revision schema, S3 version-aware recovery, KMS/bucket/IAM guardrails, retention and emergency-revocation semantics, live negative tests and independent signoff. There is no production `.apply` command in this package. **Next CAMCP-72:** idempotent GitHub external-write reconciliation (including unknown outcomes); Step Functions' checkpoint alone does not establish it.

References:
- https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BestPractices_OptimisticLocking.html
- https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/ttl-expired-items.html
- https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html
