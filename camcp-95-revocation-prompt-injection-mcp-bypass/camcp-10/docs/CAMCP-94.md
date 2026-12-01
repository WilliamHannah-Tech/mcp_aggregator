# CAMCP-94 — Correlated privacy-safe audit and immutable-export *contracts*

## Mission and boundaries

Create source-level evidence that an Agent II event can be correlated to a pseudonymous principal, run, graph agent, operation, task, invocation, policy revision, MCP target, action, decision, classification, destination and trace. Demonstrate SHA-256 chain verification and independently keyed **local Ed25519 signature verification** for the export manifest. **Do not call a local file immutable:** true Object Lock/WORM, CloudTrail delivery, KMS, evidence custody and auditor signatures require authorized DEV/STAGING validation.

## Requirements

- Python 3.11+, `pydantic` v2, `cryptography`; extracted cumulative-available `camcp-10` working directory; no cloud credentials required for local laboratory.
- `src/audit_export.py`: strict Pydantic contracts `UntrustedAuditIntent`, `ProtectedAuditContext`, `CorrelatedAuditRecord`, `ExportPolicy`, `SignedAuditExport`, `ExportReview`.
- Reuse CAMCP-36 classification: E7 may be logged to approved company cloud or on premises; E8/E9 **on premises only**. On-prem placement is not itself permission to export.
- Existing CAMCP-92 JWT and CAMCP-93 routing contracts must remain unaffected; the collector does not supersede a live Cedar/broker decision.

## Seven gates

### Gate 01 — Establish protected audit inventory

Record (out-of-band) approved principal fingerprinting/HMAC scheme, tenant key rotation, agent/run trace format, audit actor/operator responsibilities, and an environment-specific policy revision. Distinguish pseudonyms from anonymous data; an unsalted SHA-256 of a low-entropy user ID may permit enumeration. Use independent salted or keyed pseudonymization in production. Confirm no raw employee names, messages, JWTs, prompt text or repository content enter event logs. The local `ProtectedAuditContext` is only a test-source shape, **not verified IAM**.

**Pass:** operator can explain which fields are authorized to appear and which are explicitly prohibited. Capture a field-schema allowlist.

### Gate 02 — Create correlated, fail-closed events

Construct a `UntrustedAuditIntent` (task, invocation and action only) and separately supplied `ProtectedAuditContext` (pseudonymous principal/tenant, trace, run, agent, target, policy revision, classification and authorized log destination). Append with `append_record`, then verify `check_chain`. Test wrong trace, run, revision and subject, collector outage, revoked consent, Cedar not enforcing and E8 company-cloud logging. No attacker-controlled authorization fields.

**Pass:** valid synthetic event is reference-only; every denial is fail-closed and sanitized.

### Gate 03 — Detect replay, erasure and tampering

Exercise a duplicate invocation, modified decision, removed record, record-order swap, previous-hash substitution, cross-run correlation drift and timestamp regression. A chain **alone** cannot prove a trailing suffix has not been deleted; verify count and final head against the independently signed export. A determined privileged actor could recompute an unsigned local chain.

**Pass:** integrity failures reject, including duplicate invocation IDs within one chain. Multi-process/global uniqueness is NOT guaranteed by this offline tuple contract.

### Gate 04 — Sign and validate exact export bytes

Create an ephemeral Ed25519 key **for the lab only**; sign the canonical export metadata containing record count, first sequence, final head, records digest, policy revision, key configuration fingerprints, retention, signer ref, timestamp, TTL and sink. Verify using an **independently supplied trusted public key**. Demonstrate wrong key, alternate signer, altered retention, policy fingerprint and expired manifest. Do not package the signing private key or substitute a student key for an independently trusted auditor key.

**Pass:** altered manifest/records fail verification; result still reports `worm_immutability_verified=false` and `production_certified=false`.

### Gate 05 — Implement real immutable audit export in approved DEV/STAGING

**NOT_RUN.** Separate cloud change authorization required. Recommended AWS design (subject to architecture/security review): dedicated account and restricted export role, bucket with S3 Object Lock compliance-mode retention enabled at creation, default encryption using reviewed customer-managed KMS key, CloudTrail management and S3 data events to independent destination, validated SSE-KMS key policy and actual PutObject retention proof, independent expected writer and read-only verifier, version IDs and deny attempted mutation/deletion, independent out-of-band signed manifest-head anchoring. Store E8/E9 data and even sensitive metadata in approved on-prem boundaries only; do not send their audit payloads to AWS. Check regional services, cross-region replication and fallback independently.

**Pass only with original:** KMS key and encryption proof, CloudTrail event IDs, object bucket/key/version/retention expiry and Object Lock mode, IAM explicit deny test results, signed independent reviewer evidence, original export digest and receipt metadata. Do not mark PASS based on fields in a synthetic policy.

### Gate 06 — Run live fault and privacy acceptance

**NOT_RUN.** Test collector downtime and backpressure, stream truncation, out-of-order events, duplicate deliveries across Lambda workers, principal revocation between authorization and dispatch, storage/KMS outages, WORM retention expiry and deletion attempt, unauthorized principal reidentification, secrets in rejection logs, and E7/E8/E9 telemetry leak attempts. Implement durable idempotency, cloud receipt verification, quarantine and alarm. Verify cryptographic pseudonyms rotate without breaking legal audit correlation and redaction. Maintain immutable original external evidence.

**Pass:** independent Security, Cloud Platform, Identity, Compliance and Audit owner review; any missing evidence means NOT_RUN.

### Gate 07 — Operator rollback and 100-point individual defense

Do not disable audit logging, delete retained records, loosen Object Lock, bypass Cedar or send E8/E9 to cloud as an emergency workaround. On incident: stop new tool dispatch, preserve collection state and exported object versions, rotate compromised signing or HMAC keys through approved ceremony, isolate affected consumer, alert Audit and Security, retry from durable checkpoint/idempotency keys, rerun original raw-log consistency checks, and obtain independent release approval. Practice an incident involving forged audit PASS, key substitution, truncated export, KMS outage and E9 telemetry to cloud.

**Grading (100 points):** pseudonymous correlation 15, protected-source trust 15, chain/replay 15, Ed25519 trust roots 15, KMS/Object Lock/CloudTrail evidence 15, E7-E9 placement 10, outage and rollback 10, oral defense 5. Minimum suggested academic pass 80; unauthorized data egress, leaked credentials or fabricated immutable evidence is an automatic security failure.

## Run the offline lab

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp94_audit -v
python -m unittest discover -s tests -q
python -m scripts.camcp94_demo --out evidence/camcp94-offline.json
python -m compileall -q src scripts tests
```

## Live DEV/STAGING acceptance checklist — all NOT_RUN

| Gate | Original independent evidence expected |
|---|---|
| A01 | Real JWT identity and original trusted principal fingerprint |
| A02 | Trace/run/agent/task linkage across services |
| A03 | Cedar policy ID/revision and permit/deny signed provenance |
| A04 | MCP target and action from actual dispatcher logs |
| A05 | E7 log stream stays within company cloud or on premises |
| A06 | E8 and E9 logs, queues and backups remain on premises |
| A07 | Redaction scan across logger/collector/export failures |
| A08 | Actual CloudTrail trail/destination and S3 data-event proof |
| A09 | KMS key policy, encryption context and decrypt-deny test |
| A10 | S3 Object Lock mode and retained object-version/expiry proof |
| A11 | Denied overwrite, delete, retention reduction and root bypass test |
| A12 | Independent signed head and original external receipts |
| A13 | Retention expiry legal-hold and lifecycle review |
| A14 | Retry and duplicate delivery across workers |
| A15 | Provider and audit-collector fault injection |
| A16 | Revocation and policy changes during active dispatch |
| A17 | Privacy/DSAR pseudonymization and key rotation review |
| A18 | Security/Audit/Cloud/Compliance signoff and rollback drill |

**Release posture:** offline code and fixture signatures are not production security certification. CAMCP-94 remains open pending the 18 original external checks, and CAMCP-11's 32 live epic gates remain NOT_RUN.
