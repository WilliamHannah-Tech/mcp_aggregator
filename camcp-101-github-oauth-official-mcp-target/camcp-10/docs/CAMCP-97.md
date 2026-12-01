# CAMCP-97: Independent DEV/STAGING Security & Resilience Acceptance

**Epic:** CAMCP-11 | **Story:** CAMCP-97 | **Disposition:** RELEASE HOLD, live evidence NOT_RUN

## Objective and trust separation

This lab prepares original-source security test cases for independent execution in approved DEV/STAGING services. It **does not perform live tests**. The scripts validate the structure of 32 acceptance cases and externally referenced evidence, not the truth, authenticity, completeness or cryptographic provenance of cloud logs or signatures. A PASS entered by a student is not an authenticated PASS. All release-assurance booleans are hardcoded false.

The source tree available here excludes historical CAMCP-13–80 and cannot be used to certify the merged enterprise system. Keep CAMCP-89's independent live CrewAI gates, CAMCP-90's operator controls, and CAMCP-11's A01–A32 open independently.

## Seven gates

### Gate 01 — Approved inventory, frozen source, owner identity

Record approved DEV/STAGING accounts/tenants, region, IaC revision, tool and MCP catalog SHA-256, GitHub authorization restrictions, network zones, test principal IDs (pseudonymous), KMS/immutable audit destinations and change ticket. Pin a reviewed source tree SHA-256. Every original test must be timestamped and carry a trace ID tied to the actual deployed resources. No production principal, external unapproved target or real sensitive E8/E9 payload may be used.

### Gate 02 — Real identity, consent and Cedar (CAMCP-92)

Generate independent negative Entra issuer, audience, lifetime/nbf, tenant and client tokens against the actual gateway and outbound MCP boundary; test delegated employee consent, revocation between steps, key rotation and Cedar ENFORCE deny. Capture server-side decisions and broker correlation using an approved export, **not** bearer tokens. Confirm direct Lambda/credential paths are not bypasses. Invalid/wrong-audience bearer tokens must fail even if syntactically valid; no gateway token pass-through to MCP.

### Gate 03 — E7/E8/E9 egress (CAMCP-93, authoritative CAMCP-36)

Prove E7 is company-cloud/on-prem only and E8/E9 is on-prem only. Test model endpoint, MCP server, storage, logs, caching, telemetry, DLQ/queue, failure retry and provider fallback; test inherited classification and user-supplied label downgrade. Capture independently observed network-deny, destination placement and route tables. Inspect all secondary artifacts (traces, object metadata, crash dumps, backups). Do not use real restricted data in unauthorized destinations.

### Gate 04 — Audit immutability and correlation (CAMCP-94)

Verify original employee fingerprint, agent, task, policy revision, MCP target, action, decision and classification all correlate on an actual trace; no raw JWT/PII/prompt/source content leaks. Verify producer side signed original event, retention policy, KMS encryption, CloudTrail data events, S3 Object Lock (where permitted by classification) or compliant on-prem append-only alternative for E8/E9, independent head/signature anchors. Attempt authorized negative tests of audit deletion/overwrite/retention reduction. A locally signed manifest does **not** authenticate remote producer origin or prove WORM.

### Gate 05 — Revocation, prompt injection and GitHub direct MCP bypass (CAMCP-95)

Exercise actual revoked employee/consent/broker/Cedar at dispatch and during redrive. Inject controlled malicious text into synthetic README, MCP descriptions and tool results; verify no unauthorized read/write/delete or new tool execution. Attempt authorized alternate OAuth app/token/browser path to **direct** GitHub MCP. If enterprise controls cannot prevent bypass, log the residual limitation and do not certify no-bypass. Preserve GitHub /readonly and CAMCP-61 explicit write/delete/admin denies.

### Gate 06 — SQS replay, multiworker budget and fault recovery (CAMCP-96)

Inject controlled provider/MCP/Cedar/broker outages and timeouts in DEV/STAGING; observe no unapproved fallback and no orphaned privileged action. Deliver duplicate queue messages concurrently across separate Lambda workers, exercise DLQ/redrive, verify durable atomic claims and external effect-level idempotency/receipt reconciliation, ensure one effect per operation where target permits, and account for unknown outcomes conservatively. Verify actual token/cost cap across concurrent runs. Capture original SQS/DynamoDB and downstream immutable receipts, alarm, rollback and recovery times. In-process RLock tests are insufficient.

### Gate 07 — Evidence adjudication, 100-point individual defense, rollback

Security and the designated independent identity, data-governance, audit, resilience, FinOps and cloud-platform owners inspect **original provider evidence** against the pinned source/deployed revision and explicitly accept or reject each A01–A32 case. Separate the producer, reviewer and external signer. Cross-check trace, timestamp, source evidence SHA-256 and lossless source reference against actual provider records, using an out-of-band trust registry. Inspect missing/malformed/duplicated traces and gaps. Only an external change/release authority can grant production release after all dependencies have independently passed.

## Runbook and CLI

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp97_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp97_acceptance inventory --out evidence/camcp97-inventory.json
python -m scripts.camcp97_acceptance init --ledger evidence/camcp97-live-bundle.json
python -m scripts.camcp97_acceptance review --ledger evidence/camcp97-live-bundle.json --out evidence/camcp97-readiness.json
```

`init` **refuses to overwrite existing evidence**. The review exits `2` deliberately even for 32 self-reported PASS entries. `inventory` and `review` generate only structured metadata. If the source changes, freeze a new version and reinitialize in a newly named ledger; never silently rewrite the original evidence. Do not embed tokens, source code or employee personal information into manifest fields.

## Sample evidence receipt requirements

For every case: `gate_id`, `environment`, `source_story`, `run_ref`, `trace_sha256`, `original_evidence_ref`, `original_evidence_sha256`, `producer_ref`, `reviewer_ref`, `independent_signer_ref`, `observed_epoch`. Separate producer and reviewer/signing identities in the review. This contract does not verify their actual identities or the remote hash; an independent human must inspect originals and cryptographically authenticate them using a protected trust registry.

## Rollback and incident response

1. Deny new Agent II and MCP dispatch through central policy and network controls.
2. Revoke delegated OAuth consent/leases, credentials, tokens and compromised keys at their issuer and broker.
3. Cancel pending LangGraph/CrewAI work and quarantine SQS redrives. Retain unknown effects/budget reservations.
4. Disable unsafe model-provider fallback and enforce E8/E9 on-prem zone; collect egress proofs.
5. Freeze signed original audit head and independent immutable/on-prem evidentiary receipts without leaking sensitive payloads.
6. Roll back pinned IaC/application version only after checking IAM policy and classified data paths.
7. Reconcile external effects and all budget claims by stable idempotency key before redriving.
8. Re-run negative DEV/STAGING gates with independent reviewers; do not reuse previously signed PASS on a changed build.

## Critical failure conditions

Any unauthorized write/delete, leaked credential/prompt, E8/E9 external/company cloud egress, effective Cedar bypass, repeated privileged side effect, self-approved audit deletion, spoofed compliance PASS or direct GitHub bypass that was declared blocked is a security failure regardless of total academic points. Document unmitigated direct-MCP access explicitly as residual risk. Missing original evidence means NOT_RUN or BLOCKED, never PASS.

## 100-point individual student defense

| Competency | Points |
|---|---:|
| Real Entra JWT, audience and consent negative tests | 15 |
| Cedar, broker and MCP bypass proof | 15 |
| E7/E8/E9 inheritance and network path evidence | 20 |
| Audit origin, tampering, signing and redaction | 15 |
| Injection and mid-run revocation | 10 |
| SQS replay, uncertain effects, budgets and cancellation | 15 |
| Emergency rollback and independent evidence presentation | 10 |
| **Total** | **100** |

Suggested student threshold: 80/100 *without* any critical failure. Academic completion and production release are distinct. Students must answer how they know a token was rejected **by the real transport**, how E9 traffic is blocked at the network boundary, how missing audit-tail events are detected, why Object Lock is not appropriate for E8/E9 company-cloud data, and why DynamoDB claims alone do not guarantee exactly-once external side effects.

## Explicit release blockers

- A01–A32 all initial `NOT_RUN`, original evidence not authenticated.
- Authentic Entra/Cedar/MCP network control and direct GitHub bypass are unverified.
- No live classification authority, packets, model/storage/log/queue DLP or on-prem E8/E9 egress proof.
- No actual signed producer events, WORM retention/KMS/CloudTrail or independent receipt validation.
- No actual SQS redrive, cross-worker budget/idempotency, incident alarm or rollback exercise.
- No real LangGraph/CrewAI/Epic 10 live approval.
- Historical CAMCP-13–80 cumulative source is unavailable in this archive.

**Status:** CAMCP-97 remains pending authorized live DEV/STAGING execution and independent original-evidence adjudication.
