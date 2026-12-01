# CAMCP-98 — Epic 11 Handoff and Release Hold

## Verified offline status

CAMCP-91–97 provided source-level threat harness, local RSA/JWT negative tests, data-egress decision contracts, signed audit manifest contracts, revocation/indirect injection/bypass negative contracts, in-process failure/replay simulation, and 32-gate independent evidence schema. CAMCP-98 adds a fixed 24-control operator readiness ledger, immutable-in-code 100-point student defense, hard-stop critical failures, and seven-gate operator handbook. The complete available-source regression is run locally; none of these tests authenticates enterprise cloud deployment.

## Epic 11 source/acceptance map

| Story | Source or deliverable | Production evidence still required |
|---|---|---|
| CAMCP-91 | `security_harness.py` | Original evidence with independently trusted signing identities |
| CAMCP-92 | `jwt_boundary.py` | Entra issuer/JWKS, real delegated consent/token exchange, Cedar ENFORCE |
| CAMCP-93 | `egress_boundary.py` | Actual E7/E8/E9 network, tool, provider, storage, log and fallback proof |
| CAMCP-94 | `audit_export.py` | Original service receipts, KMS/CloudTrail where permissible, WORM and on-prem E8/E9 audit controls |
| CAMCP-95 | `revocation_injection_bypass.py` | Real at-dispatch revocation and enterprise direct-MCP bypass prevention/accepted limitation |
| CAMCP-96 | `resilience_replay.py` | Durable cross-worker transactions, idempotent external effects, real alarms, provider and SQS drills |
| CAMCP-97 | `independent_acceptance.py` | 32 genuine DEV/STAGING original service receipts and out-of-band review |
| CAMCP-98 | `security_operator_handoff.py` | 24 operator controls; 100-point defense; independent change/release authorization |

## Acceptance gate ownership

32 original A01–A32 live security gates are defined in `src/security_acceptance.py` and mapped by `src/independent_acceptance.py`. CAMCP-98 retains them as a required upstream ledger, not as a new self-reported checklist that can be independently marked complete. The 24 operator checks cover Identity, Security, Data Governance, Audit, Resilience, FinOps and Cloud Platform. All start `NOT_RUN` in the attached example. Individual defense starts 0/100.

## Required release evidence (not provided here)

1. Approved DEV/STAGING environment, pinned source manifest and independent deployment receipts.
2. Real Entra issuer/JWKS JWT logs, current consent and audience-specific broker proof, Cedar DENY/PERMIT at outbound dispatch.
3. Actual MCP catalog/read-only tool dispatch with denied writes, direct GitHub MCP enterprise bypass control or documented limitation approved by Security.
4. Independent network telemetry, storage/log/queue/model/backup/telemetry receipts demonstrating on-prem restriction for E8/E9, including fallback failure.
5. Independently signed original audit event count/head, privacy redaction, protected retention/WORM and applicable KMS/CloudTrail, without off-prem E8/E9 export.
6. Fault-injection and disaster recovery, external provider effect reconciliation and durable cross-worker replay/quota enforcement proof.
7. Security, Identity, Data Governance, Cloud Platform, FinOps and release manager signoffs on original evidence and residual risks.
8. Restored original CAMCP-13–80 cumulative source merge and its independent regression (unavailable at packaging time).

## Explicit disposition

- **Documentation / offline source handoff: prepared.**
- **CAMCP-11 production acceptance: NOT RUN.**
- **CAMCP-98 live operator signoff: NOT RUN.**
- **Production authorization: BLOCKED.**
- Do not close CAMCP-11 or CAMCP-98 solely because local tests and academic grading pass.

## Next epic

CAMCP-12 should be scoped from its exact Jira epic description before creating stories. The unfinished live DEV/STAGING acceptance is retained as a dependency and release blocker even while the team proceeds with documentation and design work.
