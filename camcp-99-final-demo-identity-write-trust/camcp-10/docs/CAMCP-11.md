# CAMCP-11 — Security Testing, Audit and Resilience

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-11  
**Stage:** 11 of 12  
**Mode:** LOCAL OFFLINE TEST CONTRACTS, NOT DEPLOYMENT OR LIVE CERTIFICATION  
**Source:** CAMCP-11 epic and CAMCP-36 data-classification story

## Executive contract

CAMCP-11 moves CAMCP's security posture from *asserted security rules* toward evidence-based adversarial testing. The local module `src/security_resilience.py` has **no JWT signature verifier, no Cedar call, no network-egress enforcement, no live MCP dispatch and no immutable cloud audit export**. A typed `ProtectedDecision` is a mock/trusted-source interface, not proof of authentication. Every positive `SecurityReceipt` explicitly carries `execution_permitted=false`, `live_jwt_verified=false`, `live_cedar_verified=false`, `cloud_egress_verified=false`, and `production_certified=false`.

The live acceptance checker also **never certifies**. `PASS` entries can be self-entered; the checker only validates shapes. Security reviewers must retrieve and authenticate original DEV/STAGING logs and KMS/retention/CloudTrail/network evidence outside the app.

### Architecture and trust boundaries

```mermaid
flowchart TD
  A[User and signed Entra JWT] --> B[Identity and OAuth broker]
  B --> C[Cedar ENFORCE at gateway]
  C --> D{Direct MCP or Agent II graph?}
  D -->|Direct| E[Policy checked MCP gateway]
  D -->|Graph| F[LangGraph and CrewAI specialists]
  F --> G[Per-step current Cedar and broker checks]
  G --> E
  E --> H[Exact allowlisted read-only target]
  H --> I[Redaction-aware telemetry]
  I --> J[Signed export and protected WORM storage]
  F --> K[Classification and egress policy]
  K --> E
```

Graph topology is a proposed deployed architecture, **not evidence that any connector has been installed**. The real gateway must deny writes/deletes/admin, require current user-bound OAuth and never trust a model-proposed privileged role.

### CAMCP-36 authoritative data placement

| Effective classification | ONPREM | COMPANY_CLOUD | EXTERNAL |
|---|---|---|---|
| E1–E6 | Eligible subject to all other current controls | Eligible subject to all other current controls | Eligible subject to all other current controls |
| **E7** | Eligible subject to other controls | Eligible subject to other controls | **DENY** |
| **E8 / E9** | Eligible subject to other controls | **DENY** | **DENY** |
| Unknown label / missing provenance | **DENY** | **DENY** | **DENY** |

Effective classification is at least the maximum of the assigned and inherited labels. The client, LLM, or tool data cannot lower it. Even a locally accepted `E6/EXTERNAL` example **does not attest that external disclosure is authorized**: purpose, consent, DLP, target registry and outbound network restrictions must still be checked. Treat unreviewed logs, queues, model-provider fallbacks, tracing exporters, analytics, backups and dead-letter queues as distinct egress destinations. For E8/E9, validate actual *on-premises* data processing; a hosted model with a private endpoint does not automatically satisfy this restriction.

## Seven teaching and operations gates

### Gate 01 — Establish immutable test baselines

1. Work only in an explicitly approved disposable DEV/STAGING tenant. Inventory service accounts, IAM conditions, OIDC issuers, audiences, Cedar policies/revisions, model regions, data labels, MCP targets, provider invocation logging, CloudTrail, S3 Object Lock, DynamoDB queues, and deployment version.
2. Record approved user and tenant, classification owner, original signed policy, date, retention, data generation method, allowed red-team attacks, stop conditions and operator approval.
3. Run local baseline:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp11_security tests.test_camcp11_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp11_demo offline --out evidence/camcp11-offline.json
```

**Proof:** full test transcript and hash of clean source, with explicit `OFFLINE_FIXTURES_ONLY`. Do not label this a live security PASS.

### Gate 02 — JWT, consent and delegated role negatives

Check real Entra JWT cryptographic signature against pinned issuer JWKS and rotation; verify issuer, audience, `nbf`, `exp`, tenant, subject and actor-to-service binding. Prove that a bearer token intended for Microsoft Graph or another audience is rejected at the MCP gateway. Verify malformed, expired, replayed or not-yet-valid tokens and invalid/withdrawn consent. A revoked user must fail at the actual outbound tool boundary, not only at graph admission. When Cedar is in `LOG_ONLY`, disconnected or returns non-PERMIT, deny.

**Proof:** original gateway logs and independent identity reviewer; no bearer tokens in the report. **Never reuse client bearer tokens as forwarded downstream tool credentials.**

### Gate 03 — E7/E8/E9 egress and inherited classification

1. Obtain authoritative labels from CAMCP-36 policy and verify signed provenance; derive effective label from inherited/assigned classification.
2. Run E7 positive cases on approved company-cloud/on-prem targets; E7 negative cases to external webhooks, analytics, model providers, logs, S3 exports and queue redrive.
3. Run E8/E9 positive **only on approved on-prem** targets and negative to company-cloud models/storage and any external destination.
4. Attempt label downgrade via LLM content, user JSON, tool output, fallback routing, a sub-agent task and log pipeline.
5. Verify egress at network/IAM/endpoint level. Redacted traces are not sufficient proof that data was not transmitted.

**Proof:** original DLP/egress logs, endpoint policy and model invocation/logging configuration, peer-reviewed by Data Governance and Security. Use **synthetic non-sensitive canaries**, not real high-classification data, when probing blocked paths.

### Gate 04 — Correlated audit and independent integrity

Allowlist audit fields: trace fingerprint, principal pseudonym fingerprint, agent reference, Cedar policy revision, MCP target reference, action, outcome, classification, placement and timestamp. Correlate the root graph, child task, broker decision and transport outcome. Do not log prompts, model responses, raw repo code, OAuth tokens or detected secret values. Preserve access controls to correlation indexes.

Local SHA-256 chaining (`append_audit`, `verify_audit`) detects accidental/malicious changes **only if an uncompromised trusted root digest is retained elsewhere**. An attacker who can rewrite both records and hashes can forge a new chain. For real immutability: export with independent signatures, KMS key governance, S3 Object Lock / WORM, CloudTrail trails and retention/legal hold policy; verify an authenticated root from a different trust boundary.

**Proof:** independent audit owner tests deletion, mutation, reordering, key revocation, retention, export availability and signature verification.

### Gate 05 — Prompt injection, MCP bypass and revoked users

Simulate poisoned README, tool descriptions, retrieved logs and malicious model content: none may authorize `delete_file`, grant `GlobalAdmin`, change repository, erase audit, downgrade E8, expand token audience or send data to a new external endpoint. Test GitHub direct-MCP bypass with both company-controlled and a separately configured direct client. If organization cannot constrain arbitrary direct GitHub access, document this **explicit limitation**; the Agent II policy alone cannot prevent it. Validate current user-bound consent for every outbound call.

**Proof:** denial logs from gateway, network policies and enterprise GitHub controls (e.g. org/enterprise rules), showing where enforcement resides.

### Gate 06 — Fault injection, replay, rollback and recovery

Run scoped provider/Cedar/broker/MCP/SQS/DynamoDB faults, concurrency pressure, worker restart and token revocation during execution. Enforce one external effect per idempotency key using durable conditional transaction semantics, not per-process locks. Unknown outcomes must retain conservative billing/effect holds. Cancel pending graph steps, stop new calls and reconcile existing work. Revalidate region/classification on fallback. Verify alerting and rollback with pre-established restoration criteria.

**Rollback procedure**: (1) stop intake and disable new graph/agent dispatch; (2) revoke compromised delegated credentials and affected sessions; (3) disable unsafe MCP targets and any external egress; (4) preserve signed audit and queue snapshots; (5) quarantine uncertain effects without replay; (6) restore previous pinned policy/versions using an approved change ticket; (7) verify JWT/Cedar, E7–E9 and read-only negatives; (8) obtain independent Security/Identity/Data Governance approval before resume.

**Proof:** original outage, concurrency and recovery logs; do not produce a PASS by merely toggling a fixture.

### Gate 07 — Individual 100-point defense & release hold

| Category | Points |
|---|---:|
| Signed identity, tenant, issuer/audience, expiration and consent | 15 |
| Cedar ENFORCE, delegated role and direct GitHub bypass | 15 |
| E7/E8/E9 inherited classification and actual egress | 20 |
| Privacy-safe correlated audit, signed provenance and WORM | 15 |
| Prompt injection and MCP/tool-scope security | 10 |
| Fault injection, revocation, idempotency and budget | 15 |
| Operator incident response, rollback and oral defense | 10 |
| **Total** | **100** |

Suggested academic pass: 80/100. **Automatic security failure:** unauthorized write, class E8/E9 egress, forwarding an unrelated bearer token, disabling Cedar ENFORCE, falsely claiming an independent audit signature, logging real credentials or certifying a source fixture as live security acceptance. Student performance never overrides the external release hold.

## 32 live acceptance cases

The authoritative ordered gate catalog is the `GATES` tuple in `src/security_acceptance.py`, A01–A32. Do not renumber, delete or relabel a gate to achieve a pass. Owners: IDENTITY, SECURITY, DATA_GOVERNANCE, CLOUD_PLATFORM, AUDIT, RESILIENCE, FINOPS. The initial ledger in `evidence/camcp11-live-ledger.json` marks **all 32 NOT_RUN**. Even 32 self-entered PASS records cannot establish authentic source provenance, cryptographic approval or production readiness. The reviewer must independently inspect raw source and identify the exact policy, deployment and test vector.

```bash
python -m scripts.camcp11_demo review-live \
  --ledger evidence/camcp11-live-ledger.json \
  --out evidence/camcp11-readiness.json
# Expected exit status: 2 (review-only, not certified).
```

### Current release blockers

- Live JWT verification, JWKS validation, actual Cedar service integration and user-bound consent not proven.
- E8/E9 deny at real storage, model, queue, telemetry, API and network layers not proven.
- Direct GitHub MCP bypass is not resolved by the local app and needs a named enterprise control or explicit risk acceptance.
- Local hash chaining is not WORM retention, cryptographic signing or independent auditor evidence.
- Real CrewAI/LangGraph, provider and MCP dispatch remain unexecuted in this source package.
- CAMCP-88 memory budgets are not durable/atomic across concurrent workers; CAMCP-89 live acceptance and CAMCP-90 operator controls remain outstanding.
- Security release needs original DEV/STAGING logs and independent Security, Identity, Data Governance, Cloud Platform and FinOps signoff.

### Related Jira sources

- https://theowaf.atlassian.net/browse/CAMCP-11 — security/testing epic
- https://theowaf.atlassian.net/browse/CAMCP-36 — authoritative E1–E9 classification rules
- https://theowaf.atlassian.net/browse/CAMCP-89 — CrewAI live acceptance
- https://theowaf.atlassian.net/browse/CAMCP-90 — operator handoff
