# CAMCP-102 — Central policy broker and narrow GitHub issue-creation exception

**Audience:** SEIR / Central Agentic MCP advanced students; independent Security, Identity and Cloud operators.
**Jira:** https://theowaf.atlassian.net/browse/CAMCP-102
**Disposition:** Offline educational security-contract rehearsal only; no deployed broker, no actual GitHub issue, no credential lease, no provider-side approval consumption. All live gates NOT_RUN.

## Mission and risk boundary

CAMCP-12 eventually requires **one authorized tracked GitHub issue** created via Entra → AgentCore Gateway → Agent II/Cedar → original employee delegated OAuth → official GitHub MCP. Previous CAMCP-61 and specialists remain **read-only**. This ticket creates a narrow, separate `create_issue` approval contract, never a generic write permission or hidden escalation. The final issue must be explicitly approved by its original employee and an independent Security reviewer **before** any actual write. The present demonstration contains no network client and grants no execution permit.

### Reference architecture

1. Real Entra original employee logs in using authorization-code + PKCE and obtains a gateway-audience access token; gateway authorizer validates signature, issuer, audience, approved client and tenant.
2. Agent II invokes a signed, versioned Cedar `ENFORCE` decision with original principal, original consent, approved resource and exact action. Model output is always untrusted.
3. Protected broker independently re-reads authenticated identity, current consent, Cedar policy, OAuth grant, original delegated user, egress and approved MCP provider catalog. **Do not accept these from the agent.**
4. Every operation is read-only except a separately user- and Security-approved `create_issue` with immutable exact argument hash, tenant, user, repository, target, policy revision, expiry, and one-use idempotency key.
5. Real broker must atomically reserve this exception in a shared conditional store (e.g. DynamoDB conditional transaction) before outbound authorization, and enforce that the current token, Cedar policy, provider catalog, external scope and approval are still valid at actual dispatch. Bind target operation idempotency to external provider support or reconcile ambiguous responses. Claiming a record alone DOES NOT provide exactly-once GitHub effects.
6. Store correlated original producer and GitHub receipt evidence; redact raw access tokens, JWTs, user PII, private source and prompt contents. E8/E9 remain on prem across every log/queue/network hop.
7. Independent release owner verifies real cloud logs, approvals, network policy, direct MCP enterprise bypass controls, replays, Security signoff and rollback evidence.

## Seven-gate reproducible lab

### Gate 01 — Preflight and environments

Fork or extract cumulative source; use a dedicated disposable demo GitHub repository with an approved tenant, test employee, non-sensitive issue body, registered official MCP target and explicit independent Security approval. Use a separate STAGING account and Region where permitted. Confirm the historical source dependency inventory and pin source git revision. No secrets in .env files committed to a repository. *Proof:* approved asset inventory, operator/change authority, masked configuration, SHA256 of source and expected target.

### Gate 02 — Establish identity and trust chain

In DEV/STAGING, separately run CAMCP-99/100/101 identity test plans: actual Entra JWT verification, unique gateway and outbound audiences, registered Account/Region, user OAuth delegation, real GitHub provider scopes (do not deploy synthetic `issues:write` fixture names), certified provider/tool schema catalogue and Cedar `ENFORCE`. Verify user consent/revocation and wrong-subject negatives from original service logs. *Proof:* issuer and scope excerpts with token data redacted, signed gateway logs, policy revision.

### Gate 03 — Deny-by-default broker

Run only offline code first:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp102_broker -v
python -m scripts.camcp102_broker simulate --out evidence/camcp102-offline.json
```

Observe `READ_REVIEW_ONLY` for three read operations; create_issue with no approval, create_pull_request, delete_issue, merge_pull_request and admin_repo must be denied. No test should create a remote issue. *Proof:* unit test report, demo JSON and no-transport flags.

### Gate 04 — Explicit, one-use approved exception

In the synthetic harness, inspect `BrokerRequest`, `BrokerBoundary`, and protected `WriteApproval`. Require exact original employee, GitHub delegated user, tenant, repo, MCP target, catalog revision/sha256, provider `create_issue` tool, operation/invocation, canonical SHA256 of arguments, policy revision, consent, expiry and **both independent approval signature validity flags**. The offline flags are fixtures: do not use them as evidence of genuine signatures. Run wrong-approval, wrong-repo, changed-body, expired policy, changed tool and revoked-consent negatives. *Proof:* redacted exception record and rejection matrix.

### Gate 05 — Duplicate delivery and cross-worker challenge

Run 64 identical in-process calls through a single `LocalBrokerLedger`: exactly one `LOCAL_RESERVED_NO_DISPATCH` and 63 `DUPLICATE_NO_DISPATCH`. Review the deliberately failing cross-ledger test: two independent instances each reserve the same approval. Explain why an RLock in one Lambda worker DOES NOT serialize independent workers. In actual STAGING, implement a shared durable conditional claim, high-concurrency SQS redrive, capped budgets, strict key/claim binding, dead-letter quarantine and reconciliation when the remote result is unknown. **Do not send live GitHub writes until idempotent provider behavior and explicit user approval are established.** *Proof:* original DynamoDB/SQS events, per-worker logs, reconciliation signed by Reliability owner.

### Gate 06 — Live safe integration, faults and rollback

Under change approval, use delegated GitHub OAuth and official MCP target with an allowlisted disposable repository, non-sensitive issue body and authenticated original employee + independent Security approval. Confirm real-time Cedar/consent at outbound dispatch. Execute exactly the single approved `create_issue` through the protected broker. Capture GitHub issue URL/number from original provider response, trace and policy/audit correlation, and original approver signatures. Then demonstrate wrong issuer/audience, unauthorized employee, revoked approval, poisoned tool schema, wrong repo, replay, provider timeout/unknown and direct GitHub bypass (blocked or formally accepted as residual risk), with no unauthorized effects. On incident, stop dispatch, revoke credential/consent, disable exception, quarantine unknown claims, verify external issue state, preserve original evidence and use approved rollback only. *Proof:* original provider/gateway/Cedar/audit signatures, redacted screenshots and cloud immutable storage records.

### Gate 07 — Independent acceptance and 100-point individual defense

Complete B01–B18 and CAMCP-12 F01–F20 and CAMCP-11 A01–A32 against actual approved live services. Independent Security and Identity reviewers must authenticate original evidence and explicitly authorize a release; changing JSON PASS flags is NEVER release approval. Submit an individual 100-point architecture defense below. Review `camcp102-live-ledger.json` with the CLI; it deliberately exits 2 regardless of asserted PASS because it cannot establish external provenance.

## Acceptance matrix and required evidence

Use `python -m scripts.camcp102_broker init-live --out ...` for initial 18 NOT_RUN records (do not overwrite existing). Each live gate requires original producer service log/reference, independently authenticated issuer/signature, trace, environment, exact policy revision and reviewer signoff; not just an operator-entered PASS. The source-of-truth fixed B01–B18 catalog is in `scripts/camcp102_broker.py`. Production acceptance also depends on all previously outstanding Epic 11 and Epic 12 live controls.

## Troubleshooting and rollback

| Symptom | Operator response |
| --- | --- |
| Wrong `iss`, `aud`, `azp` or issuer key | Quarantine request, verify official Entra JWKS and correct Gateway authorizer; never relax accepted audience |
| Invalid consent/revoked employee | Deny before any outbound credential lease; invalidate delegated grant, retain audit evidence |
| Cedar log-only or failed decision | Stop dispatch; set ENFORCE, investigate policy revision and original principal |
| Unrecognized MCP tool or changed schema | Pin authenticated tools/list and exact provider schema; deny stale catalogue; manual reviewed sync |
| Expired/mismatched write approval | Deny; require new user and Security approval for exact request; no automatic reapproval |
| Duplicate SQS delivery | Return prior **non-executing** claim or provider receipt; never blindly repeat write |
| Unknown provider result | Quarantine, inspect real GitHub issues using read-only service and reconcile before any retry |
| Cross-worker double claims | Disable all write paths; fix shared conditional transaction and target-side idempotency; independently rerun concurrency proof |
| Suspected direct MCP bypass | Revoke credential, disable provider target and enforce enterprise OAuth/device/network boundary; document residual unmanaged-device risk |
| E8/E9 data to cloud or third-party | Stop, quarantine, preserve log, incident escalation and data-governance assessment |

**Rollback order:** 1) declare incident; 2) disable issue exception and new reservations; 3) revoke user-bound grant and invalidate broker cache; 4) stop SQS redrives and affected worker, preserve original logs; 5) quarantine unknown outcomes; 6) reconcile GitHub provider issues without destructive automatic rollback; 7) review Cedar, identities, egress, billing and immutable audit evidence; 8) obtain independent Security/Identity/Cloud signoff before re-enabling.

## Individual 100-point oral defense

| Area | Points |
| --- | ---: |
| Original user identity, gateway JWT and tenant proof | 15 |
| Cedar decision, consent and broker enforcement at dispatch | 15 |
| Outbound delegated GitHub OAuth, audiences and authenticated MCP catalog | 15 |
| One-use employee/Security approval, canonical arguments, read-only isolation | 20 |
| Idempotency, message dedup, unknown outcome, cross-worker transaction | 15 |
| E7/E8/E9 safety, audit provenance and data redaction | 10 |
| Revocation, prompt injection, bypass, incident rollback | 5 |
| Individual oral explanation and independently sourced evidence | 5 |
| **Total** | **100** |

Pass threshold 80/100; independent release signoff is separate. Automatic critical-failure: treats model-provided approval as authority; uses app-only GitHub credentials; expands CAMCP-61 read-only rights; claims global exactly-once based on RLock; treats forged/self-reported PASS as cloud evidence; logs real JWT/private material; bypasses E8/E9 rules. Student must explain: why atomic claim isn't provider exactly-once; how to reconcile timeout-after-write; what to do when policy revokes during claim; how approval signature binds canonical args; why GitHub OAuth permissions differ from the synthetic fixtures; and how to independently prove no direct MCP bypass.

## Release hold

This module intentionally has **no real GitHub issue write**, no approved production token, no durable claim, no real signature verification of approvals, no actual Cedar/Gateway invocation or cloud logs. `LOCAL_RESERVED_NO_DISPATCH` is a simulated reservation, not authority to execute. Its fixed false fields must remain false. The story stays To Do until independently reviewed DEV/STAGING gates.
