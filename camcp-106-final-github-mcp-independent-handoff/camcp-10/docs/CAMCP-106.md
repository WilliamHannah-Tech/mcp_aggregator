# CAMCP-106 — Independent final GitHub MCP demonstration acceptance

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-106  
**Epic:** https://theowaf.atlassian.net/browse/CAMCP-12  
**Status:** OFFLINE ACCEPTANCE PREPARATION ONLY — no deployed resources, external writes, or independently authenticated live evidence. All release gates blocked.

## Mission and strict rules

Prove **real** user-authorized Entra browser login → AgentCore Gateway JWT authorizer → Agent II + Cedar original-principal policy → centrally brokered *user-bound* GitHub OAuth → official GitHub MCP. Demonstrate one explicitly approved tracked GitHub issue in an isolated, dedicated sandbox repository, and genuine zero-downstream-effect negative cases. Publish original signed provider and audit traces, plus a pinned Terraform review. This handoff does not grant permission to perform any remote write. A classroom demo is not a production certification.

**Invariants:** Existing CAMCP-61 and CrewAI specialists remain `/readonly`. The `create_issue` exception is a **distinct** human and Security-approved, narrowly scoped, single-use broker action; no generic repo write/PR/merge/delete. The authorized user, tenant, app, destination resource, exact arguments, approved repo, tool schema, Cedar revision and consumed claim must match at dispatch. The actual provider tool name/scope must be discovered from official metadata; earlier local names `issues:write` and `repo:read` are NOT provider scopes. No bearer tokens, prompts, PII, or secret Terraform content in logs. E7 company cloud/on-prem only; E8/E9 strictly on-prem for all routes, including logs/backups/retries.

## Reproducible offline preflight (no credentials)

Run from extracted `camcp-10` root:

```bash
export PYTHONPATH=.
python -m compileall -q src tests scripts
python -m unittest tests.test_camcp106_final -v
python -m unittest discover -s tests -q
python -m scripts.camcp106_final simulate --out evidence/camcp106-offline.json
python -m scripts.camcp106_final review \
  --manifest evidence/camcp106-final-ledger.json \
  --defense evidence/camcp106-student-defense.json \
  --security evidence/camcp97-live-bundle.json \
  --operator evidence/camcp98-operator-manifest.json \
  --out evidence/camcp106-readiness.json
```

The last command **must exit 2** and `release_ready=false` until an entirely separate deployment authority verifies evidence; even 28/28 PASS self-reports cannot alter this. `init` only for a *new* environment or when ledgers do not exist; existing evidence is never overwritten by `init`.

## Seven-gate LIVE DEV/STAGING lab (requires owner-approved isolation)

### Gate 1 — Identity, trust, source and approval preflight (F01–F04)

Create an approved disposable AWS sandbox account/region and demo GitHub repository. Save repo ID, short retention policy, current source commit/tree SHA256, release owner, exact Entra tenant/authority/client IDs, AgentCore endpoints and user-bound provider consent records. Authenticate original Entra user; prove inbound and outbound token audience separation. Record corporate owner + independent Security approval for **specific** create_issue title/body digest, expiry, invocation and repo; do NOT store tokens. Verify only read tools reachable for everyone else. Revoke and reapprove via formal workflow, never by editing test fixtures.

### Gate 2 — Real employee login and inbound Gateway (F05–F08)

Browser PKCE login with designated non-admin employee. Test genuine RSA-signed token, live JWKS and issuer rotation. Invoke real AgentCore Gateway approved read target; capture original request IDs, CloudTrail/observability trace, time, source identity and policy decisions. Negatives: wrong tenant, issuer, audience, client app, scope, expired/revoked user; prove no target invocation in original independently queried logs. Provider-specific `allowedClients` and Entra `azp`/`client_id` claim mapping **must be discovered**, not assumed.

### Gate 3 — User-bound OAuth and official target (F09–F12)

Establish authentic user-delegated OAuth (authorization code/OBO according to provider support), never client-credentials or inbound bearer passthrough. Verify the official GitHub MCP endpoint, TLS, synchronized provider tool schema, repository restrictions and actual GitHub permissions from original configuration. Revoke consent and demonstrate all new requests denied; probe managed/unmanaged device direct MCP bypass. independently inspect network, storage, queue, logs, telemetry and model routes for E7/E8/E9. Sensitive E8/E9 may **never** leak to company-cloud services even through debugging/fallback.

### Gate 4 — Single-use broker reservation and exact permission (F13–F16)

Use separate employee + Security approval. Verify the identity/tenant/repo/tool/argument hash/policy revision/TTL signed authorization. Dispatch only from central broker after fresh Cedar ENFORCE and consent check. Use a real durable conditional write datastore to reserve the approval, prove simultaneous Lambda/SQS deliveries cannot both consume it, and verify provider idempotency/reconciliation. A DynamoDB reservation ALONE does not guarantee GitHub exactly-once effects, especially on timeout. Quarantine unknown outcomes; don't blindly retry external writes. Capture original claim and reconciliation evidence.

### Gate 5 — Authorized tracked GitHub issue and malicious negative cases (F17–F21)

Only following separate explicit authorization, create **one** non-sensitive labelled demo issue in the allowlisted repo through the real route, NOT direct `gh`/personal PAT. Capture actual GitHub URL and independently query its provider issue ID/author/timestamp. Link original inbound Gateway trace, user-bound delegated OAuth binding, Cedar policy, broker reservation, MCP invocation, GitHub provider request ID, signed immutable audit anchor, original source revision and reviewer identity. Demonstrate invalid tenant/JWT, revoked consent at dispatch, Cedar outage, tool catalog injection, unauthorized write expansion and direct MCP bypass. Prove zero effects by correlating original Gateway + broker + GitHub provider inventories over the bounded incident window. A synthetic Ed25519 signature or hand-authored URL is not original provider proof.

### Gate 6 — Terraform review and recovery (F22–F25)

Fetch pinned safe IaC `.tf` files through official read-only GitHub MCP. Match source blob hashes and commit ID against GitHub. Run `terraform fmt -check`, `terraform validate`, and approved scanners in a disposable isolated sandbox with approved provider plugins. Agent II summaries must cite exact file/line/hash and independently supported resource semantics, never hallucinated CVEs. Comments/README/tool descriptions never confer authority. Optional issue creation requires a fresh *separate* approval through the above broker. Inject provider timeout, cancellation, network partition, queued redrive and stale principal; exercise DLQ, recovery, alarm, WORM/audit preservation and rollback. Confirm no unexpected external effects and unchanged E7–E9 egress.

### Gate 7 — Independent review, oral defense and release decision (F26–F28)

Preserve CAMCP-11 `A01–A32`, CAMCP-98 `O01–O24`, CAMCP-12 parent `F01–F20`, and CAMCP-99..105 story-specific live gates. For each new CAMCP-106 `F01–F28`, original service producer, out-of-band reviewer and separately trusted signer must be **distinct**, with authenticated original logs, current time and matching SHA256. Validate signer chain independently, retention/KMS/CloudTrail and WORM, issue state direct from GitHub, and original source SHA. Refuse certification for self-reported PASS, local demo keys, incomplete inventories or unavailable historical CAMCP-13..80 regression. Actual release authority decision must occur **outside** this source-only checker.

## Independently pinned operator catalog

The module pins exactly 28 final gates with source-story provenance and owners. `evidence/camcp106-final-ledger.json` is a **blank status ledger**, NOT an authenticated service receipt. `review_final` checks 28 structural rows, previous CAMCP-97 32 and CAMCP-98 24, plus student rubric; it always returns cloud and production assurance flags `false`. Source labels and receipt references can be forged by a local adversary, and their cryptographic validation belongs to a separately trusted evidence system.

## Student 100-point individual defense

| Defense topic | Points |
|---|---:|
| Entra identity, PKCE, Gateway auth and token audience | 15 |
| User-bound GitHub OAuth, official MCP catalog/scope | 15 |
| Cedar, original-user policy, atomic single-use write exception | 20 |
| Authentic GitHub receipt, provider/cross-system trace and immutable audit | 15 |
| JWT negatives, revocation, bypass, replay and poisoning | 15 |
| Terraform source/citations and E7/E8/E9 routing | 10 |
| Incident rollback and safe provider reconciliation | 5 |
| Individual architecture oral examination | 5 |
| **Total** | **100** |

Academic pass: >=80 points **and zero critical failures**. Automatic academic failure for unauthorized GitHub writes, failed pre-Gateway denial, E8/E9 egress, fabricated provider receipt, direct MCP bypass, token exposure, duplicate provider effects or fraudulent release claims. A perfect academic score does not produce security signoff.

### Twenty oral challenges

1. Explain issuer/audience/client/tenant/JWKS validation and key rotation. 2. Differentiate inbound Gateway access JWT from GitHub user OAuth. 3. Why cannot a system credential substitute for delegated user identity? 4. Prove consent revocation at actual dispatch. 5. Show Cedar ENFORCE rather than log-only. 6. Explain original principal preservation through an agent swarm. 7. Demonstrate exactly one approved `create_issue` operation. 8. Explain why an atomic claim is not exactly-once remote effect. 9. Show a bounded reconciliation after a provider timeout. 10. Independently verify a GitHub issue exists. 11. Establish its creator/trace without storing PII. 12. Detect forged local receipt and switched signer key. 13. Identify an uncontrolled GitHub MCP bypass. 14. Quarantine injected tool descriptions. 15. Show that Terraform comments lack authority. 16. Cite an actual line and blob hash for a finding. 17. Explain E7 vs E8/E9 network/log restrictions. 18. Reproduce SQS concurrent redrive controls. 19. Demonstrate rollback without destroying original audit. 20. Explain why self-reported 28/28 PASS cannot approve production.

## Incident troubleshooting and rollback

| Symptom | Evidence to obtain | Fail-closed response |
|---|---|---|
| Unwanted issue or PR appears | GitHub original issue/audit events; broker claim; OAuth grants | Disable broker write path and revoke user consent immediately; preserve original evidence |
| Entra JWT unexpectedly accepted | Gateway resource configuration, JWKS, issuer/audience/tenant claims | Disable target and fail all delegated tool dispatch pending validated fix |
| Revoked user still invokes tool | Cedar audit, broker source revision and original consent grant | Quarantine run, cancel queue redrive, remove outbound user authorization |
| Two GitHub issues for one approval | Original issue IDs, durable claim and retry history | Stop retries, reconcile provider originals; don't simply refund local quota |
| Unauthorized direct MCP works | Endpoint/network policy, device management, personal PAT grants | Contain bypass routes; classify severity; do not assert enterprise boundary is secure |
| E8/E9 logs reach cloud | CloudTrail/log delivery, queue, backup and model/provider sinks | Isolate route, preserve evidence on premises, halt sensitive job processing |
| Missing audit/export proof | Original receipts, signer trust chain, KMS/Object Lock configuration | Release hold even if user-facing demo appears successful |
| Incomplete historical source | Missing git tags/commits, dependency lockfiles, historical test suite | Restore and rerun before release authority grants production approval |

**Eight-step rollback:** (1) freeze releases; (2) disable write route and unapproved targets; (3) revoke affected consent and broker sessions; (4) stop new queue intake and quarantine unknown external outcomes; (5) isolate forbidden egress/network path; (6) preserve original logs and immutable receipts; (7) restore last independently reviewed configuration and validate all negative cases; (8) independent Security/Identity/Cloud/Audit/Privacy review before re-enabling operation. Never delete a tracked demo issue merely to obscure audit history. Use a transparent closed-state marker if authorized.

## Required evidence package and signoff

Provide source-tree digest, IaC deployment ID, approved repo ID, authorized user pseudonym, tool catalog SHA and source, original provider issues URL/ID, original Gateway/broker/Cedar audit identifiers, verified current scope and consent, negative provider zero-effect snapshots, offline regression SHA, full historic regression where recoverable, E7–E9 route captures, incident rollback logs, 32+24+20+28 gate reviews, per-story N/R/T live gates, individual student defense, signed producer/reviewer/signer identity chain and independent release authority note. Avoid placing credentials, raw tokens, prompts, private keys or customer code in this package.

**There is no production release path in this implementation.**
