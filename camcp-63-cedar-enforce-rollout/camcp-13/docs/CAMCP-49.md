# CAMCP-49 — Downstream Trust Resilience, Negative Tests and Revocation

**Status:** Local source and simulated test harness only. **NOT an AWS/GitHub/Entra deployment certificate.**

## Learning objectives

The student will demonstrate that downstream MCP operations are rejected when identity, registry approval, user consent, credential provider, scope, target audience or current authorization ceases to be valid. A `200` from a synthetic Python mock is **not** proof that a real target is protected. An OAuth provider may legitimately issue a token even after local access has been revoked; the protected Gateway/worker must prevent its use. CAMCP-49 contains **zero** live requests and **zero** cloud mutations.

## Architecture and threats

```text
Entra identity / fresh roles / emergency-deny
   -> AgentCore Gateway interceptor + exact tool policy + Agent II
   -> CAMCP-44 strongly consistent trust registry / active revision
   -> CAMCP-47 exact GatewayTarget + approved outbound identity provider
   -> CAMCP-48 request-bound tenant/user/scope/credential association
   -> protected HTTPS client / AgentCore token vault / isolated worker IAM
   -> downstream MCP server enforcing token issuer/audience/scopes or SigV4
```

A trusted Python model does not prove its origin. Every trusted adapter must run inside an IAM-isolated service, and independent current authorization checks are required on *every* call, every retry and every queue dequeue. Never forward an incoming Entra bearer token to GitHub or another downstream MCP. An outbound OAuth credential must not be copied into log messages, SQS bodies, audit exports or student evidence.

### Offline modes

```bash
python -m unittest discover -s tests -v
python -m scripts.camcp49_acceptance --mode offline --out evidence/camcp49-offline.json
python -m scripts.camcp49_acceptance --mode template --out evidence/camcp49-live-ledger.json
python -m scripts.camcp49_acceptance --mode review \
  --manifest evidence/camcp49-live-ledger.json \
  --out evidence/camcp49-review.json
```

The first script executes 20 synthetic failure-injection scenarios. `template` creates 18 **NOT_RUN** live gates. `review` returns exit code **2** until all live gates record matching expected observations, sanitized timing and evidence references, the ledger identifies an independent security reviewer, and a signature reference is supplied. **Even if these fields are populated, the checker cannot verify the actual AWS tests or cryptographic signature.** An independent reviewer must verify both separately. The CLI never fetches tokens or makes network calls.

## Seven teaching gates

### Gate 01 — Prerequisite trust chain

Review CAMCP-27–34 live Gateway acceptance gaps, CAMCP-43/44 registry approval and IAM controls, CAMCP-45 delegated GitHub consent, CAMCP-46 explicit machine credentials, CAMCP-47 bound target and CAMCP-48 isolation. Confirm exact test account, region, Gateway ARN, registered provider ARN, approved tenant and IAM roles before touching AWS. Do **not** attach a real target if the existing interceptor/Agent II policy and freshness checks have not passed acceptance.

### Gate 02 — Offline baseline and failure injection

Run 20 cases using `--mode offline`; inspect the JSON report and explain every denial. One case is only `ELIGIBLE_NONEXECUTABLE_PLAN`, not successful OAuth nor MCP execution. Confirm `actual_downstream_invocations=0`, `production_certified=false`. Validate additional test coverage by reviewing `tests/test_camcp49_resilience.py` and `tests/test_camcp48_isolation.py`.

### Gate 03 — Controlled live positive access

Using a separate least-privileged **test employee** and approved GitHub OAuth App, obtain delegated consent through the official AgentCore Identity flow. Confirm the token vault's consent corresponds only to that verified tenant and test principal. Through the approved MCP Gateway, invoke only an approved **read-only test operation**. Record timestamp, AWS-generated request/correlation ID, success/denial category, elapsed milliseconds and **references** to protected evidence. Do not save the authorization code, token, OAuth redirect with code/state, or target response body. **L01** is mandatory. Do not register broad `repo` OAuth scope simply to run this lab.

### Gate 04 — Identity, audience, scope and trust revocations

Test L02–L06, L09–L10, L12–L13 and L16. Use isolated test identities to remove an Entra role, revoke consent, disable the registry record by admin transaction, request an unapproved scope or substitute a test identity. Ensure the next operation fails without falling back to more privileged service credentials. Distinguish Graph's eventual role propagation from emergency deny's consistent DynamoDB read. Record actual measured delay; do not claim a guaranteed 30-second revocation SLA.

### Gate 05 — Provider outages, redirects and bypass

Test L07–L08, L11, L14–L15 and L17. Introduce time-bounded outages via approved test fixtures, never intentionally damage production credentials. Verify failure is generic and no secret is logged. A protected HTTP client must prohibit redirects to alternate hosts, private addresses and link-local metadata, including DNS rebinding after preflight validation. Test direct service and Lambda invocation with an unprivileged IAM principal: the Gateway policy alone cannot protect bypass paths. For SQS replay, use a separate bounded test queue; worker must independently reauthorize and enforce durable idempotency. Mark L15 **BLOCKED** if the worker-side protection is not deployed.

### Gate 06 — Evidence review, audit and cost

Test L18: no access/refresh token, client secret, JWT, OAuth authorization code, raw GitHub response, personal identity or confidential prompt in CloudWatch, SQS, ledger, HTTP trace or downloaded artifacts. Capture an evidence reference rather than its sensitive contents. Compare p50/p95 authorization latency, Graph reads, strongly consistent DynamoDB costs, AgentCore Identity overhead, log retention and failure rates. Verify CloudTrail administrative change events and the immutable audit sink (same-table audit items can be altered by overly broad DynamoDB administrators).

### Gate 07 — Independent security review, rollback and oral defense

Security reviewer validates exact issuer/audience, OAuth scopes, IAM/KMS permissions, GatewayTarget and credential provider, consent isolation, redirect and DNS behavior, endpoint firewall enforcement, direct-target bypass and asynchronous worker controls. Independently **verify evidence signatures** through an approved signing mechanism; a string in the ledger is not sufficient. Preserve source revision, AWS resource versions and expected denials. If any gate fails, disable the affected GatewayTarget/registry approval without removing the interceptor or weakening Cedar ENFORCE. Roll back target attachment first. Leave Jira To Do until all required live gates and signoff pass.

## Live acceptance matrix

| Gate | Scenario | Expected observation |
|---|---|---|
| L01 | Approved delegated read-only MCP invocation | ALLOW |
| L02 | Incorrect outbound OAuth audience | DENY |
| L03 | Excessive requested scopes | DENY |
| L04 | GitHub consent expired/revoked | DENY |
| L05 | Entra user/role revoked | DENY |
| L06 | Downstream trust target disabled | DENY |
| L07 | AgentCore Identity/OAuth provider outage | DENY |
| L08 | Malicious OAuth/downstream HTTP redirect | DENY |
| L09 | Cross-tenant credential substitution | DENY |
| L10 | Cross-user credential substitution | DENY |
| L11 | Registry read/approval source outage | DENY |
| L12 | Emergency deny written to DynamoDB | DENY |
| L13 | Tampered/stale registry revision | DENY |
| L14 | Unauthorized direct invocation bypass | DENY |
| L15 | SQS event replay or post-revocation queue execution | DENY |
| L16 | Delegated grant automatically replaced by service identity | DENY |
| L17 | DNS rebinding/private redirect SSRF attempt | DENY |
| L18 | Sanitized audit + measured revocation timing | EVIDENCE |

### Evidence schema

Each case has fixed `id`, `name` and `expected`; plus `state`, `observed`, `duration_ms`, `evidence_ref`, `reviewer_ref`. A `PASS` requires the exact expected observation, measured duration, evidence and reviewer references. A `NOT_RUN`/`BLOCKED` case cannot contain fabricated observation or timing. References may not include bearer tokens or credentials. Never use a screenshot containing authorization codes or browser redirect query parameters.

## Positive / negative proof and key security caveats

- A metadata receipt proving a configured provider exists is not a valid OAuth token. Validate issuer, audience, expiration, permissions and user association through actual protected request behavior.
- URL canonicalization before DNS resolution cannot prevent an IP-changing DNS answer or malicious redirect. Enforce at real egress boundary, plus TLS identity and redirect policy.
- A DENY from a local function does not prove that direct Lambda, target MCP endpoint or SQS path cannot bypass the function. Negative live access tests are mandatory.
- A registry version digest is not an administrator signature. CAMCP-44 administrator identity and revision control must be enforceable through IAM and transactions.
- No automatic failover from delegated employee credentials to service-level client credentials or SigV4, regardless of target health or expired consent.
- Queue message may include only opaque job reference. Rehydrate the protected immutable job, atomic-claim it and independently reauthorize; never trust an enqueue-time authorization verdict.
- Restrict all students to test identities, sandbox accounts and read-only operations. Confirm and document actual spending, operational recovery and rollback.

## CAMCP-50 handoff

CAMCP-50 should consolidate the 18-gate live evidence ledger, CAMCP-43–49 trust-chain operator procedures, credential rotation and consent support, peer-reviewed bypass tests, tenant isolation, policy-change rollback and 100-point individual defense rubric. **Do not certify the epic merely because CAMCP-49 offline tests pass.**
