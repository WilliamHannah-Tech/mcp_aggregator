# CAMCP-26 — Entra Authentication Security Acceptance and CAMCP-3 Handoff

**State:** Source-ready, **NOT** live-authorized or production-ready.  
**Target:** CAMCP-2 identity epic acceptance; CAMCP-3 AgentCore Gateway target integration.  
**Principle:** An authenticated Entra user is not automatically authorized to invoke an MCP tool.

## 1. Offline acceptance

From `camcp-13/`, install dependencies in an isolated environment and run:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m scripts.camcp26_acceptance --out evidence/camcp26-offline.json
```

The acceptance script generates ephemeral RSA keys and synthetic Entra-style JWTs; it uses **no AWS / Entra credentials**. It validates the **CAMCP-24 verifier and CAMCP-25 entitlement gate together** and reports only scenario names, pass/fail results, and mode labels. Never interpret `OFFLINE_SIMULATED` as proof of AgentCore deployment or token verification against Entra signing keys.

Offline cases: valid delegated token; signature forgery; wrong tenant, issuer, audience and `azp`; expiry and `nbf`; absent API scope or role; app-only identity; incorrect version; missing subject object ID; wrong claim shape; missing token; stale-token entitlement change; sensitive forced refresh; emergency revocation; Graph timeout; emergency-store timeout.

## 2. Live security-test prerequisites

All of the following are required before live acceptance:

1. CAMCP-20 — actual single-tenant Gateway API application exists and the scope GUID / API URI is documented.
2. CAMCP-21 — roles exist and Enterprise Application `assignmentRequired=true`, and approved test-user principal assignments have been reviewed.
3. CAMCP-22 — separate public-client application exists; admin consent verified; a browser sign-in works with authorization code + PKCE.
4. CAMCP-23 — AgentCore Gateway with CUSTOM_JWT is deployed; issuer/audience/scope config is read back and verified.
5. CAMCP-24 — trusted verifier and `azp`/role enforcement are deployed within an **unbypassable** Gateway interceptor or IAM-controlled pre-tool adapter; clients cannot inject identity headers or fabricated principal JSON.
6. CAMCP-25 — live current-role reader and strongly consistent emergency revocation store are configured and tested; trusted tool executors refresh authorization on each invocation, including retries.
7. CAMCP-3 — a benign, no-privilege `whoami`/`health` MCP target exists solely for an integration test. Never attach a sensitive write target to test token acceptance.

### Live test matrix (all blocking)

| Case | Endpoint / condition | Expected | Evidence | Status |
|---|---|---|---|---|
| G01 | Signed token, approved tenant/API/PKCE client/scope/role | Benign target reachable | Sanitized HTTP status, request correlation ID | PENDING |
| G02 | Missing Authorization header | Deny before target | Request/status | PENDING |
| G03 | Bogus or tampered signature | Deny before target | Request/status | PENDING |
| G04 | Expired or not-yet-valid token | Deny before target | Request/status | PENDING |
| G05 | Wrong issuer or Entra tenant | Deny before target | Request/status | PENDING |
| G06 | Wrong Gateway API audience | Deny before target | Request/status | PENDING |
| G07 | Missing `MCP.Access` delegated scope | Deny before target | Request/status | PENDING |
| G08 | Correct JWT, unapproved `azp` client | Deny before target | Policy decision, request/status | PENDING |
| G09 | Correct JWT, no CAMCP app role | Deny before target | Policy decision | PENDING |
| G10 | App-only principal in delegated-user path | Deny before target | Policy decision | PENDING |
| G11 | Remove role; old still-valid access token | Deny after live role source observes removal and any allowed cache expires | Times: removal, Graph visibility, deny | PENDING |
| G12 | Emergency deny marker | Next invocation denied, including warm Lambda | Marker write/read + decision | PENDING |
| G13 | Graph reader unavailable | Deny; no stale privilege fallback | Error category, policy decision | PENDING |
| G14 | Revocation store unavailable | Deny; no exception bypass | Error category, policy decision | PENDING |
| G15 | Replayed/modified SQS or EventBridge identity data | No self-attested user accepted; reauthenticate/validate signed authorization envelope | Rejection and DLQ disposition | PENDING |
| G16 | Direct invocation of Lambda tool adapter (bypass Gateway) | IAM-denied or mandatory pre-tool check enforced | CloudTrail and runtime denial | PENDING |
| G17 | Admin role with no GitHub repository grant | Downstream access denied | Redacted downstream response | PENDING |
| G18 | Log / exception / SQS / tracing inspection | No bearer token, client secret, refresh token or raw high-classification prompt | Sanitized evidence review | PENDING |

**Caution:** You cannot generate an actual wrong-tenant signed token without a second test tenant. Where unavailable, mark as **BLOCKED** rather than falsely pass. Disable automatic authorization bypass and avoid sending raw malicious test tokens to real customer systems.

## 3. Propagation and revocation timing

`FreshnessGate` default role cache TTL is 30 s and maximum is 60 s, but this is **not** a guaranteed 30-second end-to-end revocation SLA. Entra directory propagation and Graph visibility add latency. Measure `T_assignment_changed`, `T_graph_reflects`, and `T_gateway_denies`. For emergency suspension, use a strongly consistent dedicated deny marker checked immediately before every tool call. Future Step Functions and SQS workers must do this too.

## 4. IAM / trust and asynchronous boundary

- Identity token acceptance is valid only after cryptographic signature, issuer, audience, lifetime and tenant checks.
- Entra `azp`, `scp`, and `roles` checks belong to a trusted verifier/policy boundary; an LLM, prompt, tool argument, user header, or SQS JSON must never assert a `VerifiedPrincipal`.
- After authentication, run the independent per-tool policy decision for each target, repository, user, operation and classification. Do not grant `MCP_Admin` blanket downstream access.
- SQS delivery is at least once; idempotency checks and per-attempt authorization are mandatory for state changes. Use a signed short-lived, audience-constrained job authorization envelope if identity needs delegation across asynchronous boundaries, or reauthorize under a separate explicitly scoped service principal. Never place the raw Entra bearer in SQS.
- Service-to-service tokens are not interchangeable with delegated-user identity. Reject `idtyp=app` for this flow.
- Apply `SourceArn`/`SourceAccount` restrictions on execution principals and lock down direct invocation routes. AgentCore front-door validation is not proof a caller cannot bypass the Gateway.

## 5. Sanitized acceptance evidence

Only record: gate ID, UTC test timestamp, expected/actual pass/fail, status category, pseudonymous correlation ID, nonsecret AWS resource ID (when allowed), redacted logs and name of the reviewer. Do **not** store full user OIDs, JWTs, authorization headers, access or refresh tokens, email addresses, client secrets, signing keys or classification-protected payloads.

Suggested evidence folder:

```text
evidence/camcp26-offline.json
# generated only in operator environment
# evidence/camcp26-live-review.json
# evidence/camcp26-gateway-negative-redacted.md
# evidence/camcp26-revocation-timing-redacted.csv
```

Live acceptance requires named security reviewer approval and evidence for all G01–G18, or explicit `BLOCKED` with rationale. There is no claim these tests have run in this source package.

## 6. CAMCP-3 handoff contract

**Identity input**: a raw Entra access JWT carried in the OAuth bearer header; never accept application-supplied unsigned claim JSON.

**Verified principal**: trusted `VerifiedPrincipal` from `src/identity/verified_principal.py`, with approved `azp`, tenant, API scope, signed roles and user object ID; raw token excluded from policy outputs.

**Fresh entitlement**: `FreshEntitlement` from `src/identity/entitlement_freshness.py`, with effective roles = signed JWT roles intersected with current assignments, emergency deny checked on every operation.

**Per-tool decision**: Agent II / Cedar policy must authorize each tool target with operation attributes, data classification and destination. On errors, unknown claims, no matching policy, unavailable role source or unavailable revocation store, deny.

**Gateway implementation**: CAMCP-23 CDK currently provisions a **target-free Gateway**. CAMCP-3 must create a harmless test MCP target and wire an enforced policy/interceptor or IAM-protected adapter BEFORE adding real tools. Ensure Gateway itself cannot invoke sensitive tools before the control is active.

**Downstream tokens**: GitHub authorization is independently managed by AgentCore Identity (or approved connector mechanism) with user delegation; do not forward the Entra bearer downstream.

**Audit**: publish a sanitized authorization decision with correlation ID, target, tool name, allow/deny, reason category, policy version and a non-reversible user pseudonym. Never log raw tokens.

## 7. Completion criteria

- [x] Synthetic offline negative-test harness, sanitized report, replay scenarios for freshness and emergency deny
- [x] Integration contract, live negative-test checklist, and security handoff documentation
- [ ] Live Entra application, PKCE login, AgentCore Gateway authentication verified
- [ ] CAMCP-24/25 integrated at enforced, non-bypassable pre-tool boundary
- [ ] All G01–G18 completed with sanitized evidence
- [ ] Security reviewer sign-off and Jira story transition
