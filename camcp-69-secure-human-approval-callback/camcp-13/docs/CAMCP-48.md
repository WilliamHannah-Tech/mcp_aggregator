# CAMCP-48 — MCP-to-MCP principal, tenant and scope isolation

**Status:** Reference implementation and synthetic offline security tests. **NOT deployed.** No live AgentCore Identity credential broker, Entra, GitHub, DynamoDB IAM, target invocation or network egress was tested.

## Objective

An enterprise MCP client can express **intent** (`target_id`, operation reference and scopes), but it must never choose its tenant, user/workload identity, OAuth token, trust-registry entry, OAuth provider, audience, grant, or previously approved decision. Every invocation/retry must independently retrieve current user authorization, strongly consistent target approval, approved Gateway binding, and a credential association for the exact tenant **and** principal **and** target.

## Trust flow

```text
Untrusted MCP intent ─────────────┐
                                   ↓
Protected executor/worker ────── Current principal and emergency deny
                                   ↓
                           CAMCP-43/44 protected registry
                                   ↓
                           CAMCP-47 Gateway binding
                                   ↓
                           AgentCore Identity association receipt
                                   ↓
                           CAMCP-48 exact identity/scope intersection
                                   ↓
                           Non-executable plan (offline only)
                                   ↓
                           Future IAM-isolated credential broker + network dispatcher
```

The source interface `ProtectedIsolationSource` is a **Python Protocol**, not a security capability. Production adapters must be constructed internally by trusted Lambda runtime code, must independently authenticate the principal, and must not be swappable by the client or a queue payload. The OAuth access token and refresh token must remain in the AgentCore Identity vault.

### Principal and grant invariants

- `USER` requires `DELEGATED_OAUTH`, registry allowlisted user ID and a current **user-specific** consent association.
- `WORKLOAD` requires `SERVICE_OAUTH` with separately authorized service identity. This path cannot be entered after a delegated flow fails.
- The exact tenant, target, principal, association, provider ARN, grant, registry revision and audience must match; scopes are the intersection of target, Gateway binding, credential association and requested scopes.
- A valid request with no current entitlement, stale authorization (local maximum 30 seconds), emergency revocation or dependency error is denied.
- Issuance metadata is **not token validation**. Actual downstream OAuth issuer/audience/signature/scope checks and credential vault user isolation must be tested separately.
- No inbound Entra JWT is forwarded downstream; no user identity or bearer credential is present in `IsolatedCallPlan`.
- `IsolatedCallPlan.execution_permitted_by_this_plan` is always false. Do not use it as an execution grant.

## Seven student gates

**Gate 01 — Baseline.** Extract cumulative ZIP; `python -m pip install -r requirements-dev.txt`; `python -m unittest discover -s tests -q`.

**Gate 02 — Client input boundary.** Read `DownstreamIntent`; prove identity, endpoint, provider ARN, token and decision fields are rejected as unexpected.

**Gate 03 — User-specific vault association.** Verify `(tenant_id, principal_id, target_id, grant, provider_arn)` matches trusted source data. Simulate two users from same tenant and demonstrate no cross-user credential reuse.

**Gate 04 — Tenant and audience.** Simulate cross-tenant registry/credential substitution and wrong downstream audience. Expect constant `DOWNSTREAM_TRUST_DENIED`.

**Gate 05 — Current revocation and scope.** Simulate emergency deny, expired consent, removed entitlement and requesting `repo` when only `read:user` is allowed; all denied.

**Gate 06 — Retrying and outage behavior.** Re-run after changing the trusted principal to revoked; both fresh authorization and registry reads are required per call. Simulate Graph/DynamoDB/Identity broker outage. Queue consumers must not accept enqueue-time grants.

**Gate 07 — Evidence and architecture defense.** Run `python -m scripts.camcp48_isolation_demo --out evidence/camcp48-offline.json`; explain the IAM trust boundaries and why the synthetic result does not certify AWS credential isolation.

## Mandatory live acceptance (not performed)

| ID | Required proof | Expected |
|---|---|---|
| L01 | Real Entra-approved delegated user A + GitHub OAuth A | Scoped success |
| L02 | User B tries user A's provider association | Deny |
| L03 | Tenant B tries tenant A target and token | Deny |
| L04 | User A removed from effective roles while token still valid | Deny on next authorization |
| L05 | CAMCP-30 emergency deny marker written | Deny without waiting for OAuth expiry |
| L06 | GitHub consent revoked or token expires | Deny; no app-only fallback |
| L07 | Scopes expanded beyond approved `read:user` | Deny |
| L08 | Wrong OAuth audience/issuer/provider ID | Deny downstream |
| L09 | A disabled/changed CAMCP-44 registry record | Deny fresh invocation |
| L10 | SQS replay after revocation; IAM direct target invocation | Deny independently |
| L11 | Simulated Graph, DynamoDB and Identity outage | Fail closed |
| L12 | Real CloudWatch logs and network capture | No bearer, client secret, JWT or cross-tenant data |

## Production engineering gaps

1. Deploy IAM-scoped, independently authenticated `ProtectedIsolationSource` adapters and a tenant/subject-scoped AgentCore Identity broker. Python types and in-memory receipts are not proof of authentication.
2. Perform a strongly consistent registry reread, independent current-role/Graph and DynamoDB emergency-deny recheck on every sensitive call and retry. The 30-second freshness ceiling is a local check, not a guarantee of Graph propagation.
3. Bind credentials to a verified workload or user at token acquisition **and** destination invocation. Independently validate downstream JWT access token issuer, audience and actual scopes; user-bound association metadata is insufficient.
4. Bind the authorization digest to actual immutable transformed request payload bytes before sending, protect queue jobs with durable transaction/idempotency, and reauthorize at execution time.
5. Pin TLS endpoint and network route; disallow redirects and SSRF/DNS rebinding. Confirm IAM role scoping and target-level bypass protections.
6. Use a keyed pseudonymization scheme (CAMCP-42) for log identity references; do not log raw IDs or reusable unsalted identifier hashes. Emit only sanitized policy decision metadata and independently retained audit evidence.
7. Complete CAMCP-49 live negative test suite and CAMCP-50 operator defense before approving the epic.

## Interview defense questions

1. Why must the Entra identity not be forwarded as the downstream GitHub credential?
2. How does a downstream OAuth token differ from a Gateway JWT? Which resource validates its audience?
3. Why is `tenant_id` absent from the client-provided `DownstreamIntent`?
4. What prevents user B in the same tenant from reusing user A's GitHub OAuth consent?
5. What happens when a queued operation starts after the requester is revoked?
6. Why doesn't a signed IAM role or immutable Pydantic model by itself prove cross-tenant isolation?
7. Can client-credentials be a fallback when an employee's consent fails? Why not?
8. What additional mechanism prevents DNS or direct-target bypass despite matching metadata?

## Handoff

CAMCP-49 executes live revocation, token audience, consent lifecycle, negative-bypass and resilience cases. CAMCP-50 consolidates incident response, IAM/network reviews, evidence and student defense.
