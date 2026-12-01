# CAMCP-25 — Entitlement Freshness and Revocation

## Purpose
Entra JWT app-role claims can remain valid after an administrator changes an assignment. The cryptographically valid token is not proof of **current** entitlement. CAMCP-25 creates a current-role authorization component, designed to run *after* CAMCP-24 signature verification and *before every MCP tool call*.

**Current status:** source-only. No Graph credentials, live Entra access, DynamoDB revocation adapter, AgentCore interceptor, or AWS deployment is present. This module does not protect an existing Gateway until installed at an unbypassable trusted interface.

## Rules
1. CAMCP-24 first verifies the raw signed Entra access JWT and creates `VerifiedPrincipal`. Never consume unauthenticated claims or a principal supplied by the client or SQS.
2. A trusted emergency-revocation reader checks a strongly consistent shared deny marker on **every** authorization, including on warm caches. Unavailable marker store -> deny.
3. Query live Entra app-role assignments through a dedicated, protected Microsoft Graph service identity. Cached role state lasts at most 30 seconds by default (configurable 0-60 seconds); every sensitive action forces a fresh Graph read. Graph failure -> deny.
4. Compute `effective_roles = JWT_claimed_roles INTERSECT live_assigned_roles`; do not union. Newly added permissions cannot take effect using an old JWT.
5. Agent II/Cedar must still enforce tool-specific actions, repository scope, data classifications and E8/E9 routing rules. Entra app roles are inputs, not a replacement for policy.
6. In-flight Step Functions or SQS retries must reauthorize immediately before side effects; idempotency and explicit cancellation require follow-up integration.

## Honest revocation service-level objective
- Emergency deny: from the next pre-tool check after the strongly consistent revocation-marker write; already-running calls may require explicit cancellation.
- Routine role removal: under 30 seconds **after Graph reads reflect the change**, for a warm instance using the default TTL. Microsoft Graph and Entra directory propagation are eventually consistent, so this is not a 30-second end-to-end role-removal guarantee. Measure actual propagation in a real tenant; the exact end-to-end revocation deadline is not yet established.
- Sensitive actions: skip role cache; still depend on Graph propagation.
- Existing tokens: remain cryptographically valid until expiry, but current entitlement intersection can reject them earlier.
- Outages: fail closed; never extend a stale permit after cache expiry. The kill-switch store failing is an immediate denial even when Graph cache is warm.
- Cross-Lambda: per-process cache invalidation is not a revocation mechanism; deploy shared deny-marker enforcement and consider distributed cache eviction.

## Microsoft Graph data source
Use `GET https://graph.microsoft.com/v1.0/users/{oid}/appRoleAssignments?$count=true`, `ConsistencyLevel: eventual`, and enumerate every page. Only accept entries whose `resourceId` equals the **CAMCP Gateway Enterprise Application service principal object ID**. Map known CAMCP-21 app-role GUIDs (not display names) to the three role values. Reject default/unknown role IDs and malformed responses. The Graph API includes direct and direct-group assignments, but verify complex nested-group cases in the actual tenant.

Microsoft Graph documentation: https://learn.microsoft.com/en-us/graph/api/user-list-approleassignments?view=graph-rest-1.0

Graph's documented *application* permission for this query is `Directory.Read.All`, which has broad implications. Obtain security approval and prefer a separately maintained, narrowly scoped authorization registry if least privilege requirements make this unsuitable. Graph authentication must use an independent workload identity, not an employee's forwarded CAMCP access token.

## Trusted adapter usage
```python
from src.identity.entitlement_freshness import FreshnessGate, GraphAssignmentReader

reader = GraphAssignmentReader(
    resource_sp_id=CAMCP_ENTERPRISE_APP_OBJECT_ID,
    role_ids={
        'MCP_Reader': READER_ROLE_GUID,
        'MCP_Developer': DEVELOPER_ROLE_GUID,
        'MCP_Admin': ADMIN_ROLE_GUID,
    },
    fetch_page=trusted_graph_fetch,  # token handling and pinned headers implemented in the adapter
)
gate = FreshnessGate(
    assignment_reader=reader,
    revocation_reader=trusted_strongly_consistent_revocation_lookup,
    ttl_seconds=30,
)
principal = entra_token_verifier.authenticate(raw_token)  # CAMCP-24
entitlement = gate.authorize(principal, sensitive=True)
# Next: pass entitlement.effective_roles to Agent II per-tool authorization.
```

Neither `trusted_graph_fetch` nor `trusted_strongly_consistent_revocation_lookup` is supplied as a live adapter in CAMCP-25. They must be implemented and reviewed with an IAM-protected environment. The emergency deny store should use a strongly consistent DynamoDB read, not a TTL cache.

## Required live acceptance tests
| Gate | Validation and evidence |
|---|---|
| A | CAMCP-20/21 registration and roles exist in Entra; test users approved |
| B | Approved service credential successfully reads Graph roles including direct group assignments; no tokens in evidence |
| C | CAMCP-24 signature verifier and CAMCP-25 gate execute in a trusted interceptor or adapter before tools |
| D | Remove `MCP_Developer` assignment while retaining an old valid JWT; show denied tool call and measured Graph propagation time |
| E | Emergency deny marker blocks next call across separate Lambda instances |
| F | Fail closed when Graph times out / responds 403 and when marker store is unavailable |
| G | Sensitive MCP operation forces Graph refresh despite cached roles |
| H | Token with stale `MCP_Admin` claim cannot elevate if Graph reports only Reader |
| I | SQS retries and existing workflows reauthorize immediately before any actual side effect |
| J | Capture redacted trace IDs and timestamps only; document observed end-to-end revocation window |

## Operator test procedure
1. Authenticate test user with CAMCP-22 against the CAMCP Gateway API. Never persist the bearer token in evidence.
2. Verify the benign `whoami` MCP tool is allowed by the trusted adapter.
3. Remove role assignment using approved Entra administrator workflow; retain previously issued bearer token for the controlled test only.
4. Record role-assignment change time, first Graph read showing removal, first denied call. Rate-limit polling to avoid Graph throttling.
5. Restore permission only through separate approved change control.
6. Test emergency marker and Graph outage paths, including separate process invocations; redact names and user identifiers.

## Risk register
- Graph eventual consistency prevents guaranteed immediate role-removal enforcement.
- Emergency revocation must be integrated into **every** entry path (including tool retries and asynchronous executions), not merely a login path.
- OAuth access token revocation, Conditional Access, Continuous Access Evaluation and GitHub OAuth grant revocation are separate concerns and cannot be assumed to cascade automatically.
- Current memory cache is process-local and is designed only for a bounded performance optimization, not security coordination.
- Avoid logging tokens, authorization headers, Graph user profiles, user OIDs, or sensitive prompts.
