# CAMCP-37 — Organization, User, Role and Capability Intersection

**Status:** LOCAL REFERENCE IMPLEMENTATION. **No deployed authorization service.**

## Objective

Determine whether a verified employee may request a particular tool capability and inference route within an approved organization and tenant policy, without allowing a client or AI model to assign its own security identity, data label, capabilities or provider inventory.

## The trust intersection

A candidate operation must satisfy **all** the following:

1. JWT verified by CAMCP-24 and still valid; approved Entra `azp` and delegated `MCP.Access` scope.
2. Fresh CAMCP-25 entitlement and emergency revocation check. **The library does not perform this lookup on its own.**
3. CAMCP-36 classification lineage resolved from a trusted IAM-protected catalog, matching the principal's tenant.
4. Organization policy loaded from an approved and integrity-checked policy snapshot.
5. Tenant policy loaded from a trusted registry, restricting tools, roles, capabilities and routes.
6. Tool and capability appear in both organization and tenant inventories, authorized to at least one *current* effective user role.
7. Candidate inference routes satisfy organization, tenant, classification, user preference and trusted provider availability.
8. All outstanding `RESTRICT` obligations are independently fulfilled before execution (CAMCP-39). **RESTRICT is never automatic ALLOW.**

The denial of a tenant-scoped tool is independent of the employee's broad Entra group membership. Administrative roles do not automatically bypass organization restrictions.

## Seven student gates

### Gate 01 — Preserve the original platform

Unzip cumulative package. Run `python -m unittest discover -s tests -v`. Confirm the existing 376 tests remain green before changing code.

### Gate 02 — Trace the trust inputs

Read `src/agent_ii/contract_boundary.py` and `src/agent_ii/intersection.py`. Explain why `UntrustedToolIntent` omits claims, classification and available providers. Do not construct policy authority from serialized event payloads.

### Gate 03 — Organization/tenant policy intersection

Use `ApprovedPolicySnapshot` and `TenantPolicy`. Deny a tool that is enabled in organization policy but absent from tenant inventory. Deny tool and capability mismatches. Require current effective role membership in *both* organization and tenant role mappings.

### Gate 04 — Classification and inference routing

Use an E7 record from a trusted classification resolver. Confirm external-only tenant routes produce DENY. Confirm the user can narrow routes to on-premises but cannot widen E7/E8/E9 restrictions. E8/E9 require on-premises inference. Do not assume provider availability from client request bodies.

### Gate 05 — Fail-closed negative tests

Spoof role, classification and available providers in JSON; verify schema denial. Then test wrong tenant, missing role, unknown tool, unsupported capability, malformed snapshot and missing provider route. Ensure no unhandled exception authorizes execution.

### Gate 06 — Auditing and evidence

Run `python -m scripts.camcp37_intersection_demo --out evidence/camcp37-offline.json`. Record only policy digest, version, classification lineage digest, inventory version, effect and reason. No JWT, prompts, secrets or user IDs. The report must identify itself as `OFFLINE_SIMULATED`.

### Gate 07 — Architecture defense

Explain to the examiner: (a) authentication versus tool authorization, (b) who owns the classification registry, (c) what a policy SHA-256 digest proves and does not prove, (d) how IAM restricts policy publishers, (e) why `RESTRICT` blocks execution pending obligations, (f) why direct Lambda and SQS calls require independent authorization, and (g) how company-managed inference stays separate from external model routes.

## Acceptance and gaps

**Local:** contract and intersection evaluation tested, deterministic outcome reports, correct route constraints, deny-by-default failure behavior.

**Cloud pending:** real IAM-authenticated tenant-policy registry and classification catalog, CAMCP-24/25 token/role/revocation integration, per-tool policy intercept in AgentCore, secure model inventory, actual inference execution with network/credential egress controls, replay reauthorization in queues, Cedar equivalent evaluation, tamper-resistant audit trail and signoff.

**Security caveat:** Python types and frozen dataclasses can be constructed in a hostile process. `FreshEntitlement`, `ResolvedClassification` and `TenantPolicy` are safe only when generated inside an IAM-isolated trusted policy service using verified upstream sources. Content hashes are not signatures. Caller-supplied data must never be deserialized into these trusted classes and accepted without source authentication.

## Handoff

CAMCP-38 implements detailed deterministic fallback and routing decisions. CAMCP-39 makes obligation fulfillment enforceable. CAMCP-40 wires actual Gateway and queue execution. CAMCP-41 validates the AgentCore/Cedar policy with live schemas. CAMCP-42 adds production audit, egress verification and student defense.
