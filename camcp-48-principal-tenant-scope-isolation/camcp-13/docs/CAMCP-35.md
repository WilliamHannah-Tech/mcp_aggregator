# CAMCP-35 — Canonical Agent II Contracts and Trusted Boundary (Student Lab)

**Status: source implemented; offline-only.** This does not deploy an AgentCore Policy Engine, Cedar rules, Gateway interceptor adapter, classifier, LLM provider, or queue authorizer. Do not treat exported JSON, a model instance, or policy hash as authentication proof.

## Learning objectives

Students must explain five canonical enumerations (`AIRoute`, `RoutingStatus`, `FallbackStrategy`, `PolicyEffect`, `UserRoutePreference`), E1–E9 classification labels, strict Pydantic input boundaries, policy snapshot integrity, fail-closed authorization, and deterministic wire serialization. Be able to explain **why a JSON field named `verified_principal_id` is not trustworthy even if it is type-valid**.

## Architecture and trust boundary

```text
Untrusted MCP client JSON
         │
         ▼
UntrustedToolIntent (request ID, tool, capability, preference only)
         │
         ├── trusted CAMCP-24 JWT verification
         ├── trusted CAMCP-25 fresh current entitlement + revocation
         ├── trusted classification catalog / registry (CAMCP-36)
         ├── trusted provider inventory (CAMCP-38)
         │
         ▼
bind_trusted_request() [only inside protected authorization service]
         │
         ▼
PolicyRequest → Agent II local evaluator → PolicyDecision
         │
         ▼
DecisionWireV1, canonical JSON and audit record
         │
         ▼
Independent executor / Cedar / IAM / egress authorization required
```

### Canonical enum values

- `AIRoute`: `EXTERNAL_FM`, `COMPANY_CLOUD_LLM`, `COMPANY_ONPREM_LLM`
- `RoutingStatus`: `SELECTED`, `BLOCKED`, `NO_VIABLE_ROUTE`, `NULL`
- `FallbackStrategy`: `NONE`, `NEXT_VIABLE`
- `PolicyEffect`: `ALLOW`, `DENY`, `RESTRICT`, `INDETERMINATE`
- `UserRoutePreference`: `ORGANIZATION_DEFAULT`, `COMPANY_ONLY`, `ONPREM_ONLY`
- `DataClassification`: E1 through E9, where E7 permits company cloud/on-prem; E8/E9 on-prem only (project policy, not an AWS standard).

## Gate 01 — Install and inspect

From the extracted `camcp-13` root:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
```

Observe `src/agent_ii/contracts.py`, `src/agent_ii/contract_boundary.py`, `src/agent_ii/engine.py`. All models use explicit `extra='forbid'`; `DecisionWireV1` has exact version `camcp.agent-ii.v1` and validates route/effect consistency. A wire decision is **not** a bearer credential and cannot independently authorize execution.

## Gate 02 — Export schemas and fingerprint

```bash
python -m scripts.camcp35_contracts --out evidence/camcp35-schema.json
```

The JSON includes the Pydantic JSON Schemas and SHA-256 hash of the sample organization policy. It labels itself `OFFLINE_SCHEMA_ONLY`, and all live verification flags are `false`. Treat this as schema documentation and nonsecret diagnostic evidence only.

### Why canonicalization matters

Pydantic `frozenset` fields are unordered. Ordinary JSON arrays can change ordering between runs, even when their conceptual sets are equal. For a stable policy fingerprint, the implementation **recursively sorts set members** before serializing, then SHA-256 hashes the canonical representation. This is an integrity fingerprint, **not a digital signature**, an authorization decision, or an approval from the policy administrator.

## Gate 03 — Prove untrusted JSON cannot assert authority

Use `UntrustedToolIntent` to parse incoming requests. Verify attempts to add `verified_principal_id`, `classification`, `effective_roles`, or `available_routes` are rejected. `PolicyRequest` remains an **internal** model; never accept it directly from HTTP, MCP messages, SQS, EventBridge or model output.

## Gate 04 — Bind trusted inputs

`bind_trusted_request` requires the typed CAMCP-25 `FreshEntitlement`, a trusted `TrustedClassification` and a trusted provider snapshot. The binder rejects raw dictionaries, empty or escalated roles, app-only principals, invalid classification authorities and malformed references. A Python class check is defense-in-depth, **not cryptographic proof**: enforce real trust through IAM, network boundaries, authenticated policy/config registries and request context. CAMCP-36 will implement classification provenance verification.

## Gate 05 — Immutable-by-value policy snapshot

Existing `OrganizationPolicy` is frozen at the Pydantic top-level but has mutable nested dictionaries. Never keep it as the long-lived source of truth. Use `ApprovedPolicySnapshot.from_approved_policy(...)` after authenticated registry retrieval to capture canonical serialized bytes and digest. `.load()` validates integrity and returns a fresh parsed copy. A trusted deployment system must authenticate the policy version; a hash cannot prove who approved it.

## Gate 06 — Verify output invariants

`DecisionWireV1` rejects denied decisions that select a route, selected decisions missing a route, routes not considered, duplicate obligations, unknown schema version, non-uppercase reason/obligation codes, extra token-like fields, and RESTRICT decisions with no obligations. `read_decision_wire()` validates *audit/display* data only. It must not be used to accept a client-created execution permit.

## Gate 07 — Negative tests and architecture defense

1. Can a user add `classification=E1` to a request for E9 documents? **No; label is set by a separate trusted authority.**
2. Can an agent insert `effective_roles=[MCP_Admin]` in a queue event? **No; the async worker must revalidate current identity/authorization using trusted sources.**
3. Can a valid `PolicyDecision(effect=ALLOW)` bypass the network restrictions? **No. Executor/provider credentials and egress enforcement are independent.**
4. Can a tampered policy JSON keep its original SHA-256 digest? **Not under this integrity check; policy origin still needs authentication.**
5. Why is `RESTRICT` not the same as `ALLOW`? Obligations must be independently satisfied at execution.
6. If the classifier/role reader is unreachable? **Deny or INDETERMINATE, never implicit allow.**

## Operational and security gates pending

- Live trusted identity/role binding: CAMCP-24/25/29/30, end-to-end CAMCP-33 approval.
- Trusted classification authority, provenance and no label downgrade: CAMCP-36.
- Explicit versioned policy registry and signed approval: CAMCP-42.
- Enforced organization/user/tool intersection and inference routing: CAMCP-37/38.
- RESTRICT obligations and executor-level hard enforcement: CAMCP-39/40.
- AgentCore Policy/Cedar reconciliation and real Gateway schema: CAMCP-41 and CAMCP-7.
- No automatic permission for SQS/Step Functions messages; independently authorize workers.

### Acceptance artifacts

`evidence/camcp35-schema.json` (sanitized schemas and fingerprint), unit-test transcript, architecture drawing, negative-test explanation, and the student's individual oral defense. No access tokens, Graph secrets, raw prompts, employee identifiers or classification-sensitive content in evidence.
