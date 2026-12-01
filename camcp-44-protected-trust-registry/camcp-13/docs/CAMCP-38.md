# CAMCP-38 — Deterministic inference routing and approved fallback

**Status: LOCAL SOURCE IMPLEMENTATION ONLY.** No provider calls, network egress, AWS Bedrock, on-premise model or Gateway routing has been activated or tested. The code is a reference planner, **not** a signed authorization decision or live failover implementation.

## Goal

For every inference request, intersect the current employee's authoritative roles, approved organization and tenant policies, trusted E1–E9 classification, user route restriction and provider availability. When a model provider becomes unavailable, try the next viable route **only when** `NEXT_VIABLE` was explicitly requested and a trusted executor has recorded the failed route. Never expand classification restrictions during fallback.

| Classification | Eligible baseline | Fallback invariant |
|---|---|---|
| E1–E6 | External, company cloud and company on-prem, subject to policy | Only among currently approved healthy providers |
| E7 | Company cloud and on-prem | Never external; company cloud can substitute for on-prem if approved |
| E8 | On-prem only | On-prem unavailable means deny, not cloud |
| E9 | On-prem only | On-prem unavailable means deny, not cloud |
| Unknown / unavailable authority | None | Fail closed |

Deterministic priority if a preferred route isn't available and `NEXT_VIABLE` is authorized: `COMPANY_ONPREM_LLM` → `COMPANY_CLOUD_LLM` → `EXTERNAL_FM`, filtered first by **all** policy constraints. An allowed explicit `preferred_route` is honored; with `NONE`, an unavailable preferred route is denied rather than silently replaced. **No retry** occurs after a provider failure when `fallback=NONE`.

## Contracts and security boundaries

- `src/agent_ii/routing.py`: `ProviderState`, `TrustedHealthSnapshot`, `RoutingPlan`, `plan_route()`.
- Health status must explicitly cover all three routes. Only `AVAILABLE` counts; `DEGRADED`, `UNAVAILABLE`, and `UNKNOWN` are not candidates. A version mismatch with the provider inventory, future timestamp or observation more than 30 seconds old fails closed. This 30-second constant is a **local freshness gate**, not a live provider availability SLA.
- Health must be obtained from an IAM-protected trusted inventory/health adapter; a Python/Pydantic type or snapshot object alone is *not proof* of authority. The dict of health states is mutable, so its authentic source and snapshot consistency must be protected by the runtime. Future hardening should use a deeply immutable registry envelope and/or signed versioned snapshot.
- `failed_routes` is passed only by a protected **server-side executor** using verified, bound attempt evidence. Never deserialize user or LLM claims of provider failure into the planner. In production, failure IDs must be bound to request, provider, tenant and attempt and have bounded retries; this package does **not** implement these guarantees.
- Every replan must fetch fresh CAMCP-25 effective entitlements and revocation, re-resolve CAMCP-36 classification lineage, re-read approved organization/tenant policy and current provider inventory; **the local function does not fetch these sources**.
- The `RoutingPlan` and `PolicyDecision` are audit/display metadata, not portable execution capabilities. Even if a route is selected with `RESTRICT`, no execution occurs until CAMCP-39 obligations and CAMCP-40/42 executor/network restrictions are enforced.
- Do not leak raw prompts, token claims, subject identifiers, provider credentials, model outputs or request bodies to logs. Use allowlisted nonsecret reason codes, policy digest, versions, data label, route and retry count as necessary.

## Seven student gates

### Gate 01 — Regression baseline

Extract cumulative CAMCP-38 package, install project requirements, and run `python -m unittest discover -s tests -q`. Confirm CAMCP-13–37 tests remain intact.

### Gate 02 — Route inventory and classification

Read `src/agent_ii/engine.py` (`ROUTE_ORDER`, `CLASSIFICATION_ROUTES`) and `src/agent_ii/routing.py`. Show that E7 excludes external, and E8/E9 exclude both external and company-cloud routes, *before* provider health is considered.

### Gate 03 — Provider health and version consistency

Exercise AVAILABLE, UNAVAILABLE, DEGRADED and UNKNOWN. Confirm missing route statuses fail schema validation, mismatched inventory revision is rejected and stale/future snapshots deny. Explain why a cloud availability probe is **not** a substitute for credential/egress controls.

### Gate 04 — Explicit fallback

With E7, disable on-prem health and show company cloud selected. With E8 and E9, disable on-prem and show `NO_VIABLE_ROUTE`. Pass a failed on-prem route while fallback is `NEXT_VIABLE`; only authorized remaining routes survive. Repeat with fallback `NONE`, which must deny.

### Gate 05 — Negative trust cases

Deny role missing, cross-tenant classification, tampered approved policy fingerprint, tenant-disallowed tool, external-only E9 policy, spoofed `failed_routes`, spoofed `health`, and user preference that would otherwise expand an E8 route.

### Gate 06 — Evidence and operations

Run:

```bash
python -m scripts.camcp38_routing_demo --out evidence/camcp38-offline.json
```

The report must say `OFFLINE_SIMULATED`, `live_inference_tested=false`, `model_egress_verified=false`, and `obligations_enforced=false` for all examples. Collect only sanitized routing effects, route names, reason codes and configuration versions.

### Gate 07 — Architecture defense

Explain why a valid JWT is insufficient; distinguish an authenticated provider registry from a user preference; defend fail closed under health outage; show why E9 cannot fail over to cloud; explain why no automatic retries occur with `NONE`; name the IAM/network egress controls needed to make model choice binding; describe CAMCP-39 obligation checks, CAMCP-40 Gateway/queue integration, CAMCP-41 Cedar and CAMCP-42 live security review.

## Live acceptance (NOT RUN)

1. Deploy an authenticated provider-inventory service with stable version/revision and health checks.
2. Bind verified Entra principal, current Graph role, emergency deny and IAM-protected classification/catalog revisions.
3. Test actual provider outage and record attempts against approved E7/E8/E9 data with no external secret exfiltration.
4. Enforce model access using IAM policies, provider endpoint authentication and network-level egress restrictions **outside the planner**.
5. Prevent provider failure metadata from being caller-controlled, enforce retry budgets and idempotency, and reauthorize async SQS workers independently.
6. Enforce all `RESTRICT` obligations before invoking any model, audit sanitized decisions and obtain independent security reviewer signoff.

**Do not close CAMCP-38 based only on the offline tests.**
