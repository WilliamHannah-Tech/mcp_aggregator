# CAMCP-13 — CDK bootstrap and GitHub OIDC deployment identity

A minimal AWS CDK v2 Python starter for the Central Agentic MCP project. The stage establishes a tightly scoped **entry identity** for GitHub Actions and separates administrator bootstrap from CI usage. It intentionally does not deploy the future AgentCore gateway or GitHub MCP integrations.

## Start here
See [docs/DEPLOY.md](docs/DEPLOY.md) for setup, one-time bootstrap, OIDC subject verification, synth and deployment gates.

## Security notes
- No AWS access keys in GitHub Secrets.
- Trust requires exact GitHub OIDC `aud` and `sub` matches.
- The GitHub entry role can assume only named CDK bootstrap roles for the chosen account/region/qualifier. **The permissions of the CloudFormation execution role created by CDK bootstrap must be separately hardened.**
- The workflow performs only credentials + synthesis, and does not yet deploy workload stacks.
- The GitHub OIDC provider can exist only once per issuer in an AWS account; reuse if already present.

This project is source scaffolding only; no live AWS resources or GitHub repository have been created by this package.


## CAMCP-14 — IAM / KMS security baseline

The `CAMCP-Security-Dev` stack now defines retained KMS key `alias/camcp-dev-data`, distinct execution roles for identity/policy/connector/audit/smoke, and a minimal Lambda KMS crypto round-trip using a required encryption context. See [docs/CAMCP-14.md](docs/CAMCP-14.md). Synthesize independently using `-c target=security` (GitHub OIDC subject not needed to synth this stack).

## CAMCP-15 — DynamoDB and S3 data foundation

`CAMCP-Data-Dev` creates four encrypted, on-demand DynamoDB tables (with PITR and TTL where appropriate), two private versioned SSE-KMS S3 buckets and a separate retained storage KMS key. All data resources default to retention rather than deletion. No runtime role is granted application data access yet. See [docs/CAMCP-15.md](docs/CAMCP-15.md).

```bash
cdk synth CAMCP-Data-Dev -c target=data -c account=123456789012 -c region=us-east-1
```

## CAMCP-16: observability and cost guardrails

Added `CAMCP-Observability-Dev` with CloudTrail management audit,
CloudWatch policy metric filters/alarms, SNS notifications, optional AWS Budgets,
and an application JSON redaction helper. See `docs/CAMCP-16.md`.

This stack does not create a budget without an explicit notification email and
has not been deployed or synthesized in the authoring environment.

## CAMCP-17 — execution foundation

Stage 17 extends the cumulative project with `CAMCP-Execution-Dev`: a health Lambda with read-only demo-tenant configuration access and an EventBridge/SQS workflow worker with bounded retries, per-record failure reporting, a DLQ and a CloudWatch alarm. See [`docs/CAMCP-17.md`](docs/CAMCP-17.md) for commands and the **no-live-deployment** qualification. `-c target=execution` selects the new stack. Deploy data and observability stacks first.


## CAMCP-18 optional networking

`cdk synth CAMCP-Network-Dev -c target=network -c account=123456789012 -c region=us-east-1` creates an **optional** isolated VPC networking scaffold with zero NAT gateways. It is intentionally excluded from the default `target=all`. See `docs/CAMCP-18.md` for private AgentCore MCP connectivity, supported patterns, and required security gates.

## CAMCP-19: deployment verification gate

See [`docs/CAMCP-19.md`](docs/CAMCP-19.md) and [`docs/CAMCP-19-ACCEPTANCE.md`](docs/CAMCP-19-ACCEPTANCE.md).

The stdlib-only `scripts/camcp_gate.py` supports `preflight`, `plan`, and read-only `verify` modes. It never deploys or destroys infrastructure. `plan` creates an explicit synth/diff/deploy command sequence and excludes the optional network stack unless requested. `verify` stops if the connected AWS account does not match the requested account. Full live verification and negative access tests remain operator-run acceptance steps.


## CAMCP-2: Entra identity blueprints
See `docs/CAMCP-2.md`, `src/identity/`, `config/entra.example.json`, and `scripts/render_entra_authorizer.py`. Identity blueprint only: no Entra or AgentCore changes are performed by this package.

## CAMCP-21 — Entra application roles

Use `docs/CAMCP-21.md` for safe role registration, Enterprise Application assignment-required settings, verified test-user assignments, and rollback. Entry point: `python -m scripts.manage_entra_roles`. This does not change the tenant unless `--mode apply-roles` or `--mode assign` and the explicit confirmation are supplied.

## CAMCP-22 — PKCE Test Client

- `scripts/register_test_client.py` creates/verifies a separate single-tenant public Entra client with `http://localhost` callback and delegated `MCP.Access` permission; default is an offline plan, mutating mode requires explicit confirmation.
- `scripts/test_pkce_login.py` uses MSAL Python's built-in authorization-code + PKCE flow without persisting bearer tokens. Token-claim output is diagnostic/unverified only; final authorization belongs to AgentCore.
- `docs/CAMCP-22.md` contains the operator instructions and negative-test gates.

## CAMCP-23 — Entra inbound JWT authorizer

Optional target `gateway-auth` provisions a **target-free** AgentCore Gateway with Entra v2 tenant discovery, exact Gateway API audience and MCP.Access scope. See `docs/CAMCP-23.md`. This does not provide application-role enforcement, downstream OAuth, or MCP tool grants.

## CAMCP-24 — Verified Entra principal & allowlist

`src/identity/verified_principal.py` verifies an Entra v2 RS256 access JWT using tenant-pinned Microsoft JWKS and requires exact tenant, API audience, caller `azp`, delegated scope, app role and user object ID. No token/secret is stored in the result. See `docs/CAMCP-24.md`. **Library only:** AgentCore does not enforce CAMCP-24 until it is installed in a trusted interceptor or authorization adapter in a future integration gate. No real MCP targets should be attached before this is wired and live-tested.

## CAMCP-25 — Entitlement freshness and revocation

`src/identity/entitlement_freshness.py` intersects signed CAMCP-24 JWT roles with current trusted Microsoft Graph app-role assignments, checks a strongly consistent emergency revocation source on every call, and bypasses the 30-second default role cache for sensitive operations. It is **library only**, and does not install Graph credentials, a DynamoDB adapter, an AgentCore interceptor, or an MCP target policy. See `docs/CAMCP-25.md` for integration gates and the nuanced distinction between 30-second cache TTL and unbounded Graph propagation latency.

## CAMCP-26 — Identity security acceptance and CAMCP-3 handoff

`python -m scripts.camcp26_acceptance --out evidence/camcp26-offline.json` runs ephemeral synthetic signed-JWT identity/freshness/revocation scenarios and writes a sanitized offline-only report. See `docs/CAMCP-26.md` and `docs/CAMCP-26-ACCEPTANCE.md` for live Gate G01–G18, async replay trust boundaries, required security reviews, and target-free CAMCP-3 handoff. **No real Entra or Gateway enforcement is installed by this script.**


## CAMCP-3 Gateway teaching epic
See `docs/CAMCP-3.md`. Optional target-free demo stack: `-c target=gateway-demo`. No GatewayTarget connected or production authorization enabled.

### CAMCP-27 — target-free Gateway live-validation lab

Use `scripts/camcp27_gateway_gate.py` for offline plan generation and guarded read-only AWS Gateway verification, with strict account, OIDC and zero-target checks. `docs/CAMCP-27.md` provides Gates 01–07 and negative HTTP probes. This stage does not attach a target or deploy the CAMCP-24/25 interceptor; no tool invocation is authorized yet.

## CAMCP-28 — Secure demo Lambda tools

`python -m scripts.camcp28_tools_gate --mode offline --out evidence/camcp28-offline.json` checks a synthetic AgentCore Lambda context and two read-only tools. The production handler reads the qualified tool name from **Lambda context metadata**, not event arguments. `-c target=gateway-demo` deploys only the isolated Lambda with CloudWatch-only IAM and a 30-day log group. **No GatewayTarget or invocation permission is added.** See `docs/CAMCP-28.md` for security, deployment, read-only verification and live negative IAM gates. Source/unit success is not live AWS acceptance.


### CAMCP-29: Mandatory Entra request interceptor (discovery-only)

See `docs/CAMCP-29.md`. Opt in on the **existing** `CAMCP-GatewayAuth-Dev` stack with
`-c enable_interceptor=true -c approved_clients=TEST_CLIENT_GUID`. Build the Linux
Lambda artifact first with `python -m scripts.build_camcp29_asset`. Do not attach
targets. Current interceptor deliberately denies all `tools/call` operations.


## CAMCP-30 — Live role freshness and emergency deny
See `docs/CAMCP-30.md`. Run tests before deploying. Do not attach any MCP target yet.


## CAMCP-31 — Gated MCP Lambda target

See `docs/CAMCP-31.md`. The target is **opt-in** (`attach_demo_target=true` with all interceptor/freshness switches) and `tools/call` is still denied. No claim of live AWS verification.

### CAMCP-32 — Demo MCP tool-level authorization and audit

`docs/CAMCP-32.md` describes the strict per-tool role matrix, mandatory live entitlement checks, default-off CDK switch, sanitized CloudWatch denial metric and seven deployment/verification gates. Run `python -m scripts.camcp32_acceptance` for explicitly offline simulation; do not call a secure production deployment complete until CAMCP-33 live tests succeed.

### CAMCP-33 — Gateway security and resilience acceptance
- `python -m scripts.camcp33_acceptance --mode offline --out evidence/camcp33-offline.json` runs safe simulated checks.
- `--mode inspect` checks AWS Gateway metadata read-only with exact account matching.
- `--mode probe` verifies no-token/malformed-token HTTP failures; `--token-stdin --execute-demo-tools` expressly permits just two demo tool calls with an approved live access token, never saving token or response bodies.
- See `docs/CAMCP-33.md` for 18 live acceptance cases, security gates, operator review and CAMCP-34 handoff. **No live AWS or Entra verification is implied by local tests.**


### CAMCP-34 — Enterprise operator manual & student architecture defense

Read `docs/CAMCP-34.md` (end-to-end operator/runbook), `docs/CAMCP-34-EVIDENCE.md` (live gate checklist), `docs/CAMCP-34-STUDENT-DEFENSE.md` (100-point rubric and exam), and `docs/CAMCP-34-HANDOFF.md` (CAMCP-4/5/7/8 integration boundaries). `python -m scripts.camcp34_defense --mode template --out evidence/camcp34-review.json` creates an explicitly NOT_RUN evidence template. `--mode review --manifest evidence/camcp34-review.json` checks a completed manifest for completeness; it **does not verify AWS or attest that the tests happened**. No live AWS or Entra tests were conducted during creation.


## CAMCP-4 — Agent II deterministic policy foundation

`src/agent_ii/` contains the canonical routing enums, strict immutable Pydantic v2 requests/policy/decision contracts and a deny-by-default local reference evaluator. Run `python -m scripts.camcp4_policy_demo --out evidence/camcp4-offline.json` and read `docs/CAMCP-4.md`, `docs/CAMCP-4-TEST-MATRIX.md`. Data classifications E7 company-managed and E8/E9 on-prem only. **Source-only: no Cedar deployment, model access, Gateway policy engine or data egress enforcement.**

## CAMCP-35 — Versioned Agent II policy contracts

`src/agent_ii/contract_boundary.py` introduces a strict untrusted MCP intent, trusted CAMCP-25 entitlement and classification binding, immutable-by-value policy snapshot, versioned nonsecret decision wire, and deterministic canonical policy digest. `python -m scripts.camcp35_contracts --out evidence/camcp35-schema.json` exports schema metadata in **OFFLINE_SCHEMA_ONLY** mode. See [`docs/CAMCP-35.md`](docs/CAMCP-35.md) for seven student gates and limitations: no live classification, Gateway/Cedar or async IAM enforcement exists yet.

### CAMCP-36 — Trusted classification and data lineage

See `docs/CAMCP-36.md` for seven gates. `src/agent_ii/classification.py` provides a fail-closed source resolver, multi-parent maximum E1–E9 inheritance, revision-aware lineage fingerprint and trusted catalog adapter protocol. It is **not yet connected to an authenticated catalog**. Run the synthetic offline demonstration:

```bash
python -m scripts.camcp36_classification_demo --out evidence/camcp36-offline.json
```

### CAMCP-37 — Organization/tenant/role/capability intersection

`src/agent_ii/intersection.py` composes authenticated identity, current role entitlement, CAMCP-36 lineage, approved organization policy, tenant restrictions and trusted provider inventory. Local demonstrator: `python -m scripts.camcp37_intersection_demo --out evidence/camcp37-offline.json`. See `docs/CAMCP-37.md`. This code is **not** attached to Gateway/Cedar or async workers and does **not** authorize execution by itself.

### CAMCP-38 — Deterministic inference routing and fallback

`src/agent_ii/routing.py` adds a trusted-provider-health-aware, fail-closed reference route planner. The only available candidates satisfy organization, tenant, classification, user preference, inventory availability and healthy status. Explicit `NEXT_VIABLE` permits bounded policy-safe reevaluation after server-observed failures; `NONE` denies retries. The planner never invokes models and isn't attached to Gateway/Cedar/async workers. Run `python -m scripts.camcp38_routing_demo --out evidence/camcp38-offline.json`. Seven training gates and live security blockers are in `docs/CAMCP-38.md`.

### CAMCP-39 — Verified obligation enforcement (offline reference)

`src/agent_ii/obligations.py` adds a fail-closed, per-request obligation verification reference gate. Run `python -m scripts.camcp39_obligation_demo --out evidence/camcp39-offline.json` and see `docs/CAMCP-39.md`. This is **not** a production executor: real protected audit, masking, approval, credentials and network-egress adapters remain mandatory in CAMCP-40/42. The legacy educational `engine.enforce()` is not suitable for production authorization.

## CAMCP-40 — Trusted synchronous and asynchronous execution boundary

See `docs/CAMCP-40.md` and `src/agent_ii/execution_boundary.py`. Defines typed
Gateway intent, opaque-only SQS job reference, protected job store + atomic
claim + **fresh execution-time reauthorization** interfaces, policy intersection
and obligation verification before any dispatch. Execution is **OFF by default**.
Includes safe deny-all Lambda placeholders, 32 unit tests and an offline simulator.
It does **not** attach to the deployed Gateway or CAMCP-17 SQS Lambda, and does not
implement real IAM-restricted adapters, durable idempotency, Entra delegation,
secret redaction or network egress. Do not expose synthetic adapters to production.

### CAMCP-41 — Managed Cedar policy (offline source; live approval pending)

- `src/agent_ii/cedar_compiler.py`: exact demo tool Cedar statement, policy digest, deployment guards.
- `scripts/camcp41_cedar.py`: offline proof package, **no AWS validation**.
- `infrastructure/stacks/gateway_auth.py`: opt-in managed AgentCore Policy Engine and Policy, `LOG_ONLY` by default. The original interceptor and tool/entitlement policy must remain attached.
- `docs/CAMCP-41.md`: seven-gate student deployment and defense, with security-review/ENFORCE guardrails.
- For deployment, preserve all CAMCP-32 context flags and add `-c enable_cedar_policy=true -c cedar_mode=LOG_ONLY`; never promote to `ENFORCE` without approved live canary evidence.


## CAMCP-42 — Agent II policy evidence, audit, egress and student defense

- `src/agent_ii/audit_egress.py`: strict audit metadata, keyed pseudonyms, deterministic digests, provider egress policy preflight and unsigned/structural live evidence ledger. It does NOT enforce AWS network egress or verify a signed live manifest.
- `docs/CAMCP-42.md`: seven-gate operations/security lab, 18 live acceptance criteria, 100-point student rubric.
- `docs/CAMCP-42-STUDENT-DEFENSE.md`: interview-style student defense questions.
- `scripts/camcp42_evidence.py`: offline evidence template/review, always `production_certified=false`; report incomplete ledger as exit code 2.
- `tests/test_camcp42_audit_egress.py`: boundary-focused local security checks.

Do not deploy protected E8/E9 workloads based on these simulations.


## CAMCP-5 — MCP-to-MCP trust foundation

See `docs/CAMCP-5.md`, `src/mcp_trust/registry.py`, `src/mcp_trust/identity_plan.py`, and `scripts/camcp5_trust_demo.py`. This is an offline **reference** and has no live OAuth/provider/GatewayTarget attachment. Stories CAMCP-43 through CAMCP-50 will implement remaining protected AWS components.

## CAMCP-43 — Versioned MCP trust registry contract

`src/mcp_trust/contract_v1.py`, `docs/CAMCP-43.md`, and `scripts/camcp43_contract_demo.py` implement the strict, offline-only tenant-scoped registry contract. Run `python -m scripts.camcp43_contract_demo --out evidence/camcp43-offline.json`. No AWS registry or OAuth provider is deployed by this stage.

### CAMCP-44 — Protected MCP Trust Registry

See [`docs/CAMCP-44.md`](docs/CAMCP-44.md) for strongly consistent, tenant-scoped reads, conditional DynamoDB transaction writes with same-table audit history, emergency disable, IAM separation, testing, and production blockers. `src/mcp_trust/protected_registry.py` requires separately authorized IAM adapters; its offline tests do not deploy or certify AWS IAM/audit immutability.

### CAMCP-45 — Delegated GitHub OAuth (source foundation)

See [`docs/CAMCP-45.md`](docs/CAMCP-45.md). New strict trusted-adapter
contract in `src/mcp_trust/github_delegation.py`, offline demo
`python -m scripts.camcp45_github_oauth_demo`, and optional reviewed
administrative provider registration command `python -m scripts.camcp45_provision_github`.
No provider, user consent or Gateway target is created during tests.

## CAMCP-46 — Explicit machine-to-machine MCP authentication

See `docs/CAMCP-46.md`. The `src/mcp_trust/service_auth.py` adapter validates a versioned approved service grant against registry metadata, current workload authorization, grant type, scope subset, audience binding and exact IAM role. It generates **metadata-only** AgentCore outbound credential configurations and never requests tokens. Run `python -m scripts.camcp46_service_demo --out evidence/camcp46-offline.json` for synthetic negative cases. Live OAuth/SigV4 execution, AWS IAM enforcement and audience verification are NOT implemented in this package.

### CAMCP-47 — Protected downstream GatewayTarget binding

See `docs/CAMCP-47.md`. The `src/mcp_trust/gateway_binding.py` reference compiler generates a **review-only**, no-token, no-deployment target plan after exact registry, approval, Gateway ARN, provider and scopes checks. Run `python -m scripts.camcp47_binding_demo --out evidence/camcp47-offline.json`. Live AWS GatewayTarget creation and IAM/network enforcement are **not included**.


## CAMCP-48 — Downstream principal and scope isolation

See `docs/CAMCP-48.md` and `src/mcp_trust/principal_isolation.py`. `DownstreamIntent` cannot supply identities, tokens, grant or provider IDs. `plan_isolated_call()` rereads exact current tenant/principal/target/approved scopes and current revocation using protected adapters. This is a non-executable offline reference; run `python -m scripts.camcp48_isolation_demo --out evidence/camcp48-offline.json`. Actual AWS user-bound token vault isolation, downstream verification and network restrictions require live gates.

### CAMCP-49 — downstream trust security acceptance

Use [`docs/CAMCP-49.md`](docs/CAMCP-49.md) for seven teaching gates and 18 live security cases. `python -m scripts.camcp49_acceptance --mode offline` runs 20 synthetic scenarios with no AWS, Entra or GitHub calls. `--mode template` creates an all-NOT_RUN ledger and `--mode review --manifest ...` performs *structural-only* review; it cannot verify signatures or certify live enforcement. Live registry, OAuth, target/network and SQS negative tests remain mandatory.


### CAMCP-50 — MCP-to-MCP Operator Runbook / Student Defense

- `docs/CAMCP-50.md`: consolidated seven-gate operations manual, IAM and rollback matrix, OAuth and trust troubleshooting, incident response and cost review.
- `docs/CAMCP-50-STUDENT-DEFENSE.md`: 100-point individual practical exam and 20 oral questions.
- `docs/CAMCP-50-HANDOFF.md`: deployment blockers and next-stage invariants.
- `scripts/camcp50_handoff.py`: offline template / structural review checker. Its output is never a cloud security attestation.
- `tests/test_camcp50_operator.py`: control-ledger validation and negative tests.

### CAMCP-6 — GitHub Remote MCP Integration

`docs/CAMCP-6.md` introduces an official hosted GitHub Remote MCP read-only target at `https://api.githubcopilot.com/mcp/readonly`, protected 3LO trust and tool-catalog preflight, a seven-gate student lab, and CAMCP-51–58 Jira roadmap. The `src/mcp_trust/github_remote.py` policy planner returns `REVIEW_ONLY` and **never** obtains tokens or executes MCP tools. Run `python -m scripts.camcp6_github_remote_demo --out evidence/camcp6-offline.json` for seven synthetic security cases. GitHub OAuth/AgentCore target attachment and live repository authorization remain NOT_RUN.

### CAMCP-51 — GitHub Remote MCP endpoint and review-only tool catalog

See [`docs/CAMCP-51.md`](docs/CAMCP-51.md), `src/mcp_trust/github_catalog.py`, `tests/test_camcp51_catalog.py`, and `scripts/camcp51_catalog_demo.py`. Approved tool names and canonical schema hashes are offline, **synthetic fixtures**, not live GitHub `tools/list` results; any added, missing, changed or unannotated tool denies reconciliation. Static schema digest and `readOnlyHint` are not source authentication or enforcement. Run `python -m scripts.camcp51_catalog_demo --out evidence/camcp51-offline.json`. AWS/GitHub OAuth, target attachment and real repo reads remain NOT_RUN.

### CAMCP-52 — GitHub remote trust and OAuth binding

`src/mcp_trust/github_registration.py` performs a strict **offline, review-only** consistency check across CAMCP-44 protected registry records, CAMCP-45 provider specification/receipt and exact callback approval, CAMCP-47 GatewayTarget binding, and CAMCP-51 approved vs observed read-only tool catalog. It rejects wrong tenants, providers, scopes, approvals, revisions, endpoints, stale tools and off-registry targets. It does **not** create registry records or GatewayTargets, acquire user consent, obtain access tokens, or invoke GitHub. The source models are not authentication proofs. See `docs/CAMCP-52.md` for seven learning gates, operational change control and live acceptance checklist. Run `python -m scripts.camcp52_registration_demo --out evidence/camcp52-offline.json`.

### CAMCP-53 — guarded GitHub Remote MCP GatewayTarget deployment request

`src/mcp_trust/github_deployment.py` compiles **review-only** AWS `CreateGatewayTarget` requests for the official read-only GitHub MCP endpoint after rechecking CAMCP-52/47 protected plans and an exact operator approval record. The approval object and digest are not a cryptographic authority. `defaultReturnUrl` is an approved enterprise application URL, not the GitHub provider callback. The compiler validates AWS boto3 request shape locally; any live `apply_reviewed_create()` requires a separately authenticated privileged admission callback (not implemented in this source package). `scripts/camcp53_gateway_target.py` provides offline preview and optional read-only AWS status inspection, **no --apply CLI**. `scripts/camcp53_deployment_demo.py` runs seven synthetic cases. See [`docs/CAMCP-53.md`](docs/CAMCP-53.md) for seven gates and live acceptance/rollback. No GatewayTarget created/updated and no OAuth consent performed by this release.

## CAMCP-54 — GitHub tool synchronization reconciliation (offline)

See `docs/CAMCP-54.md`. `python -m scripts.camcp54_sync_demo --out evidence/camcp54-offline.json` generates seven synthetic cases; `src/mcp_trust/github_sync.py` validates exact approved tool schemas against a sanitized GatewayTarget observation and returns `REVIEW_REQUIRED` only on match. AWS 3LO pending states, incompatible DYNAMIC listing and static schema block synchronization; any catalog drift is quarantined. This source package **does not run SynchronizeGatewayTargets**, obtain consent or authorize tool invocation. Live identity and Gateway negative checks must precede any operator-controlled sync.

### CAMCP-55 — per-user GitHub OAuth consent and identity separation

`src/mcp_trust/github_user_consent.py` provides an **offline metadata-only** consent/issuer+subject/tenant+workload association check. No AWS/GitHub resources, OAuth tokens or live login are involved. It rejects user A/B swaps, revoked/expired/pending consent, stale Entra entitlement, provider and scope substitution and retries after revocation. Read [`docs/CAMCP-55.md`](docs/CAMCP-55.md) and run `python -m scripts.camcp55_consent_demo --out evidence/camcp55-offline.json`. Real AgentCore Identity JWT-based user vault binding and GitHub repository permission isolation remain NOT_RUN.

### CAMCP-56 — GitHub repository and argument-level least-privilege reads

`src/mcp_trust/github_repo_policy.py` integrates CAMCP-55 current user/consent checks with a strictly approved tenant/user/repo/path/ref catalog and a per-request credential-free `REVIEW_ONLY` result. Only exact `get_file_contents` requests are eligible; `search_repositories`, write tools, unapproved repo/path/ref and changed catalog/consent are denied. This is an **OFFLINE_SIMULATED preflight**, not a live GitHub repository permission check or an executable authorization decision. Read `docs/CAMCP-56.md` for seven student gates and twelve pending live acceptance cases. Run `python -m scripts.camcp56_repo_policy_demo --out evidence/camcp56-offline.json`.

### CAMCP-57 — GitHub Remote MCP adversarial acceptance and live evidence

`src/mcp_trust/github_live_acceptance.py` provides a strictly validated **22-case GitHub-specific live ledger**, separate from CAMCP-49's 18-gate MCP trust ledger. `scripts/camcp57_acceptance.py --mode offline` injects 20 synthetic CAMCP-55/56 identity, consent, repo, catalog, outage, and revocation conditions; `--mode template` creates a ledger with **all live cases NOT_RUN**; `--mode review` validates *submitted metadata only* and returns exit code `2` when incomplete. All outputs say `production_certified=false`; neither the checker nor offline tests verify AWS, GitHub permissions, cryptographic signatures, actual IAM/egress, or reviewer authenticity. Read [`docs/CAMCP-57.md`](docs/CAMCP-57.md) for the seven-gate student lab, two-sided enterprise-vs-GitHub authorization, target sync drift, replay, direct bypass, DNS, rollback and viva requirements. No live cloud resources are modified by this package.

### CAMCP-58 — GitHub MCP enterprise operator handbook and student defense

Read [`docs/CAMCP-58.md`](docs/CAMCP-58.md) for the consolidated seven-gate operator lab, [`docs/CAMCP-58-STUDENT-DEFENSE.md`](docs/CAMCP-58-STUDENT-DEFENSE.md) for the 100-point individual practical and 20 oral questions, and [`docs/CAMCP-58-HANDOFF.md`](docs/CAMCP-58-HANDOFF.md) for the CAMCP-6 deployment blockers and next-stage controls. `src/mcp_trust/github_operator.py` defines an offline 16-control operator handoff that cross-checks CAMCP-57's 22-case live ledger; `scripts/camcp58_handoff.py` generates an all-`NOT_RUN` manifest or validates **reference metadata only**. Fresh review exits `2`; no AWS, GitHub or Entra calls occur and `production_certified` is always false. Tests: `python -m unittest tests.test_camcp58_operator -v`. This does **not** certify live security.

## CAMCP-7 — Cedar Authorization and Repository Access foundation

Stage 7 adds `src/agent_ii/cedar_rbac.py`, `tests/test_camcp7_cedar_rbac.py`, `scripts/camcp7_cedar_demo.py`, and `docs/CAMCP-7.md`. This is an **offline role/repository/approval contract** and is **NOT** an attached Cedar engine, an authorization to invoke GitHub, or an approval-consumption service. Reader/Developer/Admin distinctions, exact repository constraints, fail-closed `ENFORCE` precondition and approval binding are modeled for student exercises. `python -m scripts.camcp7_cedar_demo` runs nine synthetic cases. Live authorization and IAM acceptance remain pending under CAMCP-59–66.


## CAMCP-59 — exact tool RBAC and default deny (offline)

New `src/agent_ii/cedar_role_contract.py` binds verified Entra app-role GUIDs to explicit Reader/Developer/Admin tool eligibility and target-qualified actions. Unknown roles, drift, unhealthy policies and forged fields are denied. Source-level plans do **not** authorize actual Cedar/GitHub operations. Student lab: `docs/CAMCP-59.md`; tests: `python -m unittest tests.test_camcp59_roles -v`; demonstration: `python -m scripts.camcp59_role_demo --out evidence/camcp59-offline.json`. No cloud resources changed.

## CAMCP-60 — trusted repository/resource context (offline)

`src/agent_ii/cedar_resource_context.py` binds CAMCP-59's current role+qualified action preflight to a protected per-user tenant/repository grant with exact owner/repo/path/ref, current catalog revision, sensitivity ceiling and a hash of independently verified tool arguments. Unexpected arguments or forged model fields, expired/revoked/sensitive grants, source outages and stale roles fail closed. **This is OFFLINE_REVIEW_ONLY**, not Cedar source validation, a deployment or permission to execute GitHub tools. Run `python -m unittest tests.test_camcp60_resource_context -v` and `python -m scripts.camcp60_resource_demo --out evidence/camcp60-offline.json`; read [`docs/CAMCP-60.md`](docs/CAMCP-60.md) for the seven student gates and real acceptance requirements.

### CAMCP-61 — Cedar source and schema-validation handoff (offline)

- `src/agent_ii/cedar_policy_pack.py` generates exact-user, exact-repository read-only Cedar source with explicit write/search forbids; no AWS validation, deployment or execution.
- `scripts/camcp61_cedar_demo.py` exports synthetic `.cedar` review files and a sanitized offline evidence report.
- `tests/test_camcp61_policies.py` tests default-deny constraints and attacks.
- `docs/CAMCP-61.md` is the seven-gate student lab and required AWS-generated-schema validation checklist.
- Run: `python -m unittest tests.test_camcp61_policies -v` and `python -m scripts.camcp61_cedar_demo`.

**Do not deploy the synthetic Cedar examples.** The real Gateway tool manifest must be independently validated by AgentCore with `FAIL_ON_ANY_FINDINGS`, and any schema mismatch is a deployment blocker. Write operations remain prohibited pending CAMCP-62.

### CAMCP-62 — Single-operation privileged approval claim (offline source)

`src/agent_ii/cedar_approvals.py` adds fail-closed, exact-operation human approval metadata validation and a DynamoDB conditional one-time `APPROVED -> CLAIMED` reference adapter. It is **not** a deployed approval issuer, verified human review, actual Cedar permit, execution credential, or GitHub write. CAMCP-61 policies still forbid write tools, and the existing GitHub `/readonly` target cannot perform writes. Run `python -m unittest tests.test_camcp62_approvals -v` and `python -m scripts.camcp62_approval_demo --out evidence/camcp62-offline.json`. Read `docs/CAMCP-62.md` for seven student gates, protected issuer/IAM boundaries, real CAS race test, signed audit and live acceptance requirements.

### CAMCP-63 — Cedar Gateway ENFORCE rollout (offline source checkpoint)

`src/agent_ii/cedar_enforce_rollout.py`, `scripts/camcp63_enforce_demo.py`, `tests/test_camcp63_rollout.py`, and `docs/CAMCP-63.md` provide a guarded **REVIEW_ONLY** `UpdateGateway` request preview and a full seven-gate enterprise rollout/rollback runbook. The demo produces `evidence/camcp63-offline.json`. **No AWS update, Cedar schema validation, policy-engine testing, or GitHub invocation is executed by this package.** The compact SDK-shaped request must never be used as a live update without a protected administrative adapter that independently validates reviewed evidence and preserves the complete live Gateway configuration.

### CAMCP-64 — Fail-closed execution-time reauthorization (offline reference)

See `docs/CAMCP-64.md`; new source `src/agent_ii/cedar_execution_guard.py`, tests `tests/test_camcp64_execution_guard.py` and demo `scripts/camcp64_execution_demo.py`. This stage checks fresh policy/identity/registry/approval/credential-source evidence for synchronous and queue preflight, denies dependency outages, and burns duplicate queue claims. It **does not dispatch** a tool, call AWS or prove live policy enforcement. Live gates X01–X16 are NOT_RUN.

### CAMCP-65 — Cedar adversarial acceptance and guarded live evidence

New `src/agent_ii/cedar_acceptance.py`, `scripts/camcp65_acceptance.py` and `tests/test_camcp65_acceptance.py` provide a strict 26-case **DEV/STAGING live evidence template**, structured independent-review requirements, token-pattern sanitization and 18 CAMCP-64-source-based **OFFLINE_SIMULATED** failure injections. `docs/CAMCP-65.md` is the seven-gate student manual. **No AWS policy evaluation, Entra/Graph verification, GitHub call, IAM bypass test, credential exchange, queue delivery, approval race or signing is performed by the template or offline simulation.** The `review` mode returns exit 2 for incomplete ledgers and always reports `production_certified=false`. Do not treat synthetically filled evidence as live.


### CAMCP-66 — Cedar operations handbook and individual architecture defense

Read [`docs/CAMCP-66.md`](docs/CAMCP-66.md) for the full seven-gate operator lab, [`docs/CAMCP-66-STUDENT-DEFENSE.md`](docs/CAMCP-66-STUDENT-DEFENSE.md) for the graded 100-point individual student assessment and 20 oral questions, and [`docs/CAMCP-66-HANDOFF.md`](docs/CAMCP-66-HANDOFF.md) for end-to-end deployment blockers and operator ownership. `src/agent_ii/cedar_operator.py` adds 20 strict operator controls, an eight-part grading contract, and a structural review against CAMCP-65's 26 live acceptance gates. `scripts/camcp66_handoff.py` safely emits a template or reviews evidence **references**, never original cloud logs or signature authenticity. The provided templates remain NOT_RUN, review exits 2, and `production_certified` is always false. No AWS, Entra, GitHub, DynamoDB or SQS actions are performed.


## CAMCP-8 — Step Functions and Lambda execution
See `docs/CAMCP-8.md` and `src/workflows/standard_execution.py`. `python -m scripts.camcp8_workflow_demo` emits a **non-deployable review-only** AWS Step Functions Standard ASL draft. It includes guarded approval callback and reauthorization placeholders, without GitHub execution, token storage, state persistence, or live AWS validation. Stories CAMCP-67..74 track the implementation.

### CAMCP-67 — Bounded Standard workflow and execution-trust contract

`src/workflows/bounded_standard.py` extends the CAMCP-8 eight-state offline starter into a 13-state **review-only** ASL Standard workflow with five dedicated same-account Lambda identities, validated approval-required routing from the validation Lambda, bounded callback heartbeat/timeout, explicit fail-closed decisions, a reservation gate and a checkpoint gate. Reservation and checkpoint are placeholder tasks without automatic retries, not implemented cloud side effects. No actual GitHub dispatch, Cedar call, callback token or checkpoint persistence is implemented. Run `python -m scripts.camcp67_bounded_demo --out evidence/camcp67-offline.json --asl evidence/camcp67-standard.asl.json` then follow `docs/CAMCP-67.md`; the local structural checks do not replace AWS ValidateStateMachineDefinition or independent IAM/security review.

### CAMCP-68 — Bounded Lambda authorization tasks (offline source)

New `src/workflows/lambda_tasks.py` defines strictly parsed **reference-only** Step Functions task events and a protected current-authorization source interface. It checks exact digest, policy/catalog/workflow revisions, freshness, consent, Cedar `ENFORCE`, emergency revocation, user-bound broker and approved read-only GitHub resources. The `lambda_handler()` deliberately always emits `DENIED` until authenticated live adapters are implemented; `assess_task()` returns **OFFLINE_CONTRACT_REVIEW_ONLY**, never a real Step Functions permit, approval claim, checkpoint, or tool dispatch. Run `python -m unittest tests.test_camcp68_lambda_tasks -v` and `python -m scripts.camcp68_lambda_demo --out evidence/camcp68-offline.json`. Read `docs/CAMCP-68.md` for all seven gates and live blockers. GitHub `/readonly`, CAMCP-61 write forbids, and all previous live acceptance requirements remain intact.

### CAMCP-69 — Secure human-approval callbacks and token-vault boundaries (offline source)

New `src/workflows/approval_callback.py` enforces a strict reviewer intent (only opaque approval reference and APPROVE/REJECT), protected same-account execution/generation binding, current independent reviewer+MFA+role, requester revocation, Cedar ENFORCE and repository/consent checks. Its injected-table `DynamoCallbackClaims` shows a conditional single-use claim shape. **No token is generated, read, stored, displayed, or sent to Step Functions;** initializer and reviewer Lambda placeholders always `DENIED`. Even a successful local claim returns `OFFLINE_CALLBACK_REVIEW_ONLY`, never `APPROVED` or an executable callback. Run `python -m unittest tests.test_camcp69_callback -v` and `python -m scripts.camcp69_callback_demo --out evidence/camcp69-offline.json`; follow `docs/CAMCP-69.md` for the seven-gate lab and sixteen **NOT_RUN** real callback/IAM/vault acceptance tests. CAMCP-61 write forbids and GitHub `/readonly` remain active.

### CAMCP-70 — SQS / EventBridge secure event ingress (offline source)

`src/workflows/event_ingress.py` implements strict reference-only event admission, a typed protected-source contract and simulated one-time claim checks. The safe `sqs_lambda_handler()` returns *all* SQS message IDs as partial batch failures and never invokes StartExecution or acknowledges an unimplemented operation. `review_infrastructure()` emits an explicitly non-deployable EventBridge→SQS→Lambda/DLQ configuration with bounded timeouts and `ReportBatchItemFailures`; the real mapping must enable that feature, otherwise function results may not be respected. Run `python -m unittest tests.test_camcp70_event_ingress -v` and `python -m scripts.camcp70_event_demo --out evidence/camcp70-offline.json`. See `docs/CAMCP-70.md` for the seven student gates and 18 live **NOT_RUN** checks. No AWS resources or GitHub calls are made. Future CAMCP-71/72 stories must implement durable admission and downstream idempotency before an event consumer is activated.

### CAMCP-71 — DynamoDB/S3 durable checkpoint source contracts

`src/workflows/durable_checkpoint.py` provides reference-only checkpoint inputs, a protected-source interface, a strict read/recovery reviewer, mocked-client SSE-KMS + immutable S3 put followed by a version-checked DynamoDB pointer update, and a fail-closed Lambda stub. `docs/CAMCP-71.md` contains seven student gates and **18 not-yet-run** real AWS acceptance checks. The code never constructs an AWS client on its own; injected clients are mock fixtures and **must not be connected to production** without independently authenticated authorization/dispatch. Checkpoints are not GitHub write idempotency. Run `python -m unittest tests.test_camcp71_checkpoints -v`, then `python -m scripts.camcp71_checkpoint_demo --out evidence/camcp71-offline.json`.

### CAMCP-72 — Idempotent GitHub write ledger and ambiguous-outcome reconciliation (offline source)

`src/workflows/github_idempotency.py` adds a strict reference-only operation intent, current protected write/approval/consent interface, injected-table DynamoDB NEW->RESERVED conditional claim, and conservative `UNKNOWN_OUTCOME` reconciliation requiring exact commit marker and trusted GitHub provenance (not a matching file digest alone). All reviews are `OFFLINE_IDEMPOTENCY_REVIEW_ONLY`; no GitHub write, actual AWS call, real commit, permission permit or deployed retry worker is performed. `lambda_handler` always DENIED. Run `python -m unittest tests.test_camcp72_idempotency -v` and `python -m scripts.camcp72_idempotency_demo --out evidence/camcp72-offline.json`. Follow `docs/CAMCP-72.md` for all seven student gates and 18 **NOT_RUN** live acceptance checks. CAMCP-61 explicit write forbids and GitHub `/readonly` remain in force until separately reviewed and deployed.

### CAMCP-73 — Workflow/Callback/Queue/Checkpoint/GitHub adversarial acceptance (offline)

`src/workflows/live_acceptance.py` adds a strictly ordered 32-case DEV/STAGING live acceptance ledger. The `scripts.camcp73_acceptance` CLI supports `offline`, `template`, and `review` with reference-only JSON evidence. `offline` runs 18 synthetic contract-level failure injections reused from CAMCP-64 and CAMCP-72 and checks fail-closed Lambda placeholders. The live ledger starts with all 32 `NOT_RUN`, and an incomplete `review` exits `2`. **Even synthetic all-PASS evidence is never certified.** No real AWS/GitHub/Entra calls or changes occur. Student/operator instructions: `docs/CAMCP-73.md`. Run with `PYTHONPATH=src:.` for legacy imports; the GitHub `/readonly` and Cedar write forbids remain active. CAMCP-74 follows with the operator handbook and student defense.

## CAMCP-74: Step Functions operator handbook and individual defense

- `docs/CAMCP-74.md`: seven-gate deployment/runbook, privileged IAM, callback, SQS/EventBridge, DynamoDB/S3, unknown GitHub outcomes, monitoring/cost and independently approved teardown.
- `docs/CAMCP-74-STUDENT-DEFENSE.md`: 100-point individual grading rubric, 20 oral questions and critical-failure cases.
- `docs/CAMCP-74-HANDOFF.md`: eight-story source handoff and remaining DEV/STAGING security blockers.
- `src/workflows/workflow_operator.py`, `scripts/camcp74_handoff.py`, `tests/test_camcp74_operator.py`: strict 24-control paper-trail checker cross-verifying the CAMCP-73 32-gate ledger, with explicit `production_certified=false`.
- `evidence/camcp74-operator-manifest.json` defaults to all 24 NOT_RUN. The provided review intentionally exits 2.

**No AWS operations were executed.** The existing GitHub `/readonly` target and explicit Cedar write forbids remain unchanged. Operator references and grades are NOT independently authenticated security evidence.


## CAMCP-9 — Agent II LangGraph/LangChain foundation

- `src/orchestration/route_foundation.py`: deterministic direct MCP bypass vs authorized bounded graph planning, checked against protected source contracts and pinned model/classification/environment. OFFLINE_REVIEW_ONLY; not execution authority.
- `tests/test_camcp9_routing.py`: role, model, classification, catalog and consent adversarial tests.
- `scripts/camcp9_routing_demo.py`: offline examples.
- `docs/CAMCP-9.md`: seven-gate student lab.
- Jira CAMCP-75–82: contract, route policy, graph runtime, provider adapters, tool guard, telemetry, live acceptance, operator manual.

Run: `export PYTHONPATH=src:. && python -m unittest discover -s tests -q`.

## CAMCP-75 — Graph state contracts and direct-MCP bypass

`src/orchestration/graph_contract.py` introduces strict public graph requests, protected plan/tool bindings, dependency-ordered steps and reference-only result envelopes. `review_graph()` delegates initial authorization to CAMCP-9's `select_route` and **never even requests a graph plan** on the direct-MCP path; planning requires a current protected exact-tool grant, digest binding and bounded route budget. Reauthorization is checked again after plan lookup, but source metadata is **not authenticated**, and there is no live execution, LLM call or MCP request. All outputs explicitly deny actual tool execution. Read `docs/CAMCP-75.md` for seven student gates and 15 DEV/STAGING live checks (all NOT_RUN). Run `export PYTHONPATH=src:.`, `python -m unittest tests.test_camcp75_graph_contract -v`, then `python -m scripts.camcp75_graph_demo --out evidence/camcp75-offline.json`. CAMCP-76 will implement the reviewed classification/model registry.

### CAMCP-76 — Agent II model policy registry (offline foundation)

New module `src/orchestration/model_registry.py` adds trusted, pinned model and region/classification/environment budgets with fail-closed fallback review. `ModelIntent` cannot supply roles, provider IDs, endpoints or credentials. Direct MCP performs zero registry queries and zero inference. `review_model_route` always returns `OFFLINE_MODEL_POLICY_REVIEW_ONLY`, never execution permission. No real LangChain, Bedrock, Vertex or local inference has occurred. See `docs/CAMCP-76.md` for seven gates and live requirements.

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp76_model_registry -v
python -m unittest discover -s tests -q
python -m scripts.camcp76_model_demo --out evidence/camcp76-offline.json
```

### CAMCP-77 — Bounded LangGraph review graph

`src/orchestration/bounded_graph.py` defines `StateGraph` nodes and conditional edges for protected plan review, per-step reauthorization **source checks**, and metadata-only response. Direct MCP requests bypass graph compilation and all plan reads. `docs/CAMCP-77.md` gives the seven-gate student lab. Run `PYTHONPATH=src:. python -m unittest tests.test_camcp77_bounded_graph -v` and `python -m scripts.camcp77_graph_demo --out evidence/camcp77-offline.json`. LangGraph is **not installed in this build environment**, so real `StateGraph.compile/invoke` is NOT verified; the injected builder tests topology only. No LLM/MCP/Cedar/cloud calls or privileged write execution are performed.

### CAMCP-78 — Pinned multi-LLM provider adapters (source checkpoint)

`src/orchestration/provider_adapters.py` binds exact CAMCP-76 reviewed models to non-executable LangChain provider recipes: `langchain_aws.ChatBedrockConverse`, `langchain_google_genai.ChatGoogleGenerativeAI` for Vertex-backed Google GenAI after reviewed SDK pin, and `langchain_ollama.ChatOllama`. Direct MCP reads no model registry. No actual SDK import, client construction, credential request or inference occurs. See `docs/CAMCP-78.md` (seven gates, P01–P16 live acceptance pending), `tests/test_camcp78_provider_adapters.py`, and `scripts/camcp78_provider_demo.py`.

### CAMCP-79 — MCP graph tool-call normalization (offline source checkpoint)

See [`docs/CAMCP-79.md`](docs/CAMCP-79.md) and `src/orchestration/tool_security.py`. Model proposals are untrusted; the protected catalog and graph plan bind exact target/tool/argument digest, current policy, user consent and read-only scope. The module produces **review-only receipts**, not tool permits. Run `PYTHONPATH=src:. python -m unittest tests.test_camcp79_tool_security -v` and `python -m scripts.camcp79_tool_demo --out evidence/camcp79-offline.json`. No live MCP dispatch or Entra/Cedar/GitHub verification is enabled; live T01–T16 gates remain NOT_RUN.

### CAMCP-80 — Graph telemetry and token/cost budget contracts (offline)

See [`docs/CAMCP-80.md`](docs/CAMCP-80.md). `src/orchestration/telemetry_budget.py` provides strict trace identifiers, protected budget policy interfaces, non-executable token/cost reservation drafts, mocked DynamoDB conditional-update shape, and metadata-only `AuditEvent` accounting. **No live model invocation, billing reconciliation, per-user atomic quota, cancellation supervisor, or AWS logging audit was performed.** Student commands: `PYTHONPATH=src:. python -m unittest tests.test_camcp80_telemetry -v`; `python -m scripts.camcp80_telemetry_demo --out evidence/camcp80-offline.json`. Live B01–B18 gates remain NOT_RUN; all review receipts are non-executable.
