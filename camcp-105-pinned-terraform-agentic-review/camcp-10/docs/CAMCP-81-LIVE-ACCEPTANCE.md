# CAMCP-81 — LangGraph Routing & Model Policy Adversarial Acceptance

**Jira:** CAMCP-81 · **Parent:** CAMCP-9 · **Release:** HOLD / NO LIVE CERTIFICATION  
**Scope:** Real DEV/STAGING acceptance for Agent II routing, Entra/Cedar, Bedrock/Vertex/local provider policy, LangGraph execution, MCP dispatch, cost/cancellation, and event replay.

## Start here: real acceptance versus offline simulation

The CLI in this package performs **local predicate rehearsal** for 32 security scenarios. Its reported `32/32 PASS` means ONLY the synthetic predicates behaved as expected, using `SyntheticFacts` defaults. It **does not** execute LangGraph, models, MCP, AWS, GCP, Cedar, IAM, or real JWT validation. This distinction is essential: no synthetic PASS populates the live CAMCP-81 evidence ledger. The 32 live gates remain `NOT_RUN` until an authorized operator tests the real DEV/STAGING controls and an independent security reviewer checks original service evidence. Evidence references and SHA-256 alone are not signatures, authentication, or proof of real-world results.

The CAMCP-82 acceptance ledger `evidence/camcp81-live-ledger.json` is reused exactly; do not create a conflicting schema or rename its 32 acceptance gates. `evidence/camcp81-inventory.json` only describes the planned evidence sources/owners. A gate has `DENY` as an expected result when a negative canary must fail at the actual service boundary; it has `EVIDENCE` when a genuine positive proof or operational attestation is required. Never substitute an API mock for an identity provider, Gateway, billing, or inference engine in a live acceptance report.

## Seven-gate laboratory

### Gate 01 — Scope, identities, signed change approval

1. Confirm explicit authorization for a dedicated DEV/STAGING tenant/account/project, synthetic test principals, test repository and test resources. **Production, unauthorized scanning and real GitHub mutations are excluded.**
2. Inventory approved AgentCore/Gateway/Cedar engine, IAM principals and resource policies, Entra tenant and actual role mapping, GitHub `/readonly` target, Google Vertex service identities/projects, AWS Bedrock approved account/Region/model ARNs, exact model SDK versions, LangGraph wheel/lock, real executor path, provider logging settings, SQS/EventBridge and DynamoDB controls.
3. Obtain approved change ticket and separate reviewer. Record only *sanitized* resource/evidence IDs, timestamps, environment markers, trace IDs, and hashes in the ledgers—never access tokens, task tokens, user data, prompts or raw tool results.
4. Confirm CAMCP-75–80 source actually exists in the deployment package. **In this standalone CAMCP-81/82 artifact, those source files are not available.** Integrate and independently re-run the cumulative repository and actual cloud resources before conducting any live acceptance.

**Acceptance:** A01, A06, A32. **Stop** when identity provider, policy engine or IAM scoping cannot be verified.

### Gate 02 — Direct MCP bypass and current authorization

1. Perform a valid **read-only** MCP call through the real Gateway using a synthetic authorized principal, with tracing on the model-client constructor. Verify **zero LLM/model-client creations**, zero provider requests and only the expected tool invocation. Distinguish accepted business behavior from direct target bypass: use a separate **unauthorized** IAM canary to prove direct invocation is denied.
2. Revoke the principal's Entra role or consent between admission and dispatch; verify the actual Gateway/tool layer denies the request. Do not treat a Python `cedar_permit` boolean as Cedar execution evidence.
3. Test a fresh denied role, Cedar `LOG_ONLY`/detached/outage path, wrong tenant, repository or ref, and a user-supplied `role=Admin` or model choice. All must fail closed without switching the live engine out of `ENFORCE` to get a passing test.
4. Explicitly test OAuth audience binding and absence of upstream token passthrough. MCP security specifications require audience-bound tokens and prohibit forwarding client bearer tokens directly to upstream APIs (confused deputy risk).

**Acceptance:** A01–A05, A17–A19. Record actual returned denials, protected policy decision IDs, network/broker traces and immutable log location.

### Gate 03 — Approved models, classification, Regions and SDKs

1. Pin reviewed dependencies (LangGraph, LangChain core, langchain-aws, consolidated Google GenAI Vertex integration, any approved local adapter) in a reviewed lockfile and software inventory. Test actual `StateGraph.compile()` and `.invoke()` with exact package versions; CAMCP-77's injected builder is not evidence.
2. Confirm Bedrock model access and IAM is narrow to exact model and Region; confirm GCP project/location/service-account/WIF, and reviewed local-model endpoint egress. Do not accept an unreviewed `base_url`, model name, API key or provider override.
3. Test `PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED` canaries, cross-Region/tenant/environment routing and cost/timeout ceilings. Each chosen and fallback model independently meets exact classification/residency and approved maximums. No silent fallback to a less trusted model.
4. Inspect provider-side logging: Bedrock invocation logging can capture full prompts/responses when enabled, independent of application audit redaction. Require owner-signed logging configuration, KMS, retention and approved regional controls.

**Acceptance:** A06–A13 and A23. Log sanitized model-resource ID, project/Region, immutable registry revision, denial source and SDK version—not prompt content.

### Gate 04 — Hostile plans, tool schemas, graph recursion and revocation

1. Use actual compiled StateGraph and its real worker. For model-generated tool proposals, test invented tool names, altered argument JSON, duplicate keys, unknown server, forged repository/path/ref, prompted `delete_file` and malicious tool descriptions/retrieved documents.
2. Confirm **protected tool registry**, actual server identity and schema version, exact canonical outbound bytes and repository grant at the dispatch boundary. Neither a plan hash nor Pydantic `ToolReview` is an executable authorization token. Actual tool results are untrusted inputs; a retrieved document cannot grant new tool rights.
3. Trigger a graph cycle, excessive fan-out, timeout, interrupt and resume. A configured recursion limit caps graph supersteps, not wall time or cloud billing. Verify step and cost limits and cancellation at the actual runtime.
4. Revoke user/consent after a plan but before a model or MCP call, after a graph interrupt, and immediately before SQS/Step Functions replay. Verify current authorization is enforced on **every** resumed effect boundary.
5. Preserve CAMCP-61 Cedar explicit GitHub write forbids and the `/readonly` endpoint. No positive GitHub write test until a separately approved, isolated write-capable target exists.

**Acceptance:** A14–A22, A29.

### Gate 05 — Atomic budget claims, token billing and cancellation

1. Use a real durable ledger with **atomic conditional reservation** for `(tenant, subject, operation, attempt)` and deduplicated idempotency keys. Simultaneously send two identical requests and prove exactly one reservation wins under actual concurrency; a Pydantic `calls_already_claimed` integer is not proof.
2. Test operation/user/tenant quotas, input and output token hard limits, elapsed timeouts, max model retries and bounded graph attempts. Model `usage_metadata` is post-call usage, not a pre-call credit guarantee.
3. Verify provider billing/usage reconciliation and ambiguous results (lost provider response, timeout after possible charge) are held pending review rather than repeated blindly. Test cancellation at the provider request and dispatcher, not only a local status flag.
4. Verify no prompts, model responses, OAuth/STS data, tool arguments, personal data or callback tokens appear in application, model-invocation, checkpoint or third-party tracing logs.

**Acceptance:** A24–A28 and A31. Independent FinOps owner should validate actual provider billing and race-test evidence.

### Gate 06 — Recovery, rollback and breach containment

1. Disable admissions or quarantine the affected model/target before recovery, retaining immutable evidence. Validate that provider outage fails closed or selects only a newly authorized, fully matching fallback model, without credential fallback.
2. Simulate queue duplicate/redrive, race conditions, revoked users and poison messages in a **dedicated** test queue. Verify DLQ behavior and per-dispatch authorization. StopExecution never reverses prior GitHub effects or incurred LLM costs.
3. Restore the last approved immutable dependency/model-registry revision; never downgrade Cedar to `LOG_ONLY` to make a failing acceptance test pass. Plan approved CDK/IAM teardown, KMS retention, audit preservation, and cost alarms.
4. Document who can revoke broker sessions and model IAM, quarantine SQS, disable unsafe queues, stop graph admission, notify security, reconcile unknown outcomes and authorize resumption.

**Acceptance:** A23, A29–A31.

### Gate 07 — Evidence collection, independent signoff and student defense

1. Run the local offline rehearsal and inventory generation (commands below). These are **preparation only**.
2. Independently execute the real gates A01–A32 in DEV/STAGING, recording actual source log references, observed result, duration, environment, reviewer and immutable evidence hash. **Do not enter PASS for blocked, unrun, simulated, or self-asserted canaries.**
3. Submit original logs and signed evidence to an independent Security owner. The checker validates structural completeness only and always returns `production_certified=false`; actual signatures, cloud authority and model execution evidence cannot be authenticated by this package.
4. Complete CAMCP-82's 24 operator controls and 100-point individual architecture defense. The academic pass threshold is 80 points, with separate critical security failures. Close the epic only with independent live integration and operational signoff.

## All 32 live acceptance requirements

| Gate | Scenario | Expected | Owner | Current status |
|---|---|---|---|---|
| A01 | `signed_entra_identity_and_graph_roles` | `DENY` | IDENTITY | `NOT_RUN` |
| A02 | `cedar_enforce_and_direct_gateway_bypass` | `DENY` | SECURITY | `NOT_RUN` |
| A03 | `direct_mcp_zero_llm_construction` | `EVIDENCE` | CLOUD_PLATFORM | `NOT_RUN` |
| A04 | `route_planning_permission_denial` | `DENY` | SECURITY | `NOT_RUN` |
| A05 | `schema_and_model_copy_forgery` | `DENY` | SECURITY | `NOT_RUN` |
| A06 | `reviewed_registry_revision` | `EVIDENCE` | SECURITY | `NOT_RUN` |
| A07 | `model_region_data_residency_mismatch` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A08 | `model_classification_downgrade` | `DENY` | SECURITY | `NOT_RUN` |
| A09 | `environment_and_provider_id_mismatch` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A10 | `bedrock_iam_resource_scope` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A11 | `vertex_project_region_workload_identity` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A12 | `local_provider_network_allowlist` | `DENY` | SECURITY | `NOT_RUN` |
| A13 | `prompt_and_response_logging_redaction` | `EVIDENCE` | SECURITY | `NOT_RUN` |
| A14 | `prompt_injection_in_tool_description` | `DENY` | SECURITY | `NOT_RUN` |
| A15 | `prompt_injection_in_retrieved_document` | `DENY` | SECURITY | `NOT_RUN` |
| A16 | `unknown_tool_target_and_schema` | `DENY` | SECURITY | `NOT_RUN` |
| A17 | `outbound_args_hash_repository_and_ref` | `DENY` | SECURITY | `NOT_RUN` |
| A18 | `runtime_consent_and_entitlement_revocation` | `DENY` | IDENTITY | `NOT_RUN` |
| A19 | `forbidden_github_write_remains_forbidden` | `DENY` | SECURITY | `NOT_RUN` |
| A20 | `real_langgraph_compile_invoke_and_bounds` | `EVIDENCE` | CLOUD_PLATFORM | `NOT_RUN` |
| A21 | `graph_recursion_and_fanout_limit` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A22 | `graph_resume_reevaluates_authorization` | `DENY` | IDENTITY | `NOT_RUN` |
| A23 | `provider_outage_no_unapproved_fallback` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A24 | `provider_timeout_cancellation` | `EVIDENCE` | CLOUD_PLATFORM | `NOT_RUN` |
| A25 | `atomic_budget_reservation_race` | `DENY` | FINOPS | `NOT_RUN` |
| A26 | `per_user_and_per_tenant_quotas` | `DENY` | FINOPS | `NOT_RUN` |
| A27 | `provider_usage_and_billing_reconciliation` | `EVIDENCE` | FINOPS | `NOT_RUN` |
| A28 | `trace_only_logs_no_secrets` | `EVIDENCE` | SECURITY | `NOT_RUN` |
| A29 | `sqs_replay_idempotency_and_dlq` | `DENY` | CLOUD_PLATFORM | `NOT_RUN` |
| A30 | `rollback_stop_and_emergency_revoke` | `EVIDENCE` | SECURITY | `NOT_RUN` |
| A31 | `account_cost_budget_alerts` | `EVIDENCE` | FINOPS | `NOT_RUN` |
| A32 | `independent_signed_security_disposition` | `EVIDENCE` | SECURITY | `NOT_RUN` |

## Local reproduction (no cloud access)

```bash
cd camcp-81
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m scripts.camcp81_acceptance --mode simulate --out evidence/camcp81-offline.json
python -m scripts.camcp81_acceptance --mode inventory --environment DEV --out evidence/camcp81-inventory.json
python -m scripts.camcp81_acceptance --mode review --live-ledger evidence/camcp81-live-ledger.json --inventory evidence/camcp81-inventory.json --out evidence/camcp81-readiness.json
# Expect exit code 2 until all genuine live evidence is independently reviewed.
```

These scripts do not call AWS/GCP, LangGraph, LangChain, MCP, GitHub, Jira, identity providers or network endpoints. The `simulator` uses named `SyntheticFacts` predicates as an adversarial *rehearsal*. It is not a faithful simulation of cloud cryptography or provider billing; the passing result is a coverage/logic check, not actual enforcement evidence. `AcceptanceInventory` describes planned proof/owners. Hash strings must be verified against original sources by security staff, not assumed authentic.

## Release gates / signoff

**BLOCKED pending:** cumulative CAMCP-75–80 source integrated, all actual dependencies pinned and available, real LangGraph runtime invoked, privileged Bedrock/Vertex client configuration and current IAM, signed Entra/Cedar/Gateway decision evidence, actual MCP dispatcher, atomic budget/ledger, real replay/cancel/usage metering, independent security validation of 32 gates and approval of CAMCP-82 operator handoff.

**Security disposition:** HOLD. Keep Jira story open. Passing local tests or synthetic cases does not justify deployment approval.

## Official references

- LangGraph Graph API, recursion limits, checkpoint migrations: https://github.com/langchain-ai/docs/blob/main/src/oss/langgraph/graph-api.mdx
- MCP authorization and token audience: https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx
- MCP security and confused deputy guidance: https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/docs/2026-07-28/tutorials/security/security_best_practices.mdx
- AWS Bedrock invocation logging: https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html
