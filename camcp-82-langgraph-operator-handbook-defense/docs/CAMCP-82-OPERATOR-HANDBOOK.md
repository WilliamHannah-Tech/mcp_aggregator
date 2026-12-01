# CAMCP-82 — LangGraph/LangChain Operator Handbook

**Epic:** CAMCP-9 — LangGraph and LangChain Orchestration  
**Jira:** CAMCP-82  
**Status:** Standalone handbook and structural-evidence checker complete. **No live deployment or security certification.**  
**Prerequisite:** Complete CAMCP-81 real DEV/STAGING acceptance (all 32 tests in this package default to `NOT_RUN`). The previous CAMCP-80 cumulative source ZIP is not available to this package. Merge these files into the original `camcp-13` repository under change control and rerun the full tests there.

## What we are operating

```text
Signed Entra identity + current Graph entitlements
                 |
           Agent II route
                 |
       Cedar ENFORCE / Gateway
         |                 |
      DIRECT_MCP       GRAPH_PLAN
      no LLM           pinned approved provider
         |                 |
         |           LangGraph: plan / authorize / tool review / respond
         |                 |
         +-------> Protected MCP dispatch boundary <-------+
                     | current consent, repo, tool schema
                     | exact outgoing argument digest
                     | atomic claim + quota reservation
                     v
                Approved MCP tool
```

CAMCP-75 specifies immutable state/plan/result contracts, CAMCP-76 model registry and classification ceilings, CAMCP-77 `StateGraph` review topology, CAMCP-78 provider-construction recipes, CAMCP-79 tool-call normalization and CAMCP-80 cost/trace contracts. **The reviewed source from earlier stories includes offline placeholders.** Nothing in this handbook makes a review receipt executable or transforms source tests into a proven live security posture.

## Gate 01 — Authorized environment and change inventory

1. Obtain named approval for a dedicated DEV/STAGING AWS account and GCP project; record owner, Region, expected Bedrock and Vertex model IDs, VPC/egress, IAM roles, GitHub MCP target, Cedar policy engine and Agent II version. No production experiments.
2. Capture a reviewed repository commit and a reproducible lockfile for Python, `langgraph`, `langchain-core`, `langchain-aws`, `langchain-google-genai`, `langchain-ollama`, Pydantic and cloud SDKs. Run dependency/SBOM and license scanning.
3. Validate service existence separately: AWS Step Functions, Lambda functions, SQS, DynamoDB, S3/KMS, Bedrock, AgentCore Gateway and Cedar policy binding; GCP Vertex project/region/credentials. Never substitute synthetic fixtures for real resources.
4. Record sanitized inventory references in the private change ticket; keep OAuth/STS credentials, callback task tokens, prompts and private file contents out of tickets and logs.

**Gate outcome:** change approval and target-environment inventory, no deployment.

## Gate 02 — Route policy, identity and Cedar

1. Confirm cryptographic validation of Entra JWT (`iss`, `aud`, signature, lifetime), current Graph role and revocation; bind tool permissions to the same user/tenant.
2. Verify Cedar `ENFORCE` is actually attached to the active Gateway. Test wrong role/repository, `LOG_ONLY`, detached engine, stale catalog and direct target IAM bypass. Denials must be observed at the service boundary.
3. A direct authorized single MCP request must bypass all LLM construction, model registry lookup and graph invocation. **Direct does not mean unprotected:** it still needs current identity and per-tool authorization.
4. Never use prompts, model output, cached prior decisions or a validated Pydantic object as authorization evidence.

**Gate outcome:** A01–A05, A18–A19 and A22 real negative evidence.

## Gate 03 — Provider construction and data governance

1. Review the immutable model registry: approved exact provider, model ID, project/account/Region, endpoint alias, classification ceiling, allowed environment, logging/retention policy, approved fallback order and budgets.
2. Pin real LangChain SDK versions and verify the constructor behavior with safe synthetic data. For new Google Vertex implementations, test the consolidated Google GenAI integration in explicitly verified Vertex mode; do not assume the older `ChatVertexAI` adapter still matches current releases.
3. Bind AWS IAM / STS permissions to the specified Bedrock model and Region; bind GCP workload identity to the intended project and Vertex endpoint. Keep arbitrary `base_url`, `api_key`, `model_provider` and dynamic configurable fields out of caller-provided input.
4. A fallback model must satisfy every original classification, residency, environment, logging and budget requirement. A provider outage must not silently widen the allowlist.
5. Independently inspect Bedrock model invocation logging and Google provider logging; an application `AuditEvent` lacking prompt text does not guarantee vendor-side prompts are unlogged.

**Gate outcome:** A06–A13 and A23 real model-permission/region/logging evidence.

## Gate 04 — Graph execution and MCP dispatch

1. In a pinned DEV image, actually import `StateGraph`, compile, invoke a read-only graph, inspect conditional edges and verify recursion/step limits. CAMCP-77's injected fake-builder tests are not this acceptance test.
2. For approved graph plans, verify strict Pydantic schema and approved tool-plan binding. Reject model-invented tools, altered argument digests, prompt-injected tool descriptions, malicious retrieved text and unsupported nested parameters.
3. Use a separate protected adapter to authorize **every outbound MCP request immediately before dispatch**, including exact server/tool/schema/repository/ref/current consent. No graph review receipt or model-generated command is an execution capability.
4. Reauthorization must also occur after interrupts, queue replay, redrive, temporary provider outage and employee revocation. CAMCP-61 GitHub write forbids and the `/readonly` target remain active until a separate write-specific security review.
5. Keep graph state/checkpoints reference-only; no OAuth tokens, callback tokens, raw tool output, prompt text or private user data.

**Gate outcome:** A14–A22 and A29 real runtime/dispatch evidence.

## Gate 05 — Budgets, telemetry, error and cancellation

1. Reserve tokens/spend **atomically** in a per-tenant/user/operation ledger before invoking a model. Deduct a reserved attempt from concurrent available budget in one conditional transaction; prevent duplicated queue/graph invocations from reserving twice.
2. At runtime enforce node/recursion limit, wall-clock timeout, provider request timeout, token output caps, retry count, per-user and per-tenant quotas, and cancellation. A graph recursion limit alone does **not** stop blocked I/O.
3. Reconcile provider `usage_metadata` with the reserved attempt, actual provider billing, cache behavior and retries. A model's reported token metadata is not a hard billing guarantee.
4. On ambiguous provider completion or lost response, keep a durable `UNKNOWN_OUTCOME` / reconciliation record; do not blindly make repeated charge-bearing requests.
5. Log only trace/event hashes, node, status, redacted counts, latency and bounded estimated spend. Prohibit raw prompts, provider responses, repository content and OAuth/STS secrets. Audit trace propagation from intake to tool dispatcher.
6. Alarm on deny spikes, model selection failure, orphaned reservations, duplicate attempts, user quota breaches, Step Functions redrives, queue backlog and daily budget thresholds. Correlate billing against actual account bills.

**Gate outcome:** A24–A28 and A31 real metering and alarm evidence.

## Gate 06 — Troubleshooting and rollback

| Symptom | Diagnose | Fail-safe response |
|---|---|---|
| Direct route unexpectedly calls LLM | Route/plan branch, model-client constructor tracing | Disable unintended model route; do not remove Cedar |
| Unauthorized model or region selected | Registry revision, pinned endpoint/project, immutable provider config | Deny/stop calls; revoke provider permissions |
| `ChatVertexAI` or Google SDK constructor fails | Installed SDK versions, Vertex mode, project/location, model availability | Quarantine provider; use only separately approved fallback |
| Bedrock 403 or GCP 403 | Correct principal, IAM role, model access, region, and policy engine | Keep DENY; do not use broad admin credentials |
| MCP tool call or bad schema | Actual catalog schema and exact outgoing JSON digest | Deny, audit sanitized failure, fix binding |
| Prompt injection from tool result | Untrusted content normalization and plan escalation | Quarantine result, deny proposed follow-up |
| Graph infinite loop/fanout | Recursion, per-node attempts, user quota and ledger claims | Cancel execution, close admissions, preserve trace |
| Budget exceeded | Atomic reservation, provider usage, duplicate retries | Stop further calls; reconcile reservations |
| Secrets found in logs | Provider-side logging and application telemetry/KMS policy | Revoke/rotate credentials; restrict log access and preserve incident evidence |
| Worker stops after writing GitHub | CAMCP-72 unknown-outcome ledger and commit provenance | Hold and reconcile; never blindly repeat write |

**Containment and rollback:** quarantine the affected tool/provider, disable new graph admissions, revoke compromised user consent and credentials, retain tamper-evident evidence, and restore the last *approved* immutable registry/dependency revision. Never downgrade Cedar from `ENFORCE` to `LOG_ONLY`. `StopExecution` does not undo prior GitHub commits or provider costs. A CDK destroy or IAM rollback requires exact stack/account ownership and independent approval; maintain evidence-retention and legal-hold requirements.

**Gate outcome:** A30 and operator controls O20–O23.

## Gate 07 — Live security signoff and student defense

Complete all **32 CAMCP-81 live gates** using independently observed, timestamped DEV/STAGING results, and all **24 CAMCP-82 operator controls**. Each PASS must include expected result, measured duration where applicable, environment reference, source evidence and reviewer reference. A missing prerequisite is `BLOCKED` or `NOT_RUN`, never PASS. A negative test must demonstrate the protected boundary really rejected the attempt.

The accompanying CLI checks **structure**, not live authenticity. A fully populated manifest remains `production_certified=false`. Security owner must independently validate original provider, IAM, Cedar, CloudTrail, audit and billing outputs and signed reviewer identity; the user's Jira entry alone is not a signed attestation. Students complete `CAMCP-82-STUDENT-DEFENSE.md` as a separate individual examination.

## Live-test blockers and epic handoff

- CAMCP-81 is **To Do**: do not claim any of its gates passed.
- Earlier source modules include review-only/fail-closed code; real `StateGraph` runtime import/invocation, provider constructor integration, authenticated authorization and actual MCP dispatch may remain incomplete.
- True durable budget reservation and provider usage reconciliation need real AWS/GCP tests, not the CAMCP-80 simulated ledger interface.
- None of the current provider/MCP/callback/queue acceptance results are signed and independently verified in this deliverable.
- **Release position:** CAMCP-9 source and training handoff drafted; the epic cannot be marked production-ready or securely deployed on this evidence alone.
