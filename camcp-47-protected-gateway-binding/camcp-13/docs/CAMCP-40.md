# CAMCP-40 — Trusted Gateway and Asynchronous Execution Boundaries

**State: source/reference implementation; not a deployed or production-approved executor.**

## Objective

Connect the CAMCP-24/25 identity and revocation trust chain, CAMCP-35 strict client intents,
CAMCP-36 classification, CAMCP-37 tenant/role/tool intersection and CAMCP-39 verified
obligations to **both** synchronous and asynchronous operations. Never mistake a prior
ALLOW, a queue body, a claim of classification, or a policy-decision JSON blob for
an execution credential.

## Architecture

```mermaid
flowchart TD
    Client[Client with Entra access JWT] --> Gateway[AgentCore Gateway with CUSTOM_JWT]
    Gateway --> Interceptor[CAMCP-29/30/32 request interceptor]
    Interceptor --> Sync[Protected synchronous execution adapter]
    Queue[SQS message: opaque job ID only] --> Worker[Protected asynchronous execution adapter]
    Worker --> Store[(Trusted immutable job store)]
    Worker --> Claim[(Atomic conditional claim)]
    Sync --> Auth[Verify JWT + fresh roles + strong revoke read]
    Worker --> JobAuth[Independent delegated subject reauthorization]
    Auth --> Policy[Trusted classification / policies / providers]
    JobAuth --> Policy
    Policy --> Obligation[CAMCP-39 verify obligations]
    Obligation --> Executor[Protected dispatch: IAM & network egress]
```

The README and runbook intentionally **do not** claim the preceding infrastructure
or policy engine is deployed. Existing SQS CAMCP-17 worker is still independent;
CAMCP-40 provides a contract and safe placeholder, not a replacement worker.

## Trusted interface contract

`src/agent_ii/execution_boundary.py` provides:

- `GatewayIntent`: untrusted MCP input only, no identity or security labels.
- `QueueReference`: only an opaque job ID. Never carry raw JWT, roles, principal,
  classification, approval, route or serialized policy decision in the message.
- `StoredJob`: only from a trusted immutable versioned registry; must be created
  under authenticated and authorized submission, with a server-generated job ID.
- `TrustedServices`: protected adapter interface, not suitable for direct
  injection by a network caller. `authenticate_gateway` must verify JWT with
  CAMCP-24 and current Graph entitlement, including CAMCP-30 Dynamo revocation;
  `reauthorize_job` must obtain **fresh current delegated subject authorization**
  independently of any queue contents or the original submission token.
- `ExecutionBoundary`: independently checks policies and CAMCP-39 obligations
  for every operation; **default execution switch is OFF**.
- `PreparedExecution`: short-lived, in-process metadata for a privileged
  dispatcher. Never persist or accept this object as a bearer authorization.
- `lambda_gateway_deny_default` / `lambda_queue_deny_default`: intentionally
  deny all; not an active AWS integration or tool execution handler.

## Seven teaching gates

### Gate 01 — Verify prerequisite projects

Run `python -m unittest discover -s tests -v`. Review CAMCP-24/25 and CAMCP-29/30
trust boundaries. No live resource can be considered ready solely from local unit tests.

### Gate 02 — Map the two paths

Diagram JWT through Gateway + interceptor + protected Lambda for synchronous
calls. Diagram SQS job reference -> trusted immutable job store -> atomic claim ->
**independent current authorization** -> data classification -> policies ->
obligations -> privileged dispatch for asynchronous calls.

### Gate 03 — Test untrusted serialization

Attempt to submit `MCP_Admin` roles, `classification=E1`, `allow=true`, authorization
headers, Cedar decisions, and provider health in client/queue JSON. These fail
schema validation. Verify no logged prompt, JWT, user subject, approval response,
or sensitive tool results.

### Gate 04 — Fail closed before dispatch

Use `python -m unittest tests.test_camcp40_execution -v` and
`python -m scripts.camcp40_demo --out evidence/camcp40-offline.json`.
The offline tests run mock dispatch without network side effects. Real execution
is OFF by default. Test revoked subject, misbound tenant, stale classification,
wrong capability, policy outage, verifier outage, and unsafe E7 external route.

### Gate 05 — Require atomic job claims and replay controls

Production DynamoDB adapter must use conditional writes/transactions to claim an
immutable job ID once, check job status transitions and expected version, and
reject duplicate SQS deliveries. Ensure no auto-resubmission of failed jobs
without a newly authorized operation. This package only exposes a protocol and
in-memory test mock; it **does not** deploy DynamoDB job tables, transactions,
Step Functions updates or SQS source mapping.

### Gate 06 — Live integration, IAM and egress defense (BLOCKED)

Before activating execution, implement and validate **all** of:

1. IAM-isolated production adapter with exact JWT verification, approved `azp`,
   CAMCP-25 Graph role intersection and **strongly consistent** CAMCP-30 revoke check
   for synchronous calls and independently authenticated queue-subject rechecks.
2. Authoritative tenant-and-user-scoped classification catalog, revision-locked
   derived lineage, immutable organization/tenant policy and provider-health
   registry; reject stale versions, including race conditions at dispatch.
3. Durable operation digest bound to actual **sanitized payload bytes**, tool,
   principal, resource lineage and policy version. Current reference hash binds
   metadata but cannot prove actual payload egress, so cannot be used as a
   production security boundary.
4. IAM-authorized approved dispatch, verified durable audit, real secret
   redaction, signed/supervised approvals, provider credential controls and
   network isolation/egress filters to prevent unapproved model calls.
5. DynamoDB transactional job claim/idempotency, DLQ containment and replay
   review; verify principal revocation **after job submission** blocks execution.
6. Explicit, security-reviewed CDK stacks and opt-in integration into existing
   AgentCore GatewayTarget and CAMCP-17 workflow. Verify Gate 01–05 and
   CAMCP-33 L01–L18 with real redacted AWS evidence.
7. No direct Lambda invoke permission outside approved trusted service roles;
   simulate same-account bypass and test no tool/model invocation on a denied case.

### Gate 07 — Student architecture defense

Students explain (a) why queue messages carry an opaque reference rather than
roles, (b) why even a previously allowed job can be denied after revocation,
(c) atomic replay protection vs delivery retries, (d) classification race
protection, (e) why Python types and SHA-256 alone do not prove authenticity,
(f) mandatory CAMCP-39 audit, egress and masking, and (g) direct Lambda bypass.

## Live acceptance matrix

| ID | Scenario | Expected |
|---|---|---|
| E01 | Approved PKCE Gateway request | Authorized *only* for approved tool/route and fulfilled obligations |
| E02 | Direct unprivileged Lambda invoke | Access denied |
| E03 | Missing/wrong JWT `azp` or role | Denied |
| E04 | Employee role revoked after SQS submit | Worker denied at processing time |
| E05 | Dynamo emergency deny after SQS submit | Worker denied at processing time |
| E06 | Graph/Dynamo/classification unavailable | Denied, no dispatch |
| E07 | Duplicate SQS/EventBridge replay | Atomic claim rejects duplicate |
| E08 | SQS body contains role/classification | Ignored/rejected; no policy promotion |
| E09 | E8/E9 on-prem unavailable | No cloud/external dispatch |
| E10 | E7 cloud fallback | Only if all fresh rules/obligations permit |
| E11 | Audit/approval/secret-masking missing | Denied |
| E12 | IAM/egress network denial | Prohibited route physically inaccessible |
| E13 | Policy/catalog changes after queue enqueue | Fresh current policy/classification used |
| E14 | Sanitized CloudWatch traces | No credential/PII leakage |

**ALL live acceptance cases are NOT_RUN** in this package. Do not mark Jira Done.

## Future handoff

- CAMCP-41: AgentCore Cedar Policy Engine is additional policy enforcement;
  must not replace IAM-scoped worker authorization or egress controls.
- CAMCP-42: immutable/approved registry versions, durable sanitized audit,
  real network and provider isolation, cost controls and security signoff.
