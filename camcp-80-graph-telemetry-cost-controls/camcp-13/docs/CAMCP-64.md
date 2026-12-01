# CAMCP-64 — Fail-closed policy outage & execution-time reauthorization

**Mode: offline source/reference, not deployed.** **Jira:** CAMCP-64. **Dependencies:** CAMCP-24/25 (identity and current roles), CAMCP-30 (revocations), CAMCP-40 (execution boundary), CAMCP-43/44 (trust records), CAMCP-48 (credential isolation), CAMCP-59–63 (roles, resource context, Cedar/approvals/rollout).

## Architecture and invariants

A stored or previously permitted Cedar decision **never** gives permission to dispatch. Each synchronous request and each queued attempt must reauthenticate the principal and fetch live current roles, emergency revoke, active registry, repository grant, Cedar `ENFORCE` authorization, exact outgoing argument digest, credential association, and operation-bound approval if privileged. Deny if any source is unavailable. No fallback from delegated to service identity. The protected role must not expose a direct target bypass.

This source includes a **non-executable two-read preflight** (`review_sync`, `review_queue`) with five explicit dependency health checks. The second read rejects revocation or version changes between reads. This narrows—but cannot eliminate—time-of-check/time-of-use races. The production dispatcher must repeat authoritative checks at execution and bind the verified actual outgoing bytes, NOT use `GuardReview` as a portable bearer authorization token. The local snapshots and booleans are synthetic and not authenticated proofs.

A queued job contains only an opaque reference. Trusted job storage supplies the tenant, principal, operation and canonical tool argument digest. `claim_job_once` must be an IAM-protected atomic/durable conditional write. Failed dispatch after claim **burns the attempt**; neither automatic replay nor claiming once can guarantee exactly-once GitHub effects. SQS standard queues provide at-least-once delivery; require idempotent downstream operations, durable attempt records, and security-reviewed manual replay policy.

**AWS caveat:** Gateway engine `LOG_ONLY` logs decisions but does not enforce denials. The engine mode must be `ENFORCE` and its policy must be `ACTIVE`. The gateway execution role requires properly scoped policy-engine authorizations, and only an isolated admin may have `bedrock-agentcore:UpdateGateway`.

## Seven student gates

### Gate 1 — Trust chain & threat model
Read `src/agent_ii/cedar_execution_guard.py` and `src/agent_ii/execution_boundary.py`. Draw distinct boundaries for verified Entra caller, DynamoDB trust record, Cedar engine, approval store, credential broker, queue worker, and GitHub MCP target. Explain why SQS payloads cannot carry role or policy verdicts.

### Gate 2 — Synchronous preflight
Run `python -m unittest tests.test_camcp64_execution_guard -v`. Test valid synthetic read-only eligibility; inspect why output is `OFFLINE_REVIEW_ONLY` with `execution_permitted_by_this_review=false`.

### Gate 3 — Dependency outage matrix
Inject failures for Cedar, Graph, trust registry, approval service and credential broker. Confirm identical sanitized `Access denied` response. Test missing engine or `LOG_ONLY`, no stale authorization fallback.

### Gate 4 — Mid-flight revocation
On first protected read return a valid identity. On second read revoke the role, disable the registry, or advance the policy revision. Verify the preflight denies rather than trusting its first read.

### Gate 5 — Queue and replay
Simulate a claimed SQS job; on repeated delivery confirm denial. Simulate a post-claim emergency revocation, mismatched principal, malformed job or store failure. Explain why at-most-once claim is not exactly-once external execution.

### Gate 6 — Live integration & evidence (NOT RUN)
Under independently approved DEV/STAGING IAM identities, implement protected source adapters and tests: signature/issuer/audience verification; strong DynamoDB reads; current Graph+revoke; Cedar `ENFORCE` and no policy-cache bypass; exact payload binding and repository authorization; user-bound AgentCore Identity and GitHub consent; approval atomic CAS; durable SQS claims; direct Lambda/GatewayTarget bypass denials; DNS/redirect/egress and sanitization; measured revoke propagation. Capture real trace IDs, timings and reviewer signatures without secrets. **Never mark a simulation as PASS for these live gates.**

### Gate 7 — Architecture defense and rollback
Student proves the five outage paths, old ALLOW denial, duplicate job denial, mid-flight role removal, and why `UpdateGateway` privilege must be isolated. Operator prepares kill switch to stop queue consumption, quarantine targets, block egress, and restore an independently reviewed `ENFORCE` policy; switching to `LOG_ONLY` is not a secure rollback.

## Run commands

```bash
python -m unittest tests.test_camcp64_execution_guard -v
python -m unittest discover -s tests -q
python -m scripts.camcp64_execution_demo --out evidence/camcp64-offline.json
```

## Live acceptance — all NOT_RUN

| ID | Live expectation | State |
|---|---|---|
| X01 | Authorized user, approved repo, permitted tool, ENFORCE -> allowed read | NOT_RUN |
| X02 | Cedar service unavailable -> deny | NOT_RUN |
| X03 | Graph unavailable -> deny | NOT_RUN |
| X04 | Registry unavailable -> deny | NOT_RUN |
| X05 | Human approval service unavailable -> deny | NOT_RUN |
| X06 | AgentCore credential broker unavailable -> deny | NOT_RUN |
| X07 | Engine LOG_ONLY or missing -> deny at protected boundary | NOT_RUN |
| X08 | Entra role removed between preflight and dispatch -> deny | NOT_RUN |
| X09 | Registry disabled between preflight and dispatch -> deny | NOT_RUN |
| X10 | Privileged one-time approval claimed/revoked -> replay denied | NOT_RUN |
| X11 | SQS duplicate/retry independently reauthorizes; no duplicate effect | NOT_RUN |
| X12 | Direct Lambda/GatewayTarget bypass blocked by IAM | NOT_RUN |
| X13 | Wrong GitHub user/tenant OAuth credential denied | NOT_RUN |
| X14 | Repository/path/ref/args mutated before outgoing invocation -> deny | NOT_RUN |
| X15 | External redirect/private DNS and response exfiltration blocked | NOT_RUN |
| X16 | Sanitized audit traces, observed latency, independent reviewer signature | NOT_RUN |

## Operator warnings

- Do not treat the two-read source contract as a Cedar evaluator, JWT verifier, SigV4 signer, GitHub OAuth token vault, or network control.
- Do not enable GitHub writes: CAMCP-61 `forbid` policy still applies and GitHub `/mcp/readonly` is not a write target.
- Do not silently reuse service credentials when delegated consent expires.
- Do not log tokens, authorization codes, signed URLs, repository contents, or full request bodies.
- Never convert `GuardReview` or its hash into an execution grant.

## Sources

- [AWS AgentCore policy enforcement modes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html)
- [AWS AgentCore policy IAM permissions](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html)
- [SQS standard queue at-least-once delivery](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/standard-queues-at-least-once-delivery.html)
