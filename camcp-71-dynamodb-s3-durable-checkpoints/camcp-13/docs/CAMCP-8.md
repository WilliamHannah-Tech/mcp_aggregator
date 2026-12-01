# CAMCP-8 — Step Functions and Lambda Execution (foundation)

**Scope:** AWS Step Functions **Standard** orchestration, Lambda tasks, SQS/EventBridge, human callback, S3/DynamoDB checkpointing, fresh Cedar authorization and idempotent GitHub writes. This package is a **source-only, non-deployable review foundation**. The emitted ASL draft never invokes GitHub and does not persist checkpoints: these are later child stories.

## Seven student gates

### Gate 01 — Interpret the architecture and boundaries
Identify AgentCore Gateway, Entra, Agent II/Cedar, AgentCore Identity, Step Functions, protected Lambdas, SQS, EventBridge, DynamoDB and S3. Explain why the state machine is **Standard**, not Express, for long-running human callbacks. Use only opaque operation IDs and argument hashes in the workflow input; do not serialize access tokens, task tokens or confidential GitHub content into the execution history.

### Gate 02 — Generate and locally review an ASL Standard blueprint
Run `python -m scripts.camcp8_workflow_demo --out evidence/camcp8-offline.json --asl evidence/camcp8-standard.asl.json` and inspect `ValidateRequest`, `NeedsApproval`, `WaitForApproval`, `Reauthorize`, `VerifyCurrentPermit`, `Checkpoint`, `Succeeded`, `Denied`. The ASL has no GitHub dispatch state by design, because the existing GitHub target is `/readonly` and CAMCP-61 forbids write operations. *Local structural checks do not constitute AWS state machine validation.*

### Gate 03 — Design protected Lambda integrations
Implement authenticated IAM-scoped Lambdas for validation, human approval token vault, current Cedar ENFORCE and repository-permission reauthorization, and checkpoint reference storage. Every tool call needs a new authorization decision at execution time; earlier workflow approval is not a permit. Limit retries and catch unhandled failures into Denied.

### Gate 04 — Human approval with task tokens
Use `arn:aws:states:::lambda:invoke.waitForTaskToken`. `TaskToken` is a bearer capability: only the protected callback handler receives it, no student JSON, task history exports, CloudWatch logs, or external review links. Only independently authenticated reviewer workflows may invoke `SendTaskSuccess` / `SendTaskFailure` from approved same-account IAM principals. Do not release the callback merely because a client says `approved=true`. Require expiry, use-once consumption and independent approval record checks.

### Gate 05 — Eventing, checkpoints and recovery
Design EventBridge input rule, SQS+DLQ consumer, DynamoDB atomic idempotency claim, S3 SSE-KMS immutable encrypted evidence/checkpoints. SQS can redeliver; State Functions retries and timeouts can duplicate side effects. Commit an operation record before invoking a write and reconcile unknown results; never assume external GitHub writes are exactly-once from Step Functions orchestration alone.

### Gate 06 — Live operator acceptance (NOT RUN)
Only after CAMCP-63/65/66 live security signoff: deploy into DEV, validate ASL using AWS `ValidateStateMachineDefinition`, verify actual IAM, exercise callback pause/resume, expired token, approval revocation, Cedar/Graph outages, idempotent retries, duplicate EventBridge/SQS, durable checkpoint recovery, timeout, DLQ and rollback. GitHub writes remain denied until an explicitly reviewed write-capable target is independently deployed with new Cedar approval policies.

### Gate 07 — Individual defense and teardown
Explain what a task token authorizes (and what it does not), what Standard exactly-once execution means relative to retryable external GitHub effects, how a worker prevents cross-user token use, and how to recover a pending approval without leaking credentials. Provide sanitized measured DEV evidence reviewed by a separate security operator. Cleanup only explicit disposable DEV resources. Never run `cdk destroy` against retained data keys/tables blindly.

## Story progression
CAMCP-67 Standard workflow contracts; 68 bounded Lambda adapter; 69 task token callback; 70 SQS/EventBridge; 71 Dynamo/S3 checkpoints; 72 GitHub write idempotency; 73 live adversarial acceptance; 74 operator runbook and defense.

## Current limitations
- Blueprint uses `lambda:invoke.waitForTaskToken`, but *no callback Lambda implementation exists in this foundation*.
- `Checkpoint` is only an invocation placeholder; no durable state has been written.
- No GitHub dispatch or actual policy reauthorization is performed.
- No AWS/Entra/GitHub resources have been modified, and generated ASL is not production-approved.

AWS documentation: https://docs.aws.amazon.com/step-functions/latest/dg/connect-to-resource.html ; https://docs.aws.amazon.com/step-functions/latest/dg/connect-lambda.html ; https://docs.aws.amazon.com/step-functions/latest/dg/eventbridge-integration.html
