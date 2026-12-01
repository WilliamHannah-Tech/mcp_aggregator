# CAMCP-67 — Bounded Standard Workflow and Execution Trust Contracts

**Project:** Central Agentic MCP · **Epic:** CAMCP-8 · **Jira:** CAMCP-67  
**Mode:** OFFLINE SOURCE LAB. DO NOT DEPLOY THIS SAMPLE WITHOUT A FULL SECURITY AND AWS VALIDATION REVIEW.

## Intended learning outcomes

By the end of this lab students can explain why a durable Step Functions Standard workflow is useful for asynchronous AI-tool operations; differentiate a callback token from a verified human approval; demonstrate explicit default denial and bounded timeouts; verify that an approval decision comes from a trusted Lambda rather than client input; distinguish operation **reservation** from a **GitHub write**; and produce evidence without credentials, source data or fabricated cloud success.

## Architecture and non-goals

CAMCP-67 is a source-generation and structural-check module. It compiles a 13-state draft using **five** distinct Lambda ARNs in one account and Region: validate, approval, reauthorize, reserve, checkpoint. These functions are *not supplied in this package*. A future protected adapter must implement the actual work. No AWS Step Functions execution, Lambda call, SQS event, DynamoDB checkpoint, S3 payload or GitHub request is attempted.

Only an opaque operation reference, canonical tool-arguments SHA-256 digest, and opaque checkpoint reference may enter the caller's `TrustedOperation`. These values are *correlation information*, **not authorization evidence**. A future trusted store must bind them to current Entra identity, exact GitHub target/tool, repository/path/ref, current Cedar policy, consent, approval and registry revisions. There must be no privileged fallback if those sources are unavailable.

**Safety invariant:** neither the starter nor the CAMCP-67 draft invokes GitHub. Existing CAMCP-61 Cedar write forbids, and the read-only GitHub MCP target, remain in force. A reserve-then-checkpoint workflow cannot be treated as an idempotent write implementation.

## Gate 1 — Verify prerequisites and frozen trust boundaries

```bash
python -m unittest tests.test_camcp8_workflow -v
python -m unittest tests.test_camcp67_bounded -v
```

Read `src/workflows/standard_execution.py` and `src/workflows/bounded_standard.py`. Identify the trusted deployment config versus the minimal caller-controlled operation reference. Neither a `role` argument nor an `approval_required` argument is accepted from the user.

## Gate 2 — Generate 13-state Standard workflow

```bash
python -m scripts.camcp67_bounded_demo \
  --out evidence/camcp67-offline.json \
  --asl evidence/camcp67-standard.asl.json
```

Examine: `ValidateRequest → RouteValidation → NeedsApproval` (optional `WaitForApproval → VerifyApproval`) `→ Reauthorize → VerifyCurrentPermit → ReserveOperation → VerifyReservation → Checkpoint → VerifyCheckpoint → Succeeded`; `Denied` is a terminal `Fail` state. All errors must route to denial. **The approval_required boolean is sourced from `$.validation.approval_required`**, the trusted validation task's result, never `$.approval_required` in the original request.

## Gate 3 — Bounded callback, safe task token lifecycle

The callback task uses `arn:aws:states:::lambda:invoke.waitForTaskToken`, plus `TimeoutSeconds` and `HeartbeatSeconds`. Callback tasks are paused, but a Step Functions token is a bearer credential and can resume execution; never log it, put it into student evidence, paste it into Jira or store it in ordinary workflow checkpoints. A protected same-account callback service must vault/forward it and independently verify reviewer identity, MFA, operation binding, expiry, and any revocation before calling `SendTaskSuccess` or `SendTaskFailure`. The callback lambda itself does **not** verify a human by returning successfully. The placeholder heartbeat configuration requires a real heartbeat issuer before use; otherwise the task can time out despite an unexpired human review window. Do not log Step Functions execution input/output that may contain tokens.

## Gate 4 — Fail closed and bound retries

Observe `TimeoutSeconds` on each Lambda Task, maximum workflow duration, bounded retry count on **read-only** validation and reauthorization tasks, and `States.ALL` catch routed to `Denied`. No automatic retry is configured on reservation or checkpoint because they may have durable side effects until proper idempotency is designed. A Step Functions Standard execution is not proof of exactly-once external GitHub effects. Check the 12 offline attacks in the JSON report.

## Gate 5 — Resource reservation and checkpoints

`ReserveOperation` is a placeholder for a real conditional DynamoDB operation reference / idempotency-claim service. `Checkpoint` is a placeholder for DynamoDB/S3 reference persistence. Both require least-privilege IAM, dedicated Lambda identities, conditional claim/revision checks, encrypted storage, retention, replay/ambiguity handling, and exact outgoing arguments. They must never store OAuth access/refresh tokens or raw Step Functions task tokens as part of the operation data. **A reservation without a dispatch does not perform a GitHub write.** For future writes, a conditional claim alone does not provide exactly-once effects; compare GitHub state and use optimistic preconditions/commit identifiers when recovering an ambiguous result.

## Gate 6 — AWS DEV/STAGING live validation (NOT RUN)

A trusted operator, using an authorized DEV role, must first run:

```bash
aws stepfunctions validate-state-machine-definition \
  --definition file://evidence/camcp67-standard.asl.json \
  --type STANDARD \
  --severity WARNING
```

Record the full sanitized result; require `result=OK` and separately review warnings. This command is **documentation for an authorized environment**, not something run here. It validates ASL syntax, not the IAM/authorization truth of the referenced Lambdas. Prior to deploying, implement all five Lambda interfaces (including actual protected authorization and callback heartbeat mechanics), least privilege, CloudWatch log redaction, alarms, dead-letter handling, state-encryption/KMS, and a cleanup runbook. Reauthorize at the actual worker dispatch point, not merely inside the workflow preview. Keep write dispatch DISABLED until CAMCP-63 through CAMCP-66 live Cedar ENFORCE reviews pass.

## Gate 7 — Security evidence and individual architecture defense

Collect independently verified evidence for:

| Case | Live acceptance | Initial status |
|---|---|---|
| 01 | Standard ASL passes AWS ValidateStateMachineDefinition | NOT_RUN |
| 02 | No untrusted caller-approval routing | NOT_RUN |
| 03 | Wrong identity / tenant fails closed | NOT_RUN |
| 04 | Cedar LOG_ONLY / unavailable fails closed | NOT_RUN |
| 05 | Callback token not exposed in logs/evidence | NOT_RUN |
| 06 | Callback expiry and heartbeat handled correctly | NOT_RUN |
| 07 | Unapproved reviewer / replay rejected | NOT_RUN |
| 08 | Fresh permission after callback | NOT_RUN |
| 09 | No retries for unverified side effects | NOT_RUN |
| 10 | Duplicate reservation atomically rejected | NOT_RUN |
| 11 | Dynamo/S3 checkpoint version and encryption | NOT_RUN |
| 12 | No direct target/bypass invocation | NOT_RUN |
| 13 | Revocation before dispatch denied | NOT_RUN |
| 14 | Queue duplicate/replay behavior measured | NOT_RUN |
| 15 | Timeout, failure path, alert and rollback verified | NOT_RUN |
| 16 | Independent operator security signoff | NOT_RUN |

**Oral defense:** (1) Why must `approval_required` come from the validation task? (2) Is a callback token equivalent to independent human consent? (3) Why is a once-only reservation not an exactly-once GitHub write? (4) What happens if the policy engine is down after a callback? (5) How would you prevent GitHub writes being repeated after a timeout? (6) Which IAM principal must own `SendTaskSuccess`? (7) How do you prove that direct GatewayTarget invocation cannot bypass Cedar?

## Source verification commands

```bash
python -m unittest tests.test_camcp67_bounded -v
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests
```

**Review labels:** `LOCAL_STRUCTURAL_REVIEW_ONLY`; `aws_validate_state_machine_called=false`, `github_dispatch_present=false`, `callback_token_issued=false`, `checkpoint_written=false`, `production_approved=false`. These fields are factual limitations, not placeholders to mark true based on synthetic tests.

## Official references

- [AWS ValidateStateMachineDefinition API](https://docs.aws.amazon.com/step-functions/latest/apireference/API_ValidateStateMachineDefinition.html)
- [AWS Lambda Step Functions callback integration](https://docs.aws.amazon.com/step-functions/latest/dg/connect-lambda.html)
- [AWS Step Functions timeout and heartbeat best practices](https://docs.aws.amazon.com/step-functions/latest/dg/sfn-best-practices.html)
- [AWS ASL Task state](https://docs.aws.amazon.com/step-functions/latest/dg/state-task.html)
