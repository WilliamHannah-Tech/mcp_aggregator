# CAMCP-69 — Secure human approval callback and one-time task-token handling

**Jira:** CAMCP-69 | **Epic:** CAMCP-8 | **Stage:** seven-gate student laboratory | **Baseline:** CAMCP-68

**Status:** Source contract implemented and tested locally. Every real cloud acceptance test is **NOT_RUN**. This package neither calls Step Functions nor stores, retrieves, emits, or logs an actual task token. Do not deploy these reference handlers as working callback handlers: they always return `DENIED`.

## Learning objectives

Students will defend the difference between (1) the task token that proves possession of a callback capability, (2) an independently authenticated human decision about an exact operation, and (3) the latest authorization policy at execution. The possession of (1) must never be mistaken for (2) or (3).

## Architecture

1. Step Functions Standard enters CAMCP-67's `WaitForApproval` Task using `arn:aws:states:::lambda:invoke.waitForTaskToken`. Its `TaskToken.$` comes from `$$.Task.Token`, never from an end user.
2. The **dedicated bootstrap Lambda** has a restricted role. In the production implementation, it will seal that token in a customer-managed KMS-encrypted, tightly IAM-scoped store. A random opaque `approval_ref` indexes metadata but can never reveal the token; no task token, hash of token, or vault secret contents is returned to a reviewer.
3. The protected metadata binds the executing AWS account, execution ARN, task-token generation, operation id and *complete canonical tool-argument* SHA-256, current policy/consent revisions, requester tenant/subject, independent reviewer, expiry and status. Changing task generation after timeout invalidates the prior generation.
4. Reviewer portal authenticates a distinct same-tenant human, verifies current reviewer role and actual MFA evidence, loads exactly the requested operation from a protected store, and returns **only** `approval_ref` and `APPROVE` or `REJECT` as caller input. These two fields are never trusted to assert identity, account, token, approval eligibility, or authority.
5. A protected status store performs an atomic conditional `PENDING -> CLAIMED` transition for the current token generation. If a second claimant races, one wins and the other is denied. A claim is *not* a completed Step Functions callback, not a write, and not exactly-once behavior across AWS systems.
6. The trusted dispatcher **must recheck** the current identity, reviewer privilege/MFA, requester authorization, GitHub grant/consent, Cedar `ENFORCE` and emergency revocation after the claim, and retrieve the current encrypted token only inside the same-account restricted dispatcher. Approved decisions call `SendTaskSuccess` with sanitized `{"decision":"APPROVED"}` output. Rejected decisions should fail the task using a sanitized `SendTaskFailure` (or explicitly sanitized rejected output for the `VerifyApproval` Choice). Never include principal, token, repository paths, secrets or raw source exceptions in callbacks.
7. If the AWS callback call times out or outcome is ambiguous, mark `UNKNOWN`, reconcile via Step Functions execution history and the claimed record under strong store permissions; **never automatically retry the same token or reissue approval**. Heartbeats, task deadlines, and task-token regeneration on timeout require separate protected lifecycle management.

**Important scope:** `src/workflows/approval_callback.py` performs only an **OFFLINE_CALLBACK_REVIEW_ONLY** contract check. Its `DynamoCallbackClaims` adapter demonstrates the conditional-write shape on an injected table; it does not provision DynamoDB, IAM, KMS, or claim a real token. The source mocks that return `reviewer_mfa_verified=True`, `cedar_enforce=True` or `independent_reviewer=True` are not identity, Cedar, or MFA proof. Those signals must come from independently authenticated runtime services.

## Gate 01 — Inspect Step Functions callback

Open `src/workflows/bounded_standard.py` and `evidence/camcp67-standard.asl.json` and identify `WaitForApproval`, `TaskToken.$`, heartbeat, timeout, `VerifyApproval`, and `Reauthorize`. Explain that callback success cannot skip fresh authorization. **Never export a live task token to screenshots or CLI output.**

## Gate 02 — Review the protected approval record

Read `ProtectedApproval` and `DecisionIntent`. Show why the intent forbids any caller-provided `reviewer_subject`, `taskToken`, `tenant`, `role` or `approval_record`. Verify the execution ARN's account matches the trusted account and that task-generation numbers are pinned. A SHA-256 digest only identifies a request; it does not authenticate a human.

## Gate 03 — Authorize human decisions

Examine `review_human_callback()` and the independent reviewer criteria. Prove self-approval, revoked reviewer, absent MFA, cross-tenant reviewer, expired request, revoked consent, disabled Cedar `ENFORCE` and service outage are denied without sensitive exception details.

## Gate 04 — Claim and replay resistance

Study `DynamoCallbackClaims.claim_once`. The live store must use strongly consistent reads and conditional state changes and must isolate its access through IAM. Prove at least two separate worker invocations race on one approval and only one succeeds **against real DynamoDB** (NOT_RUN). Then revoke immediately after claim and confirm no callback is sent. Revocation races and atomicity with the external AWS API cannot be resolved by a Python function alone.

## Gate 05 — Token vault and same-account dispatcher

Document a separate KMS-encrypted token vault, short retention and TTL, restricted `states:SendTaskSuccess`, `states:SendTaskFailure`, and heartbeat permissions, CloudTrail alerting and masked logging. AWS task tokens are only usable by callers in the same account. The reviewer-facing API must **never** get `states:SendTask*`, vault-decrypt, or table mutation privileges. Use `SendTaskFailure` for rejected or revoked callback decisions; sanitize `cause` and `error`. This is a design gate, not proof of deployed IAM isolation.

## Gate 06 — Run local tests and plan the live acceptance

```bash
python -m unittest tests.test_camcp69_callback -v
python -m unittest discover -s tests -q
python -m scripts.camcp69_callback_demo --out evidence/camcp69-offline.json
```

Record the **still-required live acceptance** (all NOT_RUN):

| ID | Required DEV/STAGING verification |
|---|---|
| H01 | Bootstrap seals callback token with KMS and never logs/returns it |
| H02 | Reviewer portal cannot fetch token or invoke `SendTask*` IAM actions |
| H03 | Verified independent reviewer with MFA can approve exact operation |
| H04 | Self-approval, wrong tenant/role or missing MFA denies |
| H05 | Same-account callback resumes one paused Standard workflow |
| H06 | Cross-account callback principal fails |
| H07 | Expired task and regenerated token invalidates prior generation |
| H08 | Concurrent DynamoDB conditional claims allow one winner |
| H09 | Duplicate `SendTaskSuccess` or duplicate reviewer click cannot resume twice |
| H10 | Revocation/consent loss between claim and callback prevents resume |
| H11 | Cedar outage, `LOG_ONLY` and emergency revoke deny |
| H12 | Rejection flows to terminal denied branch, not a permit |
| H13 | Callback timeout/heartbeat expiration fails safely and is reconciled |
| H14 | Ambiguous API failure is marked UNKNOWN without blind retry |
| H15 | CloudTrail and logging show only sanitized references |
| H16 | Workflow always runs CAMCP-67 `Reauthorize` after approved callback |

## Gate 07 — Architecture defense and rollback

Students explain: What if an administrator approves an operation then their reviewer role is revoked before `SendTaskSuccess`? Why is a task token not a substitute for human identity? What happens when AWS regenerates a token after timeout? Can two Lambda workers each claim the same approval? Can a user bypass `VerifyApproval` with an input JSON field? Can we guarantee exactly-once GitHub side effects? Describe immediate containment: revoke dispatcher IAM access and approval grants, quarantine pending callbacks, revoke vault keys only under security owner change-control, safely terminate/timeout affected workflows, preserve sanitized evidence and restore only after new live canaries. Never relax Cedar from `ENFORCE` to `LOG_ONLY` as an incident workaround.

### Completion/evidence contract

- Local tests and demo are **source-level evidence only**.
- Real callback token handling, KMS, IAM, claims concurrency, reviewer authentication and callback resume are **NOT_RUN**.
- CAMCP-67 does not dispatch GitHub writes; CAMCP-61 explicit write forbids and GitHub `/readonly` remain unchanged.
- Production security acceptance requires independently reviewed DEV/STAGING evidence, actual IAM denial, Step Functions execution history and current Entra/Cedar verification. Do not mark Jira Done before that review.

Official AWS references:
- [Callback service integration](https://docs.aws.amazon.com/step-functions/latest/dg/connect-to-resource.html)
- [SendTaskSuccess API](https://docs.aws.amazon.com/step-functions/latest/apireference/API_SendTaskSuccess.html)
- [SendTaskFailure API](https://docs.aws.amazon.com/step-functions/latest/apireference/API_SendTaskFailure.html)
- [SendTaskHeartbeat API](https://docs.aws.amazon.com/step-functions/latest/apireference/API_SendTaskHeartbeat.html)
