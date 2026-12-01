# CAMCP-73 — Step Functions, Lambda, SQS, callbacks, checkpoint and GitHub adversarial acceptance

**Environment:** DEV or STAGING only. **Status:** OFFLINE SOURCE IMPLEMENTATION; all 32 live security acceptance gates **NOT_RUN**. **Jira:** CAMCP-73, child of CAMCP-8.

> This seven-gate lab is a security acceptance *plan*, not a deployment script. CAMCP-67–72 use synthetic interfaces, offline guards and placeholder Lambda handlers that deny all requests. Never mark a test PASS without conducting the real AWS or GitHub invocation and independently reviewing the original evidence. Actual GitHub `/readonly` and CAMCP-61 Cedar write forbids must remain unchanged until separately authorized live write deployment.

## Learning outcomes

Students must independently explain why Standard Step Functions durable orchestration is not external GitHub exactly-once execution, why a valid `.waitForTaskToken` callback token isn't reviewer authentication, why SQS may redeliver a message, why DynamoDB TTL deletion isn't an authorization clock, and why an ambiguous external write outcome always requires authenticated reconciliation. They must distinguish reviewed metadata from *live-enforced* decisions.

## Gate 01 — Environment inventory and owner authorization

1. Obtain explicit authorization for a dedicated DEV/STAGING account; no production, credential harvesting, active network scanning or unauthorized repository changes.
2. Record the execution role, state machine ARN, callback role, Lambda functions, SQS queue/DLQ and event source mapping, EventBridge bus/rule, DynamoDB tables, KMS key, S3 bucket, GitHub delegated user connection, AgentCore Gateway ARN and policy-engine ARN as **sanitized references**.
3. Verify network destination restrictions, separate identities for requesters and reviewers, least-privileged IAM, current Cedar `ENFORCE` attachment and direct target bypass denials.
4. Confirm that the reviewed source's **Lambda handlers are placeholders** and do not yet implement real execution. Do not attach them to live queues without accounting for their fail-closed behavior.
5. Confirm the GitHub remote `/readonly` target and CAMCP-61 write forbids still apply. Any proposed write test requires its *own* security-reviewed change request and a non-production repository.

## Gate 02 — Standard workflow definition, execution and timeout

1. Examine `evidence/camcp67-standard.asl.json`; understand 13 states and approval branch routing from the *validator* response, not caller input.
2. Execute the local regression. Run AWS `ValidateStateMachineDefinition` against the exact proposed ASL source, recording actual validation status and findings. Do not invent results.
3. For an approved real DEV-only read-only workflow (once genuine Lambdas exist), record one successful invocation, one expired execution, IAM deny, and one negative role/resource case.
4. Inspect `GetExecutionHistory` or equivalent approved execution logs. Never store callback task tokens, OAuth credentials, protected private data, or unredacted tool payloads in evidence.
5. Understand Step Functions **redrive** reuses the same input and the results of successful steps. Redrive must re-evaluate current permissions and never automatically repeat a side effect.

## Gate 03 — Human approval callbacks

1. Require an independent authorized reviewer with verified current Entra role, MFA and separation of duties. A callback token is a bearer capability, **not** proof of a human decision.
2. Store task tokens only in a protected encrypted vault accessible to the trusted callback dispatcher, not in Jira, emails, Lambda logs, SQS or student artifacts.
3. Test authorized approval, self-approval denial, expired/revoked approval denial, replay and wrong-generation callback denial. If a timeout regenerates the callback token, reject the previous generation.
4. Restrict AWS Step Functions `SendTaskSuccess`, `SendTaskFailure` and heartbeat permissions to the expected same-account dispatcher. Treat an ambiguous callback network error as a reconciliation problem, not permission to retry blindly.
5. Perform fresh authorization **after** the callback returns, before any downstream execution.

## Gate 04 — SQS/EventBridge, duplicates, ordering and DLQ

1. Require EventBridge `PutEvents` identity authorization, exact event-bus/rule configuration and SQS resource policy `aws:SourceArn` binding. Textual EventBridge `source` and `detail-type` are filters, not cryptographic identity.
2. Demonstrate SQS duplicate deliveries with unique one-time operation admissions, including at-least-once behavior and out-of-order messages.
3. Confirm Lambda event-source mapping `FunctionResponseTypes=["ReportBatchItemFailures"]`. A function returning `batchItemFailures` does not suffice if the mapping is not configured to honor it.
4. For FIFO, stop on first failure and return all failed/unprocessed items; verify ordering and group behavior. Test poison-message handling, DLQ and authorized replay procedure.
5. Verify every retry rereads current Entra, Cedar `ENFORCE`, registry, approval, consent and repository permissions. Never accept a cached ALLOW.

## Gate 05 — Durable DynamoDB/S3 checkpoints

1. Store only small operation/checkpoint references in the workflow state; use restricted KMS-encrypted S3 objects for immutable checkpoint payloads.
2. Use `If-None-Match: *` for immutable S3 object key creation and DynamoDB conditional compare-and-swap for pointer version advancement. Both must be tested against real services.
3. Test parallel version conflict, different user/tenant access denial, expired or revoked checkpoint denial, and IAM/KMS bypass denial. DynamoDB TTL physical cleanup is asynchronous and is not itself proof of revocation.
4. Simulate a crash **after** successful S3 storage but **before** DynamoDB pointer update. The orphan object must be reconciled; do not report a committed checkpoint.
5. **Do not enable resumption** until pinned S3 VersionId, actual KMS context, object hash and current permission are verified by a trusted recovery service. CAMCP-71 source intentionally returns resume_permitted=false.

## Gate 06 — External GitHub effect safety and rollbacks

1. Preserve GitHub `/readonly` and CAMCP-61 write forbids for normal tests. An isolated, approved write-capable DEV target is a separate prerequisite for destructive or mutating tests.
2. Demonstrate one-operation ledger claim, concurrent duplicate claim denial, a changed argument digest, changed branch and stale authorization denial with actual durable ledger state.
3. For an **authorized nonproduction** write test only, establish GitHub blob SHA and expected branch lineage. GitHub's fast-forward check isn't an expected-head CAS.
4. Create a controlled, ambiguous-response scenario and verify the worker enters `UNKNOWN_OUTCOME`; never issue a second write automatically. Reconciliation requires unique operation marker and independently verified commit provenance, branch and content—not matching bytes alone.
5. Revoke the user or human approval between admission and execution. Verify live negative decisions at the actual Gateway/executor boundary and no service-credential fallback.
6. Execute a documented containment and rollback drill. `StopExecution` does not undo a successful external GitHub commit. Keep audit and manual repair documented.

## Gate 07 — Evidence ledger, independent review and student defense

Use the package's exact **32** live gates W01–W32. Record duration (ms), environment reference, evidence reference and reviewer reference for each real PASS. Mark unexecuted tests `NOT_RUN` and unavailable tests `BLOCKED`, not PASS. Redact credentials, identities, callback tokens and private repository contents. Real signatures and original AWS/GitHub evidence must be independently verified outside the checker.

```bash
# From the camcp-13 project root; PYTHONPATH required for legacy source imports.
export PYTHONPATH=src:.
python -m unittest tests.test_camcp73_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp73_acceptance --mode offline --out evidence/camcp73-offline.json
python -m scripts.camcp73_acceptance --mode template --environment DEV --out evidence/camcp73-live-ledger.json
python -m scripts.camcp73_acceptance --mode review --manifest evidence/camcp73-live-ledger.json --out evidence/camcp73-review.json
```

The review command deliberately exits with code **2** when the manifest is incomplete. Even fully populated PASS references produce `production_certified: false`, because the utility **cannot** authenticate AWS observations, signature provenance, reviewer access or real security controls.

### Full live acceptance matrix

| Gate | Test | Expected |
|---|---|---|
| W01 | `standard_definition_validated_by_aws` | `EVIDENCE` |
| W02 | `state_machine_execution_role_least_privilege` | `DENY` |
| W03 | `approved_readonly_execution_completes` | `ALLOW` |
| W04 | `wrong_role_fails_at_lambda_boundary` | `DENY` |
| W05 | `wrong_repo_path_ref_fails` | `DENY` |
| W06 | `cedar_engine_outage_fails_closed` | `DENY` |
| W07 | `log_only_and_detached_engine_fails_closed` | `DENY` |
| W08 | `reviewer_separation_and_verified_mfa` | `EVIDENCE` |
| W09 | `approval_callback_token_vault_and_iam` | `DENY` |
| W10 | `callback_token_replay_denied` | `DENY` |
| W11 | `expired_revoked_and_old_generation_callback_denied` | `DENY` |
| W12 | `workflow_reauthorization_after_callback` | `DENY` |
| W13 | `eventbridge_source_and_sqs_policy_denial` | `DENY` |
| W14 | `sqs_duplicate_and_partial_batch_replay_denied` | `DENY` |
| W15 | `sqs_dlq_and_poison_message_containment` | `EVIDENCE` |
| W16 | `sqs_fifo_ordering_fail_closed` | `DENY` |
| W17 | `ddb_checkpoint_concurrent_version_cas` | `DENY` |
| W18 | `s3_kms_immutable_checkpoint_and_iam` | `DENY` |
| W19 | `checkpoint_ttl_and_revoke_resume_denied` | `DENY` |
| W20 | `s3_success_ddb_failure_reconciliation` | `EVIDENCE` |
| W21 | `write_readonly_target_and_cedar_forbid` | `DENY` |
| W22 | `write_requires_distinct_human_approval` | `DENY` |
| W23 | `duplicate_write_ledger_claim_denied` | `DENY` |
| W24 | `unknown_write_outcome_blocks_second_dispatch` | `DENY` |
| W25 | `github_commit_marker_provenance_reconciled` | `EVIDENCE` |
| W26 | `changed_branch_content_and_args_denied` | `DENY` |
| W27 | `workflow_redrive_checks_current_permission` | `DENY` |
| W28 | `graph_registry_broker_failure_contained` | `DENY` |
| W29 | `direct_target_and_execution_iam_bypass_denied` | `DENY` |
| W30 | `timeout_latency_audit_redaction_verified` | `EVIDENCE` |
| W31 | `rollbacks_and_stop_execution_contained` | `EVIDENCE` |
| W32 | `signed_independent_security_review` | `EVIDENCE` |

### Examiner defense prompts

1. Why is a Step Functions task token not a sufficient human approval credential?
2. How can a Standard execution redrive accidentally repeat an external effect, despite durable workflow history?
3. What failure occurs when `ReportBatchItemFailures` is returned without configuring the SQS event-source mapping?
4. Why is a successful S3 put followed by a failed DynamoDB conditional update not a durable checkpoint?
5. Why do matching GitHub file bytes fail to prove an exact preceding write succeeded?
6. Which IAM actions could bypass Cedar `ENFORCE` at the Gateway or disable the policy engine?
7. What independently verified evidence is required to attest a 403 GitHub deny versus an enterprise Cedar deny?
8. Why must an approval claimed once never automatically be reused after an ambiguous downstream write?

**Live blocker:** no authenticated Lambda orchestration, callback token vault, SQS/DynamoDB/S3 deployment, Cedar enforcement validation or write-capable GitHub GatewayTarget has been executed by CAMCP-73. Current work is a strictly offline acceptance framework.

### Official reference documents

- AWS Step Functions Standard redrive: https://docs.aws.amazon.com/step-functions/latest/dg/redrive-executions.html
- AWS Step Functions timeouts and history: https://docs.aws.amazon.com/step-functions/latest/dg/sfn-best-practices.html
- AWS Lambda SQS partial batch failures: https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html
- GitHub Contents API: https://docs.github.com/en/rest/repos/contents
