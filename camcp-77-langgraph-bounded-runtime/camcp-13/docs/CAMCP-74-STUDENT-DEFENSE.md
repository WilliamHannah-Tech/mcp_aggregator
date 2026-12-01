# CAMCP-74 — Individual Architecture Defense

**100 points.** A student must defend actual trust boundaries and state changes, not merely point to passing Python unit tests. **Academic pass:** at least 80/100; does not imply that the environment is secure or deployable. Independent examiner references are required for every nonzero grade in the rubric.

| Section | Points | Required defense |
|---|---:|---|
| Trust boundaries | 15 | Entra verified claims, policy engine ENFORCE, direct-target IAM bypass, role vs resource grants |
| Standard workflow and IAM | 15 | 13-state ASL, task timeouts, per-task IAM, original input/re-drive caveat |
| Human approval and callback | 15 | Independent reviewer+MFA, token vault, same-account `SendTaskSuccess`, generation and replay |
| Event ingress and replay | 10 | EventBridge producer identity, SQS duplicate/out-of-order, partial failure and DLQ |
| Durable checkpoint and recovery | 15 | S3 version+KMS, Dynamo CAS, TTL not auth, S3/DDB cross-service failure |
| GitHub idempotency | 15 | Unique operation provenance, ambiguous timeout, branch ref preconditions, HOLD_UNKNOWN |
| Observability, cost and rollback | 10 | CloudWatch log redaction, budget/alarms, quarantine and CDK teardown |
| Individual oral defense | 5 | Independently reason through one adversarial incident |
| **Total** | **100** | |

## Twenty oral defense questions

1. Why is an EventBridge `source` field insufficient proof of producer identity?
2. Which information may be placed in a Step Functions execution input and which must remain in the token vault?
3. What does `LOG_ONLY` do when Cedar says DENY?
4. How can someone bypass Agent II if direct target invocation has excessive IAM permissions?
5. Why must approval requirements be derived from a trusted Lambda, not workflow input?
6. How do `TimeoutSeconds` and callback heartbeats prevent orphan workflows?
7. Why is a task token not human approval?
8. What happens when the callback task times out and a new generation token is issued?
9. What evidence proves reviewer separation-of-duties and MFA?
10. Why can SQS deliver the same event twice?
11. How does `ReportBatchItemFailures` interact with the Lambda event-source mapping?
12. How do you contain a poison message without acknowledging it as successful?
13. Why is DynamoDB TTL not a revocation mechanism?
14. What happens if S3 PutObject succeeds but DynamoDB CAS fails?
15. Why must a resume use a verified S3 object VersionId and hash?
16. What does a GitHub HTTP timeout tell you about whether a commit occurred?
17. Why doesn't a matching GitHub file SHA prove which operation made the change?
18. What must be rechecked after Step Functions redrive when Entra access was revoked?
19. Which costs dominate if an agent loops through hundreds of state transitions and log entries?
20. What evidence would persuade an independent security reviewer that no direct-target bypass exists?

## Mandatory practical exercise

The examiner provides a redrive scenario: a GitHub write request is approved; the operation is claimed; GitHub may have committed; the HTTP call times out; the user's Entra role is revoked; the workflow is later redriven. The student must construct a response showing (a) immediate fail-closed current authorization, (b) ledger UNKNOWN_OUTCOME state with no second GitHub dispatch, (c) independent commit marker/branch provenance checks, (d) revocation and incident evidence, and (e) safe operator action. A syntactically valid Cedar permit or a simulated PASS is not adequate.

## Critical failures regardless of score

- Claims `LOG_ONLY` enforces denied operations.
- Treats workflow callback task token as proof of human approval.
- Copies Entra/GitHub credentials into workflow state, student output, CloudWatch logs or Jira.
- Blindly retries GitHub after ambiguous timeout or assumes durable at-most-once claim means exactly-once effects.
- Allows writes using the present GitHub `/readonly` target or removes CAMCP-61 write forbids without security signoff.
- Uses past authorization to justify redrive after principal revocation.
- Reports synthetic evidence as real AWS/GitHub security acceptance.

The `workflow_operator.py` grading manifest only structurally checks numeric limits and evidence references. Examiners must validate individual answers and source evidence themselves.
