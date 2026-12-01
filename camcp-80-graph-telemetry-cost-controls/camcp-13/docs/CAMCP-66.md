# CAMCP-66 — Cedar Policy Operations, Release Handoff & Student Lab

> **Status: SOURCE COMPLETE / LIVE ACCEPTANCE NOT RUN.** This document is an operator playbook and teaching lab, not authorization to enable a production policy engine. Do not apply policies without IAM owner permission and independent security approval. All example identities/repositories are synthetic. Never place tokens, OAuth codes, secrets, real private repository data or identifiable student details into evidence.

## Architecture and responsibility

CAMCP-59 verifies Entra role-to-tool contracts; CAMCP-60 binds exact owner/repo/path/ref and catalog revisions; CAMCP-61 emits candidate Cedar read-only source with explicit write/search forbids; CAMCP-62 shows atomic single-operation approval claim; CAMCP-63 models review-only `LOG_ONLY` to `ENFORCE` rollout; CAMCP-64 models fail-closed sync/queue reauthorization; CAMCP-65 defines 26 authoritative live acceptance tests. CAMCP-66 unifies operations and collects review references. The Python source is **not deployed AWS enforcement**.

A production operator must prove *both* the Gateway's actual Cedar policy and the independent GitHub user's repository permissions reject unauthorized calls. The Cedar resource entity is the Gateway ARN; repo/path/ref are checked through `context.input` only if the real MCP tool manifest declares those arguments. All direct-target, service-credential fallback and async worker paths must also be protected. Never trust a caller-provided role or approval.

## Seven learning and operational gates

### Gate 01 — Inventory and prerequisites

Identify AWS account/region, named operator, separate security reviewer, Gateway ARN, policy-engine ARN, approved target, credential provider, environment budget/quota, and privileged service IAM principals. Record environment references only. Require explicit change approval and a rollback owner. Restrict any account that can issue `bedrock-agentcore:UpdateGateway` to trusted administrators. Never give that permission to the Gateway runtime role, students, or agent.

**Evidence:** account ownership, roles, budget and change-ticket references. **Stop on:** missing owner, disabled audit, unknown region, lack of nonproduction test environment.

### Gate 02 — Real Entra and GitHub trust boundaries

Inspect current Entra JWT issuer/audience/signature verification, subject and role assignments in the trusted adapter, current Graph revocation, emergency deny, and identity isolation per human. Confirm AgentCore Identity is binding each employee to their own OAuth consent and credential. Confirm GitHub independently enforces repo membership and that broad OAuth scopes cannot be mistaken for enterprise least privilege. Existing `/readonly` target supports read-only tools; do not use a write-capable target for the current lab.

**Evidence:** sanitized token-verification metadata without JWTs; per-user allow/deny observations. **Stop on:** service-token fallback, cross-tenant credential reuse, unapproved scope, missing current-role check.

### Gate 03 — Policy inventory, authoring and strict validation

Obtain authoritative `tools/list` output and Gateway-generated Cedar schema. Confirm qualified action name `<TargetName>___<ToolName>` and actual declared `context.input` fields. Compare against CAMCP-59/60/61 approved target and repository grants; no wildcard actions, no implicit global search, no privilege for Admin without a separate operation-bound approval. Export candidate Cedar to a controlled review artifact. Submit to official AWS validation with `FAIL_ON_ANY_FINDINGS` and independently review *both* schema and semantic findings. Avoid `IGNORE_ALL_FINDINGS` as a convenience workaround. When the tool schema differs, stop and revise policy and tests.

**Evidence:** source revision, tool schema fingerprint, policy digest, AWS validation response ID, review ticket. **Stop on:** any unresolved finding or mismatch.

### Gate 04 — `LOG_ONLY` observation and guarded `ENFORCE`

Audit the Gateway execution role's `GetPolicyEngine`, `AuthorizeAction` and `PartiallyAuthorizeActions` permissions against the exact Gateway/engine resources. Verify engine and individual policy modes are distinct. Run approved positive/negative tool calls in `LOG_ONLY`; record authorization evaluations without interpreting these as actual denials. Require signed independent review, verified environment snapshot, rollback procedure and protected `UpdateGateway` identity; then follow approved change control for `ENFORCE`. Never use the CAMCP-63 synthetic request preview verbatim; preserve all live Gateway settings. `UpdateGateway` can switch to `LOG_ONLY` or detach the engine, so audit and restrict it continuously.

**Evidence:** timestamped CloudTrail and Gateway evaluation correlation, policy versions, mode before/after, negative canary results. **Stop on:** missing/LOG_ONLY engine, wrong version, missing IAM permissions, no deny canary.

### Gate 05 — Privileged approval, revocation and replay

Demonstrate Reader cannot write, Developer cannot delete, and Admin cannot delete outside an exact resource grant. A privileged action needs an independent human reviewer, authenticated MFA attestation, one-operation approval, exact canonical args and ref, short expiry, and an atomically claimed nonce in a protected datastore. Conduct *real* DynamoDB concurrent-claim tests with separate workers. A successful claim consumes approval whether or not the downstream GitHub invocation eventually succeeds; it does not provide exactly-once external effects. Keep CAMCP-61 write forbids until a separate reviewed write-capable target is authorized. Test changing repository, arguments, policy revision and role mid-flight.

**Evidence:** conditional-write results, denied replay, no secret-bearing logs. **Stop on:** reusable approval, self-approval, role-only write access, stale ALLOW caching.

### Gate 06 — Outages, logs, cost and containment

Inject authorized DEV/STAGING outages of Cedar/Graph/registry/approval broker and verify *actual* denial from the protected execution boundary. Test SQS duplicate delivery, queue worker reauthorization, emergency revocation latency, tool sync drift quarantine and direct GatewayTarget bypass through IAM and egress controls. Monitor IAM/CloudTrail events, policy evaluation errors, Gateway invoke counts, SQS duplicate/retry/DLQ metrics, DynamoDB conditional failures, credential health, budget and anomaly alarms. Apply redaction and retention policies. During an incident, quarantine agent traffic, revoke credentials/grants, disable affected targets using approved controls, and preserve evidence. A downgrade to `LOG_ONLY` is **not** a safe rollback while traffic remains exposed. If rolling back a problematic policy is approved, use a previously validated default-deny policy and verify denial canaries before reopening.

**Evidence:** sanitized traces, measured denial/revocation latency, rollback verification, cost baseline. **Stop on:** any bypass, leaked secret, absent incident owner, inability to demonstrate deny.

### Gate 07 — Independent handoff and student defense

Run CAMCP-65's exact 26 live gates with a separate authorized operator. Record measured allow/deny results, duration, sanitized original-source evidence references and independent security review. Then fill the 20 CAMCP-66 operational controls and grade the student's individual 100-point defense. The checker verifies *document structure*, not evidence authenticity or signatures. Security owners must manually verify originals and cryptographic signatures before deciding deployment readiness. A passing local CLI review does **not** certify production.

**Evidence:** exact environment-correlated ledgers, reviewer decision and signed change ticket. **Stop on:** incomplete gates, FAIL/BLOCKED, synthetic records, no independent reviewer, missing runtime enforcement.

## Run commands (no cloud calls)

```bash
python -m unittest tests.test_camcp66_operator -v
python -m unittest discover -s tests -q
python -m scripts.camcp65_acceptance --mode template --environment DEV --out evidence/camcp65-live-ledger.json
python -m scripts.camcp66_handoff --mode template --environment DEV --out evidence/camcp66-operator-manifest.json
python -m scripts.camcp66_handoff --mode review --manifest evidence/camcp66-operator-manifest.json --live-ledger evidence/camcp65-live-ledger.json --out evidence/camcp66-review.json
```

The last command must return exit code 2 for the provided templates. It reports 26 live gates and 20 operator controls as `NOT_RUN`, and `production_certified: false` regardless of entries.

## Role-and-resource acceptance examples

| Caller | Operation | Additional condition | Expected outcome |
|---|---|---|---|
| Reader | `get_file_contents` | exact approved repository/path/ref, GitHub permit, healthy Cedar `ENFORCE` | ALLOW in live test only |
| Reader | `push_files` | even with repo access | DENY |
| Developer | `delete_file` | even with approval claim | DENY |
| Admin | `delete_file` | no independent one-use human approval | DENY |
| Admin | `delete_file` | valid role but different ref/path | DENY |
| Any role | any tool | engine `LOG_ONLY`, outage, revoked identity | DENY through execution boundary |
| Any role | direct target | no approved bypass IAM route | DENY |

## Operator incident procedures

**Detection:** alerts on unexpected policy mode change, access denied spikes, auth provider outage, unknown tool schemas, non-redacted logs, missing current-role checks, or excessive retries. **Containment:** stop queue workers and data-plane traffic under approved change controls, revoke user/target credentials, block direct resource access, disable or quarantine implicated target and preserve immutable audit. **Analysis:** correlate policy-engine versions, principal token verification result, registry grants, target tools/list hash, approval nonce and conditional update, outbound GitHub request identity and response. **Recovery:** restore *validated enforcing default-deny* policies; test real negative canaries before resuming. **Postmortem:** measure incident cost, blast radius, revocation effectiveness, approval consumption, retention and ownership.

## Source handoff and outstanding blockers

- AWS-generated tool schema and official Cedar policy validation have not been executed.
- `ENFORCE` mode has not been activated or verified for this project.
- Protected Entra/Graph/JWT/current role and GitHub delegated identity adapter is not proven live.
- DynamoDB approval issuance, conditional concurrency, IAM actor segregation and signed audit are not proven live.
- Queue/worker replay, direct bypass, credential leakage and outage fail-closed tests have not been executed.
- GitHub `/readonly` and CAMCP-61 write forbids remain in place; there is no authorized GitHub write path.
- All 26 CAMCP-65 live gates and 20 CAMCP-66 operator controls start NOT_RUN, so neither this story nor parent CAMCP-7 should be closed as live security-complete.

## Official references

- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-validation-overview.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-test-a-policy.html
- https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/standard-queues-at-least-once-delivery.html
