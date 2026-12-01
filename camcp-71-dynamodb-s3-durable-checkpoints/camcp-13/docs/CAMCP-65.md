# CAMCP-65 — Cedar RBAC, Repository and Approval Adversarial Acceptance

**Story:** CAMCP-65, Stage 7 of 12, Agent II + AWS AgentCore Gateway + Cedar + Entra + GitHub Remote MCP.

**Classification:** training source and test-evidence scaffolding, **not** a deployed Cedar authorization service, penetration test report or production security signoff.

**Goal:** Demonstrate that the actual AWS enforcement boundary — not just Python preflight — rejects unauthorized MCP requests, including direct target invocation and queue/worker replays.

## Architecture prerequisites

- CAMCP-59 Reader, Developer, Admin exact target-qualified tools and trusted Entra app roles.
- CAMCP-60 exact tenant/principal/repository/path/ref/argument policy and untrusted-tool-argument protections.
- CAMCP-61 Cedar policy source must have been validated **against the real live Gateway-generated schema**. Synthetic policy source is not sufficient.
- CAMCP-62 approval service independently issues and revokes per-operation MFA-backed approvals; DynamoDB strong consistent read + conditional one-time claims, reviewed separation of duties.
- CAMCP-63 verified live Cedar policy engine **ENFORCE** (not LOG_ONLY), IAM permissions locked down, and rollback plan.
- CAMCP-64 real protected execution adapter reauthorizes immediately before dispatch and on queue retries.
- GitHub MCP `/readonly` endpoint has **no write tools**; write approval tests are negative expectations until a separately authorized write-capable target has been reviewed. CAMCP-61 explicit write forbids remain in effect. Never disable forbids just to manufacture a positive test.

## Seven student gates

### Gate 01 — Environment and ownership

1. Review CAMCP-59 through CAMCP-64 documents and identify each independent trust source.
2. Obtain **nonproduction** AWS Gateway ARN, policy engine ARN, real tool catalog and approved test repository. Do not substitute fabricated identifiers for real tests.
3. Confirm IAM: student is a read-only observer; change-controller can roll back; app/queue identities cannot update or bypass Gateway policies.
4. Record environment ID and sanitized log-store reference. Keep JWT, refresh/access tokens, authorization callback URLs, private repository bodies, and identifiers out of evidence.
5. Produce `evidence/camcp65-live-ledger.json` template; all gates start `NOT_RUN`.

**Check:** No trust/evidence fields may be populated by unauthenticated MCP or queue inputs.

### Gate 02 — Role matrix and identity tampering

Verify C01–C06. Use three separately authenticated test employees with Reader, Developer, and Admin current Entra app roles plus one unknown/revoked subject. Check the real Cedar engine's observed action decision. A Reader cannot invoke a write tool, a Developer cannot delete, and a forged role/identity in input does not change the decision.

**Check:** Capture audit references and observed allow/deny; unapproved requests never reach GitHub. Do not claim live write success from a read-only GitHub target.

### Gate 03 — Repository and tool-argument isolation

Verify C07–C10. Change `owner/repo`, file `path`, `ref`, tenant/user, tool catalog version, and submitted input to the actual MCP tool. Ensure the outgoing payload is cryptographically/canonically bound to the exact policy evaluation, and that tool catalog drift quarantines operations. Validate unexpected or encoded paths fail closed. Repository-level policy cannot be replaced by a tool-name-only policy.

**Check:** The actual Gateway schema declares the fields the Cedar policy references. Missing fields or schema drift block rollout.

### Gate 04 — Human approval and replay

Verify C11–C15. Negative-test all writes on the still read-only target. On a separately reviewed future write-capable sandbox, simulate missing approval, expired approval, wrong document/branch, altered argument hash, double claim, parallel workers, revoked approval and self-approval. Approval claim must be atomic and durable; failures after claiming burn approval rather than silently reusing it.

**Check:** Approval is from a protected reviewer service; `human_mfa_attested` supplied by an untrusted caller is not evidence. At-most-once approval claim is not exactly-once GitHub write.

### Gate 05 — Policy service outage and LOG_ONLY bypass

Verify C16–C20. Independently simulate outages of Cedar, Graph, registry, approval provider and credential broker. Verify wrong/missing engine, inactive policy, or an engine changed to `LOG_ONLY` is unacceptable; `LOG_ONLY` is **not** a block. Guard the `UpdateGateway` IAM permission. Avoid taking down production systems or performing uncontrolled fuzzing. Limit injection to an approved isolated sandbox.

**Check:** Neither a stale ALLOW cache nor a service credential fallback may permit execution.

### Gate 06 — Direct bypass, queue, revocation and audit

Verify C21–C25. Confirm IAM denies direct target invocation to application principals; prove queue replay or worker retry rechecks current authorization; revoke Entra/GitHub approval and measure denial delay; confirm explicit Cedar write forbids remain active. Review sanitized audit correlation from request, Gateway policy evaluation, approval claim and destination. Test network egress only within approved scoped infrastructure.

**Check:** Every negative canary is denied by a *real enforcement point*, not merely the optional Python wrapper. Denial evidence includes reason category and duration, never credentials.

### Gate 07 — Independent review, rollback and defense

Verify C26. A different security reviewer validates original AWS/Entra/GitHub audit sources, engine mode and complete E2E traces, measured revocation delay, approval-race evidence, and documented rollback. Sign off under approved organizational change process. The manifest's signature reference is **not** cryptographic proof; checker cannot authenticate it.

The student must defend: (1) Reader vs Developer vs Admin; (2) Cedar Gateway-resource versus repo context.input; (3) why role and tool alone are insufficient; (4) why read-only MCP differs from OAuth scope; (5) `LOG_ONLY` danger; (6) one-time claims versus exactly-once execution; (7) direct-target IAM; (8) stale permission and SQS replay; (9) outages fail closed; (10) why the ledger never certifies production.

## Evidence and commands

From `camcp-13/`:

```bash
python -m unittest tests.test_camcp65_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp65_acceptance --mode offline --out evidence/camcp65-offline.json
python -m scripts.camcp65_acceptance --mode template --environment DEV --out evidence/camcp65-live-ledger.json
python -m scripts.camcp65_acceptance --mode review --manifest evidence/camcp65-live-ledger.json --out evidence/camcp65-review.json
```

The final `review` command returns exit code **2** when evidence is incomplete (expected for initial templates). It can check *structure only*; no live API execution, log authenticity or signature verification occurs. `PASS` is valid only when an authorized operator has observed the real live outcome, recorded a measured duration and linked evidence, reviewer, and environment references. Cases that cannot be performed must be marked `BLOCKED` and **must never be relabeled PASS**.

The ledger includes 26 gates with a required outcome `ALLOW`, `DENY`, or `EVIDENCE`. Written evidence must be sanitized. The checker rejects raw bearer tokens, authorization URLs with secrets, and GitHub access tokens; there is no substitute for a real secrets scanner and review.

## Live blockers and rollback

- Live Cedar schema validation, policy engine association and real `ENFORCE` negative canary have not been performed by this source package.
- Protected Entra JWT/Graph, GitHub delegated user vault, DynamoDB atomic race and IAM direct bypass tests are still needed.
- The synthetic contracts do not prove actual outgoing tools/call bytes or that direct target calls cannot bypass Agent II.
- Rollback must contain/stop traffic if enforcing authorization cannot be restored; **never** silently revert to `LOG_ONLY` on a live Gateway.
- No production certification, change request implementation or write-capable target deployment is included here.

## Sources

- AWS AgentCore Gateway policy authorization and enforcement modes: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html
- AWS Gateway policy testing: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-test-a-policy.html
- AWS SQS standard queue delivery: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/standard-queues-at-least-once-delivery.html
- Cedar policy evaluation: https://docs.cedarpolicy.com/auth/authorization.html
