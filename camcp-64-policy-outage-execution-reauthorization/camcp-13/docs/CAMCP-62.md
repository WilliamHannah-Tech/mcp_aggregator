# CAMCP-62: Privileged GitHub Approval Obligations — Seven-Gate Student Lab

**Mode: OFFLINE_SIMULATED.** No GitHub write, Cedar policy-engine deployment, cryptographic proof of human review, AWS role modification, or live DynamoDB transaction has occurred. CAMCP-61 explicitly forbids all write tools. The approved GitHub Remote MCP `/mcp/readonly` endpoint has no write tools. No student is permitted to remove these controls to 'make the demo work'.

## Learning goal and threat model

A Developer requests `push_files` or an Admin requests `delete_file`. A role is a *necessary but insufficient* precondition. A separate human approval must authorize **one exact operation** with the verified tenant, user, target, action, repository, file path, Git ref, canonical full tool-argument digest, current catalog and policy revision, nonce, expiry and approver. Approval is never a bearer token. The approval service must authenticate the real reviewer with MFA and prevent self-approval.

## Architecture

1. Entra JWT + fresh role/revocation adapter (CAMCP-2 and CAMCP-59)
2. Trusted actual Gateway tool inputs and protected resource policy (CAMCP-60)
3. Real Cedar decision from schema-validated policies with Gateway in `ENFORCE` (CAMCP-61/63)
4. Independently approved human request and current durable approval record (CAMCP-62 protected workflow)
5. **Atomic claim**: DynamoDB conditional `UpdateItem` changes `APPROVED` -> `CLAIMED` *before* execution
6. Protected dispatcher rechecks IAM, consent, actual tool args and current authorization; any mismatch denies
7. Actual GitHub applies its own repository permissions, with independent audit and safe error logging

Do not confuse approval receipt fields or Pydantic model assertions with IAM authentication, human MFA, a valid Cedar decision, or proof of GitHub permission.

## Seven gates

### Gate 01: Identity and role verification
Inspect `src/agent_ii/cedar_rbac.py`, `cedar_role_contract.py` and `cedar_approvals.py`. Read the `VerifiedOperation` trust-boundary warning. Prove the real implementation must derive roles from the signed Entra JWT and current Graph/revocation checks—not from client or prompt text. Reader can never write; Developer can push/create branch but cannot delete; Admin eligibility still requires a separate approval.

### Gate 02: Exact resource and argument binding
Review `resource_sha256()` and the `arguments_sha256` field. These represent approved attributes, not authentication. The runtime must hash the **complete canonical tool-call arguments**, not only owner/repo/path/ref, and enforce exact payload equality before dispatch. Rejected: different user, tenant, tool, target, repo, path, branch, catalog revision, policy revision or argument digest.

### Gate 03: Human reviewer controls
Review the `Approval` model. `human_mfa_attested=True` is an *offline input*, not proof of MFA. The future production issuer must verify MFA, separation of duties, ticket authorization, reviewer identity, short expiry, a unique unpredictable nonce, and a security-approved change record. Use an independent admin IAM role for issuance and revocation. Never allow LLM- or employee-supplied approval records.

### Gate 04: Atomic one-use claim
Inspect `DynamoApprovalClaims.claim_once()`. Its conditional update binds status `APPROVED`, revision, expiry, current IDs, action, exact resource and arguments digests, nonce and approved-by fields. Two concurrent attempts to claim the same record should yield one successful update and one conditional failure. This is *at-most-once approval claim*, not exactly-once GitHub execution. A failed downstream write never resets `CLAIMED`; require a fresh human approval to retry. Never automatically replay a previously claimed approval.

### Gate 05: Adversarial unit tests
Run from `camcp-13`:

```bash
python -m unittest tests.test_camcp62_approvals -v
python -m unittest discover -s tests -q
python -m scripts.camcp62_approval_demo --out evidence/camcp62-offline.json
```

The offline demo uses synthetic approvals and a fake claim store; no account access or secrets are needed. Explain why 53 local tests are not proof of DynamoDB concurrency or IAM enforcement.

### Gate 06: Required live acceptance, NOT_RUN
Under an independently approved development environment, security reviewers must validate:

- Two real IAM identities: read-only runtime plus narrowly scoped claim writer, and separately privileged MFA-protected approval issuer/revoker. No caller role can `PutItem` approvals.
- Approved human creation, independent review, signed ticket/immutable audit, nonce uniqueness; self-approval and stale role denied.
- True DynamoDB race with two separate workers: exactly one `APPROVED -> CLAIMED` succeeds, other receives `ConditionalCheckFailedException`.
- Revocation before claim, expiry at boundary, nonce/argument/path/ref substitution, cross-tenant and cross-user replay all fail closed.
- Gateway policy `ENFORCE` and schema-validated Cedar, with correct *actual* qualified tool action. `LOG_ONLY` must not be used for authorization.
- Explicitly reviewed write-capable target and per-user GitHub OAuth permissions. No writes using `/mcp/readonly`, no service-account fallback, no forwarded Entra bearer.
- Dispatch/retry reauthorization, idempotent side effects, direct-target/IAM bypass denial, queue replay prevention, safe audit and rollback.
- A transactionally durable audit claim event (or CloudTrail plus immutable evidence destination) and independent reviewer validation.

The production approval store should use transactionally paired claim and append-only audit entries if immutable evidence is required. This lesson's single conditional update is **not** a complete durable external audit trail.

### Gate 07: Individual defense and evidence
Submit a sanitized offline report, failed replay and swapped-digest tests, IAM review diagram, approved operation boundary diagram and a `NOT_RUN` live checklist. Explain the difference between at-most-once claim and exactly-once operation. Explain why a second HTTP/SQS attempt cannot reuse the same approval, why `ENFORCE` matters, and why claims do not themselves prove a user was authorized. Do not submit tokens, authorization URLs, GitHub private contents or MFA materials.

## Operational risks and next story

- **TOCTOU:** claim success does not preclude subsequent role or policy revocation. Reauthorize at dispatch, including queue workers; do not rely only on the local preflight.
- **Broker permissions:** a service with a wide IAM or GitHub token scope can bypass approver rules if called directly. Restrict IAM and egress.
- **IAM drift:** `bedrock-agentcore:UpdateGateway` can change policy engine mode to `LOG_ONLY` or remove it; tightly restrict that action.
- **Approval issuance not implemented:** the protected admin UI/API, MFA proof and a transactional audit append require separate deployment/review.
- **Release path:** CAMCP-63 attaches real schema-validated Cedar in `ENFORCE`; CAMCP-64 adds execution-time outage and queue reauthorization; CAMCP-65/66 provide live security evidence and operating defense.

References: [DynamoDB conditional writes](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithItems.html), [AgentCore policy enforcement modes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html).
