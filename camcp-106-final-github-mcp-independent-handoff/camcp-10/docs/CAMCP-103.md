# CAMCP-103 — Authorized GitHub Issue Creation and Original Audit Correlation

## Scope and release classification

CAMCP-103 requires a **real tracked GitHub issue**, created **only after explicit original employee approval** and independent Security authorization, through the complete Entra → AgentCore Gateway → Agent II/Cedar → original-user-bound OAuth broker → official GitHub MCP path. The exact issue URL, original provider event, trace, policy revision, claim reservation, original audit anchor and independent reviewer signature must be retained.

**THIS ARTIFACT DOES NOT CREATE AN ISSUE**. This package is a deliberately non-executable evidence-contract harness. Local Ed25519 signatures prove only the bytes of synthetic local receipts against a test key. They do NOT authenticate GitHub, Entra, AgentCore, Cedar, original user consent, CloudTrail, independent reviewers, or S3 Object Lock. Production approval is permanently false in all local receipts. Do not convert test fixtures to PASS states or reuse self-signed receipts as genuine source evidence.

### Prerequisites and hard stops

- Dedicated disposable DEV/STAGING repository with approved organizational ownership; never students' personal or production repository.
- Authorized identity/tenant, Entra PKCE grant, real Gateway inbound `CUSTOM_JWT`, Cedar ENFORCE/PERMIT, and exact user-bound GitHub OAuth grant demonstrated independently.
- The actual GitHub MCP tool must be discovered in a securely synchronized signed/pinned tool catalog. The local `official_create_issue` is illustrative, not a promise of the provider's exact tool name.
- Explicit human approval of the **exact issue title/body hash, repository and invocation** followed by independently authenticated Security approval. The conversation/user's request to implement CAMCP-103 is **not consent to write to GitHub**.
- Current classification/egress rules: E7 only approved company-cloud/on-prem sinks; E8/E9 on-prem only, including logs, queues, caches, telemetry, fallback and backups.
- A durable globally atomic one-use approval/claim store must prevent cross-worker double creation; true provider idempotency or external-state reconciliation is needed to resolve an unknown effect.
- Enterprise controls must block direct GitHub MCP/OAuth bypass or report the unresolved residual risk. Prior CAMCP-61 and specialist tools remain READ ONLY.

## Local execution — no internet or write permission required

From the extracted `camcp-10` root:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp103_issue_evidence -v
python -m unittest discover -s tests -q
python -m scripts.camcp103_issue simulate --out evidence/camcp103-offline.json
python -m scripts.camcp103_issue review-live \
  --ledger evidence/camcp103-live-ledger.json \
  --out evidence/camcp103-readiness.json
```

The last command intentionally returns exit code 2: a local file cannot certify independent live evidence.

## Seven-gate reproducible lab

### Gate 01 — Approved environment and identity

Record owner-approved AWS account/region, Entra tenant, app/client and real issuer/discovery URL, GitHub demo organization and repo, expected gateway and tool targets, source commit hash, Security owner, data classification and cleanup plan. Capture original Entra token **claims and verification results** through a secure redacted evidence channel; never put bearer tokens in screenshots, GitHub issues, logs or student homework. Run wrong issuer, audience, tenant, revoked and expired JWT negatives; prove no tool invocation occurs.

### Gate 02 — Read-only Gateway, policy and OAuth smoke test

Perform genuine authorized end-to-end **read-only** operation through Gateway. Verify same original employee delegation across broker and GitHub; confirm Cedar is ENFORCE, consent is fresh, the actual GitHub grant's permissions are least-privileged, and the live MCP schema is pinned. Deny direct GitHub MCP and unapproved endpoints. Preserve original gateway, Cedar and provider records with timestamps and SHA-256 digests; independently verify target and tool identities.

### Gate 03 — Create-issue approval and one-use reservation

Prepare non-sensitive and unambiguous test issue body (e.g. `[CAMCP-103 DEV] Gateway correlation exercise`; include only a safe random correlation reference). Hash exact UTF-8 title and body bytes and canonical provider arguments. Obtain explicit original employee approval tied to this precise digest, repository, invocation and time window; obtain separate Security approval. Set allowlist to the actual provider's create-issue tool *only*. Test denial of all PR, merge, delete and admin actions. Independently exercise two workers racing on the same approval in a durable transactional store, not `threading.RLock`.

### Gate 04 — Actual issue create and provider receipt

Only **after explicit authorized approval**, execute exactly one real `create_issue` through Entra → AgentCore Gateway → Agent II/Cedar → original-user broker → official GitHub MCP. Capture the original provider request identifier, GraphQL node ID or REST ID, issue number, exact issue URL, repo, API response and GitHub-side creation event. Independently GET the issue through trusted GitHub API with a separate read-only reviewer credential and verify title/body hash, creation timestamp and actor. Do not fabricate or accept an issue URL solely because the offline contract parses it. Do not create an issue outside the approved demo repo.

### Gate 05 — End-to-end original evidence reconciliation

Join the original Entra user+tenant pseudonym, verified gateway request trace, Agent II task/agent/invocation, Cedar revision and decision, one-use broker claim, user/ Security approval hashes, GitHub OAuth user identity, exact MCP tool name and provider issue creation response to a single correlation ID. Keep raw tokens, prompts, secrets, customer source code and PII out of audit events. Hash-chain the allowlisted audit metadata, independently anchor the expected head/count, verify genuine source provenance, and retain immutable original provider/audit records with real retention/KMS/CloudTrail and independently authenticated reviewers.

### Gate 06 — Negative, replay, failure and cleanup

Repeat with wrong employee/tenant, expired permission, changed issue body or repository, revoked consent, Cedar DENY/LOG_ONLY, missing user or Security approval, changed tool schema, altered gateway token audience, direct target bypass and missing audit collector. Expected: **zero GitHub issues** and no credential disclosure. Race 64 concurrent duplicate requests across at least two workers; verify exactly one issue exists. Simulate post-provider timeout where the issue may already exist: quarantine and reconcile before retry. Revoke the demo grant, disable write path, invalidate cached permissions and preserve original issue/evidence per retention rules; do not delete immutable evidence.

### Gate 07 — Independent acceptance and student oral defense

Have independent Identity, Security, Cloud Platform, Data Governance, Audit and Resilience reviewers verify service-side originals, approval signatures, trusted key provenance, provider issue reality, egress, denied attempts, replay and rollback, and sign the release evidence. Record I01–I20 as PASS only with independently authenticated original receipts. The offline reader `review-live` is *not* a substitute for that process. Keep CAMCP-11 A01–A32 and CAMCP-12 F01–F20 blockers in force.

## Operational troubleshooting

| Symptom | Action | Forbidden shortcut |
| --- | --- | --- |
| Entra token `aud` wrong | Check actual token audience and configured Gateway `CUSTOM_JWT` | Never accept the token for GitHub outbound OAuth |
| GitHub MCP tool missing | Inspect authenticated discovery/catalog version and provider permissions | Never hallucinate or dynamically approve a new write tool |
| Delegation grants are stale | Revoke/re-consent after explicit human approval; audit new grant ID | Never use app-only GitHub PAT as original employee |
| Cedar or broker timeout | Fail closed, retain claim in UNKNOWN state, reconcile | Do not retry create without checking existing issue |
| GitHub returns 201 but broker times out | Use original trace/provider identifiers to independently GET issue; quarantine | Do not repeat POST blindly |
| Two issues created | Stop writes; declare high-severity incident, preserve both issues and logs | Do not delete evidence to hide duplicate creation |
| Audit hash missing or diverges | Quarantine release; recover original append-only evidence and independent anchor | Do not regenerate a trusted head from local mutable files |
| E8/E9 telemetry routed to cloud | Disable pipeline, isolate exposure, apply incident response and on-prem recovery | Do not downgrade classification for convenience |
| Reviewer only has a signed local mock | Reject as production evidence; obtain independently authenticated provider records | Never mark PASS based on fixture signatures |

## Incident rollback — ordered, verifiable

1. Freeze new CAMCP-103 write approvals and disable outbound write tool at the broker, while preserving read-only alternatives only if secure.
2. Revoke delegated GitHub OAuth grant and user approval; invalidate caches and disable target if needed.
3. Activate Cedar DENY, Gateway write-specific block, and enterprise direct-target restrictions; independently confirm enforcement.
4. Preserve original request, broker claim, GitHub create response, audit chain anchor and original evidence in appropriate immutable storage.
5. Reconcile issue existence independently via GitHub API and check duplicate issues, including failed/timeout attempts.
6. Assess classification, token exposure, SQS retries, cost/quotas and unauthorized provider accesses.
7. Restore only after corrected authorization, write idempotency, and explicit independent Security approval.
8. Capture signed rollback record, incident owner, change ticket, residual risks and postmortem.

## Individual 100-point security and architecture defense

| Category | Points |
| --- | ---: |
| Entra JWT, original identity and AgentCore inbound audience | 15 |
| Agent II, Cedar, consent, user-bound GitHub OAuth | 15 |
| Explicit user+Security approval and no privilege widening | 15 |
| Exact official tool catalog and provider permissions | 10 |
| Real issue/provider original evidence and correlation | 20 |
| Audit privacy, trusted signing and E7/E8/E9 boundaries | 10 |
| Distributed one-use claims, unknown outcomes and replay | 10 |
| Incident rollback, operator defense | 5 |
| **Total** | **100** |

**Automatic critical-fail irrespective of score:** creates an unapproved GitHub issue; broadens original read-only agents' privileges; uses an application-only credential as the employee; accepts a forged issue URL as evidence; skips Cedar at outbound dispatch; blindly retries uncertain writes; leaks a token or E8/E9 data to disallowed zones; or claims live acceptance from local fixtures.

**Oral defense prompts:** Why is local Ed25519 not GitHub provenance? How do you prove the issue was created by the approved employee? What happens if a 201 response is lost? How can direct GitHub MCP bypass happen? Which policy revision was checked at actual dispatch? How is the complete sequence verified if an attacker truncates an unsigned log? Why can't two independent Python locks protect one issue? When is an approval consumed? What does a real provider idempotency key guarantee? Why must original provider actor and issue fields be checked separately?

## Release and Jira state

The initial I01–I20 ledger is **NOT_RUN**. CAMCP-103 remains To Do until a genuine authorized issue creation, independently verifiable original issue and audit/approval records, real deny controls, and independent signatures are all available. No change of issue status to Done based solely on passing offline tests.
