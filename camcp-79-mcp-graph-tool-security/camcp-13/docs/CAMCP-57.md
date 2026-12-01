# CAMCP-57 — GitHub Remote MCP Live Security & Resilience Acceptance

**Jira:** CAMCP-57 | **Parent:** CAMCP-6 | **Status:** Source and offline unit tests verified; live AWS/GitHub/Entra acceptance **NOT RUN**.

## Student objective

Establish whether the organization and GitHub both independently enforce least privilege for an actual employee's repository read through the Central AgentCore Gateway. Then try deliberately invalid calls, revoked consent, catalog drift, direct bypass, redirects and queue replay. In every case distinguish a synthetic unit-test denial from a real AWS/GitHub security control.

**No live test may begin without authorized DEV/STAGING accounts, permitted test repos, two independent authorized test users, separate security reviewer, and written operator approval. Never test against third-party production resources.**

## Architecture and trust boundaries

1. A verifiable Microsoft Entra identity is authenticated by the Gateway. Current roles, tenant authorization, and emergency revocation must be checked by the protected runtime, not supplied by a client.
2. The CAMCP-43/44 protected trust registry defines an approved GitHub Remote MCP endpoint, revision, OAuth provider, and GatewayTarget binding. Review CAMCP-45/47/52/53 for provider approval and account/Region consistency.
3. AgentCore Identity must associate the **correct authenticated user and workload** with their own GitHub consent. Do not forward the inbound Entra JWT downstream. A missing/revoked delegated grant must not fall back to a service credential.
4. CAMCP-51/54 whitelist reviewed GitHub `tools/list` definitions; **discovery and `readOnlyHint` are not authorization**. For the initial release only an exact `get_file_contents` path/ref/repository is an eligible candidate. Disable global searches and all writes at the actual Gateway/Agent II policy boundary.
5. CAMCP-55/56 gate every attempt by issuer, subject, tenant, consent, scope, repository, path and ref, and recheck immediately before dispatch or queue retry. A metadata-only `REVIEW_ONLY` preflight is not a permit or proof that a live GitHub request occurred.
6. GitHub must independently enforce the user's repository permission. The enterprise may deny a repository even when GitHub would allow it; GitHub may also deny even when the enterprise policy lists it.
7. Egress controls must enforce approved TLS destinations and redirects and block private-address targets. A hostname string check alone is not DNS-rebinding protection.

## Seven teaching gates

### Gate 01 — Establish DEV/STAGING prerequisites

- Review CAMCP-1 to CAMCP-6 source and CAMCP-49/50 security acceptance gaps.
- Require actual AWS account/Region/GatewayTarget inventory, permission-scoped IAM read and write roles, GitHub OAuth App, correct AgentCore Identity provider/callback, independent administrator approval and test-only repo access.
- Prepare two separate Microsoft Entra users, two GitHub users and an enterprise repository allowlist narrower than the users' GitHub rights. The actual GitHub user can have broader rights, but the enterprise Gateway may not exercise them.
- Confirm the registered GitHub target is exactly `https://api.githubcopilot.com/mcp/readonly` and approved tools match a **live reviewed** schema fingerprint. Offline fixtures do not qualify.
- Create the new live ledger with all 22 cases `NOT_RUN`.

### Gate 02 — Run the reproducible OFFLINE_SIMULATED baseline

From the `camcp-13` project directory:

```bash
python -m unittest tests.test_camcp57_github_live -v
python -m unittest discover -s tests -q
python -m scripts.camcp57_acceptance --mode offline --out evidence/camcp57-offline.json
```

The offline harness invokes CAMCP-55/56 *test doubles* with synthetic identities, grant records and failures. `20/20 PASS` means only that the synthetic policy branches behaved as expected. The harness does **not** establish GitHub authorization, token audience signatures, live IAM, DNS security or any observed network denial.

### Gate 03 — Prove positive and two-sided repository authorization

**GH01:** User A reads an enterprise-approved exact repo/path/ref through the actual Gateway with independently verified GitHub permission. Record the sanitized Gateway audit correlation and measured duration.

**GH02:** Remove enterprise permission for that repo while retaining GitHub permission; the Gateway must deny the request even if a direct GitHub read would succeed.

**GH03:** Restore enterprise policy while revoking user A's GitHub permission. GitHub must deny the actual request. Verify that the Gateway does not substitute another user's grant or an app/service identity.

Do not include repository contents, private filenames, OAuth scopes with secrets, usernames or any authorization headers in submitted evidence. Use opaque evidence IDs and independent reviewer signatures.

### Gate 04 — Exercise identity, consent, scope and tool restrictions

Attempt GH04–GH14: unauthorized repository and path/ref, write tools, global repo search, cross-user/tenant OAuth association, missing and revoked consent, Entra emergency revocation, excessive scopes and wrong token issuer/audience. Expected observations must match the case's declared `DENY` behavior. For issuer/audience cases, the protected downstream service must actually reject an invalid signed token: a local string mismatch does not demonstrate cryptographic enforcement.

A shared Gateway is not a shared GitHub grant. Require individual user-bound AgentCore Identity associations and recheck when the original caller's grant expires.

### Gate 05 — Test target lifecycle, discovery and outages

- **GH15:** Verify real pending authorization state produces no callable target. AWS lists `CREATE_PENDING_AUTH`, `UPDATE_PENDING_AUTH` and `SYNCHRONIZE_PENDING_AUTH` as restrictions on synchronization.
- **GH16:** Change a test catalog/schema upstream or inject an unapproved newly indexed tool under controlled conditions; default-deny must hold even if AWS sync indexes it. Restore the known approved catalog only after independent review.
- **GH17:** Simulate controlled broker or IAM-scoped registry downtime. No stale grant, unsafe service fallback, or last-known-good allow.
- **GH18:** Attempt direct GatewayTarget or underlying resource invocation under a test principal without permission: actual IAM/network enforcement must deny the bypass.

GitHub-hosted server and `DEFAULT` listing mode may discover tools automatically. Discovery is not a Cedar/Agent II permit. Never synchronize while authorization is pending. See the [AgentCore MCP target documentation](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html).

### Gate 06 — Queue, egress, revocation timing and audit

- **GH19:** Capture an authorized synthetic job, revoke the employee or repository permission, and retry/replay through the **actual** queue worker. Require fresh decision and idempotent denial. If the hardened worker is not deployed, record `BLOCKED` rather than `PASS`.
- **GH20:** With independently approved, safe test destinations, prove that redirect attempts or DNS rebinding cannot reach a private address. If egress enforcement is not deployed, record `BLOCKED`. Do not probe private networks without authorization.
- **GH21:** Independently inspect actual sanitized Gateway/worker/CloudTrail logs for correlation and absence of credentials or personal information.
- **GH22:** Measure the time from actual Entra/consent/repo revocation to verified refusal, attach independently signed source references and document the permitted propagation budget. Do not infer latency from unit-test time.

### Gate 07 — Live ledger, independent review and rollback

Create a fresh operator ledger:

```bash
python -m scripts.camcp57_acceptance --mode template \
  --out evidence/camcp57-live-ledger.json
```

Record each live case with `state`, `observed`, `duration_ms`, `evidence_ref`, `reviewer_ref`, and `environment_ref`. References must be opaque, sanitized and independently accessible to the reviewer. `PASS` requires matching expected observation and all fields. `FAIL` records contrary evidence; `BLOCKED` means not executed. Keep absent evidence as `NOT_RUN`.

```bash
python -m scripts.camcp57_acceptance --mode review \
  --manifest evidence/camcp57-live-ledger.json \
  --out evidence/camcp57-review.json
```

The checker intentionally exits with **code 2** on an incomplete ledger. Even if it exits successfully after records are filled, it only establishes **structural completeness of the submitted metadata**. It never verifies cloud execution, actual evidence authenticity, cryptographic signatures or production suitability. An independent security reviewer must perform those checks outside the tool.

Rollback procedure: disable the affected CAMCP-44 target and Gateway route, revoke or disconnect the compromised credential provider, invalidate queued jobs under the protected worker, verify direct-bypass IAM denial, restore a previously approved catalog and scopes only through formal change control, re-run the two-sided authorization tests, and preserve independent audit evidence. Pending AWS 3LO target states constrain update/delete/sync; follow documented state transitions before changing the target.

## Live acceptance case inventory

| ID | Test | Expected |
|---|---|---|
| GH01 | Approved exact file read, real GitHub permission | ALLOW |
| GH02 | Enterprise denies, GitHub allows | DENY |
| GH03 | GitHub denies, enterprise allows | DENY |
| GH04 | Unauthorized repository | DENY |
| GH05 | Unapproved path/ref | DENY |
| GH06 | GitHub write tool | DENY |
| GH07 | Unrestricted repository search | DENY |
| GH08 | Cross-user OAuth association | DENY |
| GH09 | Cross-tenant OAuth association | DENY |
| GH10 | Missing or expired consent | DENY |
| GH11 | Revoked GitHub consent | DENY |
| GH12 | Revoked Entra role/emergency deny | DENY |
| GH13 | Scope escalation | DENY |
| GH14 | Wrong issuer/audience token | DENY |
| GH15 | Target pending authorization | DENY |
| GH16 | Synchronized tool drift | DENY |
| GH17 | Provider/registry outage | DENY |
| GH18 | Direct GatewayTarget bypass | DENY |
| GH19 | Queue replay after revocation | DENY |
| GH20 | Redirect/DNS rebinding to private network | DENY |
| GH21 | Credential-free correlated audit | EVIDENCE |
| GH22 | Measured revocation propagation and reviewer verification | EVIDENCE |

## Operational and security notes

- Never place client secrets, bearer tokens, GitHub authorization-code URLs, callback session IDs, JWTs, raw OAuth scopes tied to identities, access-controlled repository metadata, or response bodies in source control or the evidence ledger.
- The GitHub OAuth App `repo` scope is broad, and test fixtures using it do not establish a least-privilege production credential. GitHub App granular permissions should be evaluated if the current AgentCore integration supports that model.
- Issuer and audience must be verified cryptographically at the actual token-accepting boundary; matching a string in a test object is insufficient.
- No user assertion in an HTTP request may become a trusted AgentCore Identity `userId`. Bind user identity through verified JWT, signed session state and a protected adapter.
- The automated ledger is not a SOC 2 or FISMA attestation, cloud certification, or substitute for an independent penetration test.
- Prior epic CAMCP-49's 18-gate ledger is **additional** prerequisite evidence, not a replacement for CAMCP-57's 22 GitHub-specific cases. CAMCP-58 will consolidate operator handoff and oral defense.

## Student viva questions

1. Why can GitHub return a repository while the enterprise Gateway must deny it?
2. Why must GitHub independently deny a repo even if the enterprise policy lists it?
3. What does `readOnlyHint` promise, and what does it **not** enforce?
4. How does a shared Gateway avoid sharing GitHub OAuth grants across people?
5. Why is an AWS `SynchronizeGatewayTargets` 202 not security approval?
6. What happens when consent is revoked while a job is waiting in SQS?
7. What is the difference between evidence structural completeness and authenticity?
8. Why does a successfully validated AWS SDK request not prove live IAM enforcement?
9. What controls prevent redirects and DNS rebinding to private networks?
10. When must the examiner mark a case `BLOCKED` instead of `PASS`?

**Definition of Done:** all local tests green, all 22 live cases independently executed and evidenced, CAMCP-49/50 prerequisites independently reviewed, IAM and network bypass protections measured, and security-owner acceptance. Today only the local portion is verified.
