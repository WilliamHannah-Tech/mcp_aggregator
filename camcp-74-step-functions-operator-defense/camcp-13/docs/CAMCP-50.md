# CAMCP-50 — Enterprise MCP-to-MCP Operations Manual

**Status: source and offline tests only. No live AWS, GitHub, Entra, IAM, OAuth or network acceptance has been performed by this package.** CAMCP-49's 18 live gates and CAMCP-50's separate 14 control checks must both have real independent evidence before any operational handoff. Neither checker verifies cryptographic signatures, evidence authenticity or production readiness.

## Purpose and scope

This chapter is the unified operator procedure for CAMCP-43 through CAMCP-49. The project is a **Central Agentic MCP** protected by Entra, an AgentCore Gateway JWT authorizer, mandatory request interceptor, current Graph entitlements and a DynamoDB emergency-deny lookup. Agent II restricts tool, classification and inference routing. Downstream MCP access is *separately* governed by an IAM-isolated trust registry and AgentCore Identity credential providers. Credential and classification records are NEVER authoritative solely because a caller supplies an identically shaped Pydantic object.

## Trust boundaries

```text
Employee / workload (untrusted intent only)
  -> Entra JWT verifier + Gateway interceptor + current entitlement / revocation
  -> Agent II tools, data classification, obligations and Cedar ENFORCE
  -> protected strongly-consistent registry CAMCP-43/44
  -> exact approved GatewayTarget + provider association CAMCP-45/46/47
  -> per-tenant and per-subject credential binding CAMCP-48
  -> actual downstream MCP server checks token issuer/audience/scope or SigV4
  -> sanitized durable audit and independent signed evidence
```

**No privilege fallback.** Failed delegated OAuth must not trigger a service OAuth or SigV4 action. The employee's Entra JWT is not a downstream GitHub access token. No OAuth client secret, access/refresh token, authorization code, `state` value, private GitHub output, raw prompt, or personal identifiers belong in DynamoDB trust metadata, SQS, logs or evidence. Keep unredacted trace collection disabled by default.

## Dependencies and change control

1. CAMCP-1 infrastructure IAM/KMS/data/audit/cloud budget, CAMCP-2 current Entra roles, CAMCP-3 live Gateway/interceptor acceptance (CAMCP-33/34), CAMCP-4 Agent II enforcement (CAMCP-41/42), and CAMCP-5 registry stages must all be independently reviewed. Source-only green tests are **not** sufficient to enable execution.
2. Identify environment, AWS account and Region using STS, exact Gateway ARN, registry table and partition, approved target record revision, Entra tenant/API, AgentCore Identity provider ARN and GitHub OAuth App owner. Verify developer/CI roles have no registry writer permission.
3. Require a reviewed change ticket identifying **who**, **why**, **scope**, **expires**, **rollback owner** and **exact record hash**. A SHA-256 checksum is not an administrative signature.
4. Secure operator must separately verify the deployment identity, role chain, IAM trust and KMS decrypt permissions. Never store tokens or secrets as CDK context, shell arguments, policy outputs, issue comments or test artifacts.

## Seven teaching gates

### Gate 01 — Preflight and dependency inventory

Use `aws sts get-caller-identity` under an explicitly selected profile. Record safe account/Region/Gateway IDs *as references*, not raw principal data. Run `python -m unittest discover -s tests -q` and the CAMCP-49 offline harness. Check whether CAMCP-33/34, Agent II, Gateway Cedar and asynchronous worker live prerequisites have actually passed. The expected baseline is **NOT READY** until real live evidence exists.

### Gate 02 — Registry administration and KMS/IAM separation

Verify `camcp-dev-trust` DynamoDB server records read with `ConsistentRead=True` and tenant-specific exact PK/SK, valid revision, active approval and scope allowlist. Demonstrate runtime role cannot `PutItem`, `UpdateItem`, `DeleteItem`, `Scan`, change trust policy or access other tenant keys. Approved administrative writer uses conditional `TransactWriteItems` with SERVER# current record and AUDIT# append record in one transaction, and an exact expected revision. Verify rejected concurrent update, registry outage, and authorized emergency disable. Test actual DynamoDB IAM simulation and resource access in a controlled account. Same-table history alone is **not** tamper-evident; export approved immutable audit evidence separately.

### Gate 03 — GitHub delegated OAuth and callback safety

Register an approved GitHub OAuth App (CAMCP-45), protect its secret in AgentCore Identity and rotate it under dual control. Register **exactly** the unique callback URL returned by the Identity provider; compare against GitHub App settings after provisioning. Confirm users independently consent to minimal scopes (`read:user` first). Note: GitHub OAuth App `repo` is broad read/write and requires separate approval; read-only private repository access cannot be claimed with `read:user`. Do not forward incoming Entra JWT to GitHub, store browser authorization redirects, or reuse one user's credential for another tenant. Fail closed if consent is expired or provider unavailable.

### Gate 04 — Explicit machine identity and GatewayTarget binding

Demonstrate service OAuth `CLIENT_CREDENTIALS` and SigV4 `GATEWAY_IAM_ROLE` only for separately registered workload identities and approved targets. Review exact target hostname, account/Region, Gateway ARN, grant type, scopes, audience, signing service, registry revision, provider ARN and endpoint. Confirm any provisioned `AWS::BedrockAgentCore::GatewayTarget` has **only** the expected credential configuration and no fallback. Verify AWS shared execution role's blast radius, no wildcard cross-target IAM permissions, and review `UpdateGateway`/`CreateGatewayTarget`/`UpdateGatewayTarget` privilege scope. Keep new targets detached until prerequisites pass.

### Gate 05 — Revocation, replay, redirect and outage response

Run CAMCP-49 L01–L18 using approved **test identities and bounded fixtures**. Deny wrong OAuth audience/scopes, revoked consent/role, disabled target, credential substitution, provider and trust-store failures, malicious redirects, localhost/link-local destinations, DNS rebinding and credential fallback. Test direct GatewayTarget/Lambda access with an unprivileged IAM identity, not just via Gateway. A queued task must reload job, acquire durable atomic claim and reauthorize independently at execution and retry. If this is not implemented, L15 is **BLOCKED**; do not fabricate PASS. Measure emergency-deny latency with exact start/end timestamps and record sanitized timing; Graph propagation has no guarantee derived from a 30-second cache.

### Gate 06 — Monitoring, incident response and cost

Enable bounded CloudWatch retention, decision counts, non-sensitive request correlation, CloudTrail registry/admin events, and an independent append-only audit destination. Monitor provider 401/403, token renewal failures, scope denials, registry conditional transaction conflicts, outbound errors and budget alerts. Count AgentCore Identity charges if applicable, on-demand DynamoDB reads/writes/transactions, Secrets Manager, CloudWatch, CloudTrail data events, Graph API reads and NAT/VPC endpoints if chosen. Avoid putting token values in log alarms. See incident playbooks and matrix below.

### Gate 07 — Evidence, rollback, review and oral defense

Produce CAMCP-49 live ledger and CAMCP-50 operator manifest. A PASS must point to independently accessible, sanitized evidence and reviewer record. Verify actual evidence cryptographic signatures outside of these scripts. Roll back by disabling the approved registry target and detaching the new GatewayTarget **without removing the identity interceptor, current-entitlement check or Cedar ENFORCE**. Confirm no remaining privileged queue jobs, rotate/revoke provider secret/consent where required, and preserve audit evidence. Review results with an independent security reviewer and complete CAMCP-50-STUDENT-DEFENSE.md before marking the Jira story or epic Done.

## IAM and resource ownership matrix

| Identity | Registry read | Registry change | AgentCore credential secrets | Gateway target changes | Invocation |
|---|---|---|---|---|---|
| MCP runtime | Exact tenant GetItem only | None | Broker-mediated only, user-bound | None | Approved target only |
| Registry admin | Bounded read | Conditional versioned writer | None | None | None |
| Identity provider admin | Metadata as approved | None | Dedicated provider management | None | None |
| Gateway deployer | Approved metadata refs | None | No secret material | Reviewed target diff | No blanket direct target invoke |
| Async worker | Exact job/tenant trust read | None | Revalidate broker scope | None | Only approved idempotent operation |
| Independent reviewer | Sanitized read evidence | None | None | None | Test-only identities |

Separate KMS grants and service resource policies must be reviewed; IAM table is a **desired least privilege design**, not a deployed policy.

## Incident response playbooks

**Credential suspected compromised:** Freeze affected target via approved emergency disable; suspend target operations and queued jobs; revoke affected GitHub OAuth authorization/rotate client secret through controlled provider workflow; do not log secret material; examine CloudTrail, protected broker audit, credential vault association and downstream provider access; document review and restoration requirements.

**Cross-tenant credential exposure suspected:** Disable the shared target and revoke impacted credentials, isolate tenant-specific caches/queue jobs, validate broker keying by tenant + principal + target + provider ARN, verify source of outbound requests, escalate incident and preserve sanitized immutable evidence. No fallback to a broad service credential.

**Registry read outage or stale approval:** Fail closed. Do not use last-known-good permission or a prior `ALLOW` token. Inspect IAM/KMS/DynamoDB capacity/throttling/network availability; restore health; rerun consistent current approval read and fresh authorization before resuming.

**Malicious redirect/DNS rebinding:** Stop outgoing calls, reject redirects to a new origin, inspect DNS resolution and actual TLS peer/egress policy; deny IP literal and private/link-local destinations; maintain protected DNS/network controls. Hostname string validation is not network protection.

**Queue replay or unexpected service-account use:** Stop worker event-source mapping, ensure retry messages cannot dispatch until durable idempotency and current role checks are restored; inspect DLQ, claim record and audit; block unapproved service principals and validate signed requests. Never put user OAuth tokens in messages.

**Cedar policy downgraded or missing:** Quarantine relevant GatewayTargets and restore approved `ENFORCE` config with change approval; do not treat `LOG_ONLY` as a deny mechanism. Review permissions to update the Gateway and test the interceptor remains enabled.

## Deployment and rollback checklist

- Before deploy: exact STS identity; pristine policy and IaC diff; security owner; target record revision; valid GitHub App/client; approved scopes; explicit rollback and incident owner; current entitlement, emergency deny and independent async authorization.
- During deploy: create or update provider without printing secrets; register exact OAuth callback in GitHub; conditional trust registry write plus audit; enable only an approved target after review; keep Gateway/interceptor and Cedar in enforcing configuration; do not attach arbitrary tool definitions.
- After deploy: re-read exact registry record strongly consistently; list Gateway targets; check target/provider binding, IAM and audience; run CAMCP-49 L01–L18; verify direct bypass is denied and outbound TLS egress; collect latency, cost and safe audit evidence.
- Rollback: disable target in trust registry; detach target first; stop unsafe async execution; revoke credential/consent where appropriate; preserve evidence; never roll back by disabling authorization interceptors.

## Evidence commands

```bash
python -m scripts.camcp49_acceptance --mode offline --out evidence/camcp49-offline.json
python -m scripts.camcp49_acceptance --mode template --out evidence/camcp49-live-ledger.json
python -m scripts.camcp50_handoff --mode template --out evidence/camcp50-operator-manifest.json
python -m scripts.camcp50_handoff --mode review \
  --manifest evidence/camcp50-operator-manifest.json \
  --live-ledger evidence/camcp49-live-ledger.json \
  --out evidence/camcp50-review.json
```

Template review intentionally exits 2 because all 18 live tests and 14 operator checks are NOT_RUN. Even a syntactically complete manifest **does not authenticate the evidence or cryptographically validate reviewer signatures**; a separate approved security review is mandatory. Never assert cloud deployment or production readiness solely from this tool.

## CAMCP-6 / Agent II and future handoff

CAMCP-6 must treat trust and authenticated downstream consent as input, not as an unlimited delegation. Agent II classification and tool policy still apply; no E8/E9 external inference. Future policy enforcement and multi-agent flows must use current privilege, target revision and worker-side auth on every retry. Production implementation should replace every test-double with isolated AWS adapters and confirm execution IAM/network boundaries.
