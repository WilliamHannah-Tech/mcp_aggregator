# CAMCP-52 — GitHub Remote MCP Trust Record and Approved OAuth Binding

**Status:** Local reference implementation / offline tests complete; **AWS/GitHub deployment, consent and live authorization NOT_RUN**. Jira: `CAMCP-52` (child of CAMCP-6).

## Student objective

Combine the identity and trust contracts created in CAMCP-43/44/45/47/51 into **one exact GitHub Remote MCP registration review**. The only approved initial target is `https://api.githubcopilot.com/mcp/readonly`. A client can request a target ID, but cannot choose its endpoint, grant, scopes, tenant, client secret or identity. Any discrepancy fails with the same `DOWNSTREAM_TRUST_DENIED` error.

**A metadata-only REVIEW_ONLY plan is NOT an actual deployment or user consent.** AWS IAM isolation, Graph authorization, GitHub scope validation and network egress enforcement require live testing.

## Seven gates

### Gate 01 — prerequisites and trust ownership
Verify CAMCP-44's IAM-isolated `ProtectedRegistryReader` and conditional administrative writer roles, CAMCP-45's approved identity provider metadata and unique exact callback registration, CAMCP-47 approved Gateway binding, and CAMCP-51 operator-approved catalog. Deployment IAM and approved administrative change tickets must be reviewed independently. Never infer authority from a `Pydantic` instance or an SHA-256 fingerprint.

### Gate 02 — construct an approved trust record
The security administrator reviews the exact `tenant_id`, `target_id=github_mcp`, `endpoint=https://api.githubcopilot.com/mcp/readonly`, `DELEGATED_OAUTH`, approved `credential_provider_arn`, explicit `approved_subjects`, scopes, approval times, revision, issuer authority, and change ticket. The CAMCP-44 admin-only writer must publish the record and corresponding audit event **atomically** with an expected revision. The code in CAMCP-52 **does not publish records**. Secrets, tokens, authorization URLs and GitHub codes never enter DynamoDB. Do not use the legacy unversioned DynamoTrustReader in production.

### Gate 03 — exact OAuth provider and callback
Review `GithubProviderSpec` and `ProviderReceipt` fetched from a protected administrative AWS metadata source. Match provider name, GitHub OAuth client ID, provider ARN, account, Region and **AgentCore Identity unique provider callback**; the app's own return URL is not that callback. The `registration_approved` and `callback_registered_exactly` fields MUST be produced by reviewed operator evidence, never caller JSON. Client secrets remain within AgentCore Identity. User OAuth consent is a separate CAMCP-55 requirement.

### Gate 04 — GatewayTarget binding
Compare `ApprovedGatewayBinding`: same tenant and target, exact Gateway ARN and execution role, approved endpoint, AUTHORIZATION_CODE grant, provider ARN, scope set, registry revision, change ticket, administrator and expiry. `compile_target` re-fetches the protected versioned trust registry. A detached/disabled/revised record denies. The returned configuration is review-only; CAMCP-53 will implement guarded deployment.

### Gate 05 — GitHub tools/list catalog review
CAMCP-51 catalog approval must match the same tenant, target, Gateway, revision, change ticket, approved endpoint and current expiration. Compare the observed schema digest, exact tool list, read-only hints and READY status. **The provided schemas are synthetic teaching fixtures, not live GitHub discovery.** A new, missing, renamed or changed tool denies until independently reviewed.

### Gate 06 — negative tests and evidence
From the project root:

```bash
python -m unittest tests.test_camcp52_registration -v
python -m unittest discover -s tests -q
python -m scripts.camcp52_registration_demo --out evidence/camcp52-offline.json
```

Review cross-tenant and cross-account substitution, callback not registered, wrong client ID/provider, stale revision, wrong approval ticket, scope escalation, off-registry target, expired catalog, pending authorization, tool drift, disabled target and registry outage. Do not log user PII, tokens, OAuth codes or secrets. `camcp52-offline.json` labels all results `OFFLINE_SIMULATED`.

### Gate 07 — operator handoff and viva
Before live CAMCP-53/54/55: capture STS account/Region and IAM principal, signed change review, strong DynamoDB GetItem and admin writer audit, exact GitHub App callback registration, real provider receipt, exact GatewayTarget target configuration, real tools/list and approved schema fingerprints, and independent reviewer. Rollback: disable the target via a new revisioned registry transaction and disable GatewayTarget; do not delete or mutate audit history. Revalidate already queued operations before dispatch.

## Operational security notes

- The `read:user` default **does not authorize private repository reading**. GitHub OAuth App `repo` scope can authorize writes and needs explicit security review; do not mislabel it read-only. GitHub independently enforces actual access.
- An approved GitHub `/readonly` MCP endpoint does not itself isolate repository names. CAMCP-56 must independently validate tool arguments and repository allowlists.
- No Entra access token passthrough to GitHub; no delegated-to-service identity fallback. CAMCP-48 must reauthorize the live user per call and retry.
- DNS rebinding/redirect attacks and actual TLS egress enforcement remain untested offline. The provider receipt, catalog and registry must come from independent authenticated adapters.
- A schema SHA-256, approval flag and successful offline test cannot prove live IAM, exact user consent, token audience, or GitHub repository permissions.

## Live gates required before moving Jira to Done

1. Separate IAM principals show runtime cannot write registry and unauthorized administrators cannot approve.
2. GitHub OAuth App exists, unique AgentCore callback registered **exactly**, provider discovered from AWS and attached through approved GatewayTarget.
3. Approved catalog consists of actual live tools/list schemas and current signed/change-reviewed approval.
4. Authorized Entra user obtains user-specific GitHub consent; another user receives denial; missing consent/revocation fail closed.
5. Actual GitHub remote MCP read-only repository metadata call succeeds for permitted repository only, while unauthorized repo/tool fails.
6. Security reviewer validates IAM, OPA/Cedar, network egress, redirects, audit signatures and rollback evidence.

**Current live status: NOT_RUN.** Next implementation: CAMCP-53 guarded GatewayTarget deployment.
