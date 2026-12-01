# CAMCP-53 — Guarded GitHub Remote MCP GatewayTarget deployment

> **Status:** Source complete, offline test harness complete. **No AWS target has been created or modified.** This is a seven-gate lab and an administrator handoff, not a claim of live production acceptance.

## Learning outcomes

Students explain how a reviewed CAMCP-52 registration is compiled into AWS `CreateGatewayTarget`, why a request schema is not a security attestation, and why a GitHub OAuth callback URL is distinct from the AgentCore `defaultReturnUrl` redirect back into the **enterprise application**.

The pinned target is `https://api.githubcopilot.com/mcp/readonly`. All tool schemas in current tests are **synthetic**; never use them as real discovery evidence. GitHub `read:user` permits profile reads but **not** private-repository access. The OAuth App `repo` scope is broad, not read-only; any use requires separate review and GitHub permission validation.

## Deployment layout

* `src/mcp_trust/github_deployment.py`: strict approval paperwork, public app return-URL guard, binding recheck, minimal AWS request compiler, local boto3 model validation and an optional `apply_reviewed_create()` function **that requires a protected admission callback**.
* `scripts/camcp53_deployment_demo.py`: seven offline attack/approval cases.
* `scripts/camcp53_gateway_target.py`: safe default OFFLINE preview or optional **read-only** `get_gateway` / `get_gateway_target` AWS inspection; deliberately **no `--apply` CLI** because IAM-isolated approval adapters have not yet been implemented.
* `tests/test_camcp53_deployment.py`: negative and SDK schema tests.
* `evidence/camcp53-offline.json`: synthetic simulation results only.

## Gate 01 — Revisit prerequisites

Confirm CAMCP-1 and CAMCP-2 infrastructure/Entra live gates, CAMCP-29/30 verified runtime interceptor and revocation, CAMCP-32 tool authorization, CAMCP-43/44 strongly consistent protected registry and IAM separate writer, CAMCP-45 AgentCore Identity GitHub OAuth provider, CAMCP-47 exact target binding, CAMCP-48 isolated user consent and CAMCP-51/52 actually reviewed GitHub tool schemas. **Absent live evidence, stop here for production.**

Check dedicated dev AWS account, role separation, CloudTrail, outbound egress/TLS and a safe rollback owner. The current cumulative project contains source scaffolds and local tests; do not assume these resources exist.

## Gate 02 — Run the safe compiler

```bash
python -m unittest tests.test_camcp53_deployment -v
python -m scripts.camcp53_gateway_target --mode offline \
  --out evidence/camcp53-deploy-preview.json
python -m scripts.camcp53_deployment_demo \
  --out evidence/camcp53-offline.json
```

The printed plan is a synthetic example, **not** a cloud request approved for execution. `GatewayDeploymentApproval` is paperwork, not a signature, live admin identity, or security grant. The compiler reruns CAMCP-52 review plus CAMCP-47 protected record checks, verifies approval-plan SHA-256, exact approved return host, ticket, expiry and catalog version. SHA-256 prevents inadvertent plan mismatch, **not** malicious approval forgery.

## Gate 03 — Understand the exact AWS request

The shape sent to AWS by a separately approved operator is:

```json
{
  "gatewayIdentifier": "EXISTING_GATEWAY_ID",
  "name": "CAMCPGitHub",
  "clientToken": "SHA256_OF_EXACT_REQUEST",
  "targetConfiguration": {
    "mcp": { "mcpServer": {
      "endpoint": "https://api.githubcopilot.com/mcp/readonly",
      "listingMode": "DEFAULT"
    }}
  },
  "credentialProviderConfigurations": [{
    "credentialProviderType": "OAUTH",
    "credentialProvider": {"oauthCredentialProvider": {
      "providerArn": "ACTUAL_VERIFIED_AGENTCORE_IDENTITY_PROVIDER_ARN",
      "grantType": "AUTHORIZATION_CODE",
      "scopes": ["read:user"],
      "defaultReturnUrl": "https://your-approved-app.example.org/oauth/complete"
    }}
  }]
}
```

The placeholder values above are **not real resources**. The actual SDK request has only one OAuth credential configuration and intentionally **omits** optional `metadataConfiguration` instead of sending empty lists (botocore rejects empty header lists). There must be no token passthrough, API key, caller-credential authorization, arbitrary headers or dynamic tool selection. An optional static `mcpToolSchema` must use separately approved *live* tool schemas; static schemas affect synchronize behavior and are not used here.

**Two redirects, two roles:** AgentCore Identity's unique **credential-provider callback URL** is registered at the GitHub OAuth App. The **`defaultReturnUrl`** is the enterprise application's approved destination after the AgentCore authorization-code flow. Do not interchange them, allow wildcard domains or place raw codes/tokens into logs.

## Gate 04 — Read-only AWS inspection (explicit operator mode)

After verifying AWS credentials in an approved account, the following is **read-only**:

```bash
python -m scripts.camcp53_gateway_target \
  --mode inspect --profile camcp-admin \
  --account 123456789012 --region us-east-1 \
  --gateway-id ACTUAL_GATEWAY_ID \
  --out evidence/camcp53-aws-inspection.json
```

For an existing target, add `--target-id ACTUAL_TARGET_ID`. Replace all placeholders. The command uses STS to verify the account, then `GetGateway` or `GetGatewayTarget`. It writes only sanitized status fields. It never prints AWS `authorizationData`, OAuth links, tool schemas or secrets.

## Gate 05 — Guarded create handoff (NOT YET PERFORMED)

The Python library exposes `apply_reviewed_create()` for eventual **separately controlled administrative integration**. It is intentionally not wired to a CLI that accepts user-supplied approvals. Before this callback is used, the actual privileged adapter must:

1. Authenticate its operator using AWS IAM/STS and verify an independent reviewer/change approval and immutable audit record.
2. Reread the protected registry at apply time with strongly consistent `GetItem`, compare exact approved revision, provider metadata and current callback, live reviewed tools/list schema and signed approval.
3. Check expected AWS account/Region/Gateway and IAM role permissions, approved app return URL, GitHub OAuth App restrictions and network egress policy.
4. Reject an existing target name or mismatched identifier; enforce an atomic deployment lock so duplicate simultaneous creates cannot race. Keep idempotency token stable per reviewed request.
5. Only then use the `CAMCP-53-CREATE-GITHUB-TARGET` confirmation path with that protected admission callback. **Never pass a callback that simply returns `True`.**
6. Collect a sanitized response: target ID, status and timing only. If status is `CREATE_PENDING_AUTH`, record it and complete the admin authorization flow using a secure channel; do not log `authorizationData`.

There is no target-update or destructive rollback command in this story's CLI. Changes should use a separately reviewed `UpdateGatewayTarget` process with preserved old configuration, known-good snapshot and exact expected revision; **do not mutate a target in `CREATE_PENDING_AUTH`, `UPDATE_PENDING_AUTH` or `SYNCHRONIZE_PENDING_AUTH`.** AWS documents these restrictions.

## Gate 06 — AWS acceptance and rollback

Live test: correct account and Gateway; actual approved provider ARN, return URL and OAuth scopes; gateway service role target permission; `CREATE_PENDING_AUTH` and post-consent transitions; provider/user consent separately verified; live `tools/list` reconciled against approved catalog; no added GitHub tools automatically exposed; independent GitHub repo permission check; wrong-tenant/wrong-user/no-consent deny; direct target bypass, redirect to internal IP, unauthorized headers and failed provider scenarios deny.

Rollback plan: revoke/deactivate the target through a reviewed administrative change **only after checking state**; revoke OAuth consent/token access as appropriate; preserve audit records, avoid automatic service-account fallback, and verify that no user can invoke the stale target. Do not claim rollback complete without live evidence. If stuck in `*_PENDING_AUTH`, use AWS support/operator escalation rather than assuming immediate deletion works.

## Gate 07 — Student architecture defense

Explain (a) how versioned trust and approved catalog prevent endpoint/provider substitution, (b) why clientToken idempotency is not concurrency control, (c) why a typed approval can be forged and must be verified by an IAM-isolated authority, (d) 3LO target `CREATE_PENDING_AUTH`, (e) callback vs return URL, (f) `repo` OAuth scope risk, (g) tool schema vs tool authorization, (h) why no Entra bearer token can be passed to GitHub, and (i) how to prove per-user permissions in a live two-user test.

### Required evidence

`evidence/camcp53-offline.json` must say `OFFLINE_SIMULATED`; separately capture sanitized STS account, target ID/status, reviewed change ticket and reviewer reference, actual provider metadata inspection, live consent test, real tool schemas and independent security approval. No tokens, codes, user PII, authorization URLs, raw response bodies or secrets in a student portfolio.

**Acceptance state:** offline only until independent AWS/GitHub/Entra review and actual target invocation. Jira CAMCP-53 should remain To Do until these gates pass.

Official reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html ; https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-agentcore-control/client/create_gateway_target.html ; https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building-adding-targets-authorization.html
