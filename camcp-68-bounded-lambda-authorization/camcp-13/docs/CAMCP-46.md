# CAMCP-46 — Explicit MCP service-to-service authentication

**Mode: source implementation and offline simulation only. Nothing in this lab authorizes a real network request.**

## Learning objectives

Use an approved **workload identity**, not an end-user token, to invoke a specifically registered downstream MCP server. Compare two *mutually exclusive* approved grants: OAuth 2.0 `CLIENT_CREDENTIALS` and AWS Signature Version 4 through the AgentCore Gateway `GATEWAY_IAM_ROLE`. A revoked delegated GitHub user must **never** be silently replaced by an organization-wide service identity.

### Gate 01 — Prerequisites and authority

- Verify CAMCP-24/25 JWT/role/revocation, CAMCP-43 RegistryContractV1, and CAMCP-44 ProtectedRegistryReader and separate admin writer live acceptance; source tests do not suffice.
- A separately trusted service-workload authority must authenticate the service identity and current permissions, and produce `ServicePrincipal`. A Pydantic object cannot attest IAM identity.
- Registry reader must perform strongly consistent exact tenant/target read. A protected policy service must separately fetch `ApprovedServiceBinding` with exact workload, target, audience, grant, revisions, IAM role, approvals and expiry.
- **User-delegated requests must not enter the service execution pathway.** Explicit administrator-granted machine-only operations are required; no automatic fallback from `AUTHORIZATION_CODE`.

### Gate 02 — Design the two grants

| Grant | AWS configuration | Additional controls |
|---|---|---|
| OAuth client credentials | `OAUTH`, `oauthCredentialProvider.grantType=CLIENT_CREDENTIALS`, provider ARN, approved scope subset | Secret only in AgentCore Identity, target checks token audience/issuer/expiry/scopes; no user consent or delegated principal claim |
| IAM SigV4 | `GATEWAY_IAM_ROLE`, `iamCredentialProvider.service` and explicit region for MCP/OpenAPI target | Gateway execution role resource-limited to exact downstream target, AWS account/region and network. Target validates signature and IAM role. |

For Lambda targets, AWS says `iamCredentialProvider` is not needed. This lab's SigV4 plan is **specifically for MCP/OpenAPI targets**; use the basic IAM configuration for other target types.

A Gateway service role may be shared by multiple targets; use separate gateways/roles for materially different trust levels. Do not grant `bedrock-agentcore:InvokeGateway` on `*` without an approved exception.

### Gate 03 — Service binding contract

Review `src/mcp_trust/service_auth.py`:

- `ServicePrincipal`: tenant, workload, current authorization, revocation and authenticated workload authority.
- `ServiceIntent`: target, explicit requested grant, scope subset; rejects `authorization`, `access_token`, user identity or endpoint override as unexpected fields.
- `ApprovedServiceBinding`: exact tenant/workload/target, provider ARN or IAM role, recipient audience, revision, approval, expiry and enabled state.
- `authorize_service`: checks all these against a **validated trusted** RegistryContractV1. Service OAuth registry cannot be reused for SigV4, nor can a delegated record be switched to a service grant.

The binding audience is restricted to the exact canonical target endpoint in this reference implementation. **This is a policy binding, not cryptographic token audience verification**. If a provider uses a different audience identifier, an approved separate canonical audience mapping and live token validation must be designed before deployment. Do not silently relax the check.

### Gate 04 — Offline positive scenarios

```bash
python -m unittest discover -s tests -p test_camcp46_service_auth.py -v
python -m scripts.camcp46_service_demo --out evidence/camcp46-offline.json
```

Review the safe **metadata-only** OAuth provider configuration and SigV4 signing service. The output never contains access tokens, client secrets, signed headers or AWS credential material.

### Gate 05 — Negative adversarial scenarios

Require DENY for: wrong tenant/workload, revoked or stale service, missing administrator approval, disabled/expired/stale registry, wrong target/grant/provider/audience, scope escalation, attempted delegated-to-service fallback, unexpected credentials, wrong SigV4 region or IAM role, missing credential provider, and registry/service health outages.

Any operator that fails a negative test must not attach that target.

### Gate 06 — AWS integration acceptance (NOT RUN)

After CAMCP-45 GitHub and CAMCP-44 trust IAM gates pass, a security administrator may: provision a *separate* client-credentials provider with an approved authorization server, store the secret in AgentCore Identity, pin the exact credential-provider ARN in protected tenant registry and IAM. For SigV4, confirm Gateway execution role is uniquely scoped to the approved MCP target and tests for direct target invocation bypass fail. All credential acquisition and invocation takes place in AgentCore or an IAM-isolated worker, not in a client-provided plan.

Before live tool execution verify downstream audience/issuer/scopes, roles and network egress, no OAuth token passthrough, trust-registry revision and current revocation, per-operation Agent II policy, CAMCP-39 obligations, and CAMCP-40 execution-time reauthorization. Test expiry, 401/403 behavior and provider downtime; **deny without fallback**. Reauthorize each retry and worker dequeue.

### Gate 07 — Evidence and defense

Collect sanitized evidence: deployment context, explicit approved grant, provider/role IDs, exact target, audit reason, negatives, approval and rollback. Never record actual access tokens, authorization codes, client secrets, AWS signed headers or tenant PII. Demonstrate service identity has no inherited delegated user scopes. Explain shared service-role blast radius and direct-bypass prevention.

**Exit state:** CAMCP-46 source may be complete, but Jira stays To Do until live identity, network, IAM, outbound provider, audience and reviewer checks pass.

**Handoff:** CAMCP-47 attaches only verified, approved downstream GatewayTargets; CAMCP-48 isolates tenants and identities; CAMCP-49 supplies the live negative acceptance matrix; CAMCP-50 the enterprise operations runbook.

Sources:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-outbound-auth.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building-adding-targets-authorization.html
