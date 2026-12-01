# CAMCP-47 — Protected downstream GatewayTarget binding

**Status:** source-only reference, no AWS deployment or OAuth token exchange. This lab extends CAMCP-43 through CAMCP-46. All external target attachments remain subject to live IAM/network review.

## Architecture and key boundary

1. Incoming employee is authenticated by Microsoft Entra and current roles/revocation are rechecked by the mandatory CAMCP-29/30/32 interceptor.
2. An IAM-isolated runtime reads the **exact** tenant/target registry record from `camcp-dev-trust` using CAMCP-44 `ProtectedRegistryReader` and strongly consistent `GetItem`.
3. An independent, administrator-approved `ApprovedGatewayBinding` binds the tenant, target ID, exact gateway ARN, Gateway execution role, endpoint, provider ARN/grant/scopes, exact revision, approval ticket and expiration.
4. `compile_target()` allows no caller-supplied endpoint, provider, permission, or header; it rejects every discrepancy. Its output matches the AgentCore `CreateGatewayTarget` request fragment: `targetConfiguration.mcp.mcpServer.endpoint` and a **single** `credentialProviderConfigurations` item. It is a **review-only plan** and never acquires tokens or deploys AWS resources.
5. Actual GatewayTarget attachment must be performed only by a separate privileged deployment principal, after identity, audience, scopes, IAM, outbound networking, and live failure modes are verified. **The Gateway service role is shared across targets**, so resource IAM must have narrow boundaries. A human review flag does not prove IAM or token security.

## Seven student gates

### Gate 01 — Prerequisites

Verify the CAMCP-27–34 live Gateway acceptance, CAMCP-43 versioned trust contract, CAMCP-44 registry reader/writer IAM and audit, CAMCP-45 GitHub consent and provider registration (for delegated), and CAMCP-46 approved service grants (for machine credentials). Each dependency must have actual production evidence. If not: **STOP**.

### Gate 02 — Review the exact target model

Read `src/mcp_trust/gateway_binding.py` and the official AWS [MCP target configuration](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-api-target-config.html). Differentiate a metadata plan from an AWS Target and a token. Examine AWS `credentialProviderConfigurations` for `AUTHORIZATION_CODE`, `CLIENT_CREDENTIALS`, and `GATEWAY_IAM_ROLE`.

### Gate 03 — Confirm tenant, target, and approval

Demonstrate that wrong tenant, wrong target, changed revision, disabled target, expired approval, mismatch between ticket and trust record, or wrong gateway ARN raises `DOWNSTREAM_TRUST_DENIED`. The approval object itself MUST come from an authenticated, immutable registry and a reviewed change ticket—not the employee, agent, request body or queue.

### Gate 04 — Prove credential isolation

Demonstrate OAuth provider ARN exact account/region matching, scope subset, grant matching, and signing service/region restrictions for SigV4. No automatic fallback from delegated user OAuth to service OAuth/SigV4. No incoming Entra bearer token is forwarded to the target. Do not capture secret values in logs or test evidence.

### Gate 05 — Run local negative tests

```bash
python -m unittest tests.test_camcp47_binding -v
python -m unittest discover -s tests -q
python -m scripts.camcp47_binding_demo --out evidence/camcp47-offline.json
```

The evidence MUST say `OFFLINE_SIMULATED` and `gateway_target_deployed=false`.

### Gate 06 — Live deployment preparation (NOT performed by this package)

Use a separately authorized CI/CD role with reviewed IaC. Build an immutable deployment manifest from the **fresh** IAM-protected registry and approval snapshot, validate AWS Gateway identity and existing interceptors, and inspect the infrastructure diff. Determine whether the provider's approval needs user-specific token vault configuration and consent. Do **not** blindly pass `GatewayTargetPlan` as a deployment authorization. Verify least-privilege `CreateGatewayTarget`, `UpdateGatewayTarget`, `DeleteGatewayTarget` rights and scoped outbound service role permissions. Never enable JWT passthrough. Evaluate DNS rebinding, redirects, TLS, endpoint impersonation and egress allowlisting.

### Gate 07 — Live security defense and rollback

After authorized deployment, verify AWS target metadata matches exactly one expected target, approved endpoint and credential mode. Test a permitted read-only MCP method, then negative wrong tenant/issuer/role/scope/provider/revocation/deactivated target tests. Confirm no unexpected targets, no direct bypass, no secret logging, and no privilege-expanding SigV4 role. Record CloudTrail and CloudWatch evidence, approval ticket, timestamp, and independently reviewed signing/attestation. Rollback should detach the new downstream target first while leaving all interceptors and deny defaults intact.

## Acceptance blockers

- Production trust/approval reader and AWS execution identity separation not deployed or proven.
- `ApprovedGatewayBinding` is a Pydantic model, **not** proof of an authentic administrator approval.
- OAuth provider registration, GitHub user consent and token scope/audience checks remain live CAMCP-45/48 gates.
- Local endpoint validation is NOT DNS resolution, TLS pinning, redirect filtering or VPC/firewall egress protection.
- Cached/persisted authorization after target disable must be invalidated by checking the registry at dispatch time.
- Async SQS/Step Functions work needs independent authorization and protected immutable operation binding.
- No runtime IAM or network enforcement is achieved merely by rendering this plan.

## Next

CAMCP-48 binds authenticated downstream principals, user/tenant scope and permission isolation at each invocation, including deferred jobs. CAMCP-49 provides live outage, revocation and negative acceptance evidence.
