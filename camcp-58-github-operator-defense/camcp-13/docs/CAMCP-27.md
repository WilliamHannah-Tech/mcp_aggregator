# CAMCP-27 — Target-free Gateway deployment and negative authentication gate

## Goal and prerequisite chain

Only deploy a Gateway **without MCP targets**. Its managed JWT authorizer must authenticate Microsoft Entra API access tokens. No Agent II, GitHub, Lambda GatewayTarget, or client/role interceptor is enabled in this stage. Those require CAMCP-29 through CAMCP-33. Nothing in this lab is evidence that enterprise tool authorization is working.

Prerequisites: approved dev AWS account and Region, CAMCP-20 Gateway API real app registration, CAMCP-21 role assignments and CAMCP-22 PKCE test client. Install Python deps and CDK CLI; authenticate using named AWS profile with least-privilege deployment permissions. Understand and review bootstrap role permissions before executing deployment. Confirm AgentCore Gateway is available in your chosen AWS Region.

## Gate 01 — Operator preflight

```bash
aws sts get-caller-identity --profile camcp-dev
python -m unittest discover -s tests -v
python -m scripts.camcp27_gateway_gate \
  --account 123456789012 --region us-east-1 \
  --tenant TENANT_GUID --api-client-id GATEWAY_API_CLIENT_GUID \
  --out evidence/camcp27-plan.json
```

Confirm the account and Region independently. Never use access tokens as command-line arguments or evidence attachments. The plan generator performs no network calls.

## Gate 02 — CloudFormation synthesis/diff

The `plan` output contains literal commands. Review the expected `CAMCP-GatewayAuth-Dev` stack, tenant-bound discovery URL, exact audience, `MCP.Access` scope, empty outbound Gateway role, and **zero gateway targets**.

```bash
cdk synth CAMCP-GatewayAuth-Dev -c target=gateway-auth \
  -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID
cdk diff CAMCP-GatewayAuth-Dev -c target=gateway-auth \
  -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID
```

Record redacted diff approval. For region-specific resource issues do **not** deploy an alternate Gateway with a weaker authorizer.

## Gate 03 — Explicit deployment

```bash
cdk deploy CAMCP-GatewayAuth-Dev -c target=gateway-auth \
  -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID \
  --require-approval broadening
```

Record `GatewayIdentifier` and `GatewayUrl` outputs. If status is CREATING, retry read-only verification later; never attach a target to work around a failed check.

## Gate 04 — Read-only control-plane verification

```bash
python -m scripts.camcp27_gateway_gate --mode verify \
  --account 123456789012 --region us-east-1 --profile camcp-dev \
  --tenant TENANT_GUID --api-client-id GATEWAY_API_CLIENT_GUID \
  --gateway-id YOUR_GATEWAY_IDENTIFIER \
  --out evidence/camcp27-aws.json
```

This requires `sts:GetCallerIdentity`, `bedrock-agentcore:GetGateway`, and `bedrock-agentcore:ListGatewayTargets`; note service namespace may be represented as `bedrock-agentcore` in IAM policy. The verifier uses boto3's `bedrock-agentcore-control` client, refuses wrong AWS accounts, checks status `READY`, exact `CUSTOM_JWT` settings, exact expected URL region, and zero targets. It also detects unexpected interceptors. Only non-secret resource metadata is saved.

## Gate 05 — Real missing-token and malformed-token negative HTTP probes

```bash
python -m scripts.camcp27_gateway_gate --mode probe \
  --account 123456789012 --region us-east-1 --profile camcp-dev \
  --tenant TENANT_GUID --api-client-id GATEWAY_API_CLIENT_GUID \
  --gateway-id YOUR_GATEWAY_IDENTIFIER \
  --out evidence/camcp27-probes.json
```

The script obtains URL from verified AWS metadata and sends `tools/list` JSON-RPC POST to the strictly validated Gateway hostname, once without Authorization and once with a *constant, invalid, synthetic* bearer token. Both must return **HTTP 401**. Redirects are disabled and no response body or authorization header value is recorded. If a 403 appears, inspect the current AgentCore documentation and record it for review, rather than silently accepting it as a success.

## Gate 06 — Real Entra positive and negative acceptance (manual, not implemented by automated probe)

Use the CAMCP-22 PKCE client to obtain a valid token for the **Gateway API**. Invoke the Gateway with an authenticated MCP client and observe that authentication is accepted. Since **no target exists**, a successful `tools/list` should return an empty set (or an MCP-level response according to the deployed protocol), not a tool invocation. Validate wrong-tenant/issuer, wrong-audience, missing-scope, expired and deliberately tampered tokens through a controlled test. Do not put production bearer tokens in shell history, files, Jira or S3. Record only HTTP status and sanitized trace IDs. A valid token with wrong `azp`/role may still pass native gateway authentication at this stage; these are CAMCP-29 enforcement cases.

## Gate 07 — Teacher defense and student evidence

Students must explain why: (1) `CUSTOM_JWT` authenticates the API token; (2) `azp` and app roles still need CAMCP-24/25 enforcement; (3) a zero-target gateway is an intentional security milestone; (4) zero AWS target permissions reduces blast radius; (5) a valid JWT is not authorization to write a GitHub repository. Evidence: redacted CDK diff, STS account check, Gateway READY control-plane summary, `target_count=0`, two HTTP 401 cases, optional live Entra token proof with no token captured.

## Fail and rollback

If verification fails: do **not** attach tools; investigate actual OIDC discovery URL and signing key availability, audience GUID, required scope and Gateway status. For rollback, record sanitized evidence and request a reviewed `cdk destroy CAMCP-GatewayAuth-Dev` using the same context; this only affects this AWS stack, never Entra registrations.

## Next gate / explicit no-go

CAMCP-27 does **not** certify tool invocation. CAMCP-28 builds inert tools; CAMCP-29/30 deploy unbypassable identity/entitlement interception; CAMCP-31 is the first story that may attach any GatewayTarget after all denial gates pass.

## References

- https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-agentcore-control/client/get_gateway.html
- https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-agentcore-control/client/list_gateway_targets.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html
- https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_bedrockagentcore.CfnGateway.html
