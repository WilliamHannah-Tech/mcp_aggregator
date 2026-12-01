# CAMCP-23 — AgentCore Gateway Entra JWT authorizer

## Scope
A target-free development Gateway using `CUSTOM_JWT` and tenant-specific Entra v2 OIDC metadata. This stage is narrowly focused on the inbound authentication boundary. It does **not** expose GitHub, other MCP targets, or privileged actions. It does **not** implement Agent II or Entra application role authorization; those are the tasks of CAMCP-24 and the policy epic.

## Prerequisites
1. CAMCP-20: real API app/client GUID and `MCP.Access` exposed; CAMCP-21: authorized test user/app roles, CAMCP-22: PKCE test client (and appropriate consent).
2. AWS account/region validated and CDK bootstrapped under authorized deployment identity.
3. `pip install -r requirements.txt` with **aws-cdk-lib >=2.268.0** and `npm install -g aws-cdk@2`.
4. Validate required AgentCore Gateway support in chosen Region and obtain least-privilege CloudFormation deployment rights.

## Preview only
```bash
python -m scripts.render_gateway_auth --tenant-id TENANT_GUID --api-client-id GATEWAY_API_CLIENT_GUID
```

## Synthesize and review
```bash
cdk synth CAMCP-GatewayAuth-Dev -c target=gateway-auth -c account=123456789012 -c region=us-east-1 -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID
cdk diff CAMCP-GatewayAuth-Dev -c target=gateway-auth -c account=123456789012 -c region=us-east-1 -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID
```

## Deploy (explicit human review)
```bash
cdk deploy CAMCP-GatewayAuth-Dev -c target=gateway-auth -c account=123456789012 -c region=us-east-1 -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=GATEWAY_API_CLIENT_GUID --require-approval broadening
```

## Authorization boundaries
- Gateway verifies Entra JWT signature/issuer via OIDC metadata, `aud` matches Gateway API GUID, and `scp` includes `MCP.Access`.
- CAMCP-24 must independently enforce expected `azp`, tenant, assigned `roles`, delegated-vs-application token type and resource permissions using trustworthy verified claims.
- `allowedClients` is deliberately not set here: AgentCore docs mention a `client_id` claim, while Entra v2 delegated tokens commonly use `azp`. Do not assume they are identical. Test custom-claim constraints if moving that enforcement into the managed JWT authorizer.
- No MCP targets are registered. The service role has no downstream invoke/OAuth rights. **Valid authentication does not mean tool authorization**.
- Only tenant and API client GUIDs are configuration inputs (not secrets); never print bearer tokens.

## Live integration checks — all pending
Use the CAMCP-22 PKCE client and a temporary approved `whoami` target in CAMCP-3 to prove which tokens reach a tool. Check:
1. Token omitted: unauthorized, target not invoked.
2. Valid employee token: accepted for authentication, then tool-level role authorization separately checked.
3. Wrong `aud`, tenant/issuer, expired, forged signature, missing `MCP.Access`: unauthorized; no invocation.
4. Wrong `azp` or missing role: **must be blocked by CAMCP-24**, not asserted here.
5. Entra token is never forwarded as a GitHub token.
6. Verify JWK rotation behavior, sanitized request/error logging and expected 401 vs 403 handling in your MCP client.

## Gateway service role
The gateway role trusts `bedrock-agentcore.amazonaws.com` with `aws:SourceAccount` condition; no target permissions are granted at this stage. Before production, additionally constrain `aws:SourceArn` to the created Gateway ARN as described in AWS guidance; avoid a role/Gateway circular dependency.

## Teardown
Review resource references and use `cdk destroy CAMCP-GatewayAuth-Dev` only after approval. This destroys the target-free Gateway stack, **not Entra registrations** or any stored GitHub credentials. Record stack outputs and redacted evidence before teardown.

## Sources
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-create-api.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-gateway.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-prerequisites-permissions.html
