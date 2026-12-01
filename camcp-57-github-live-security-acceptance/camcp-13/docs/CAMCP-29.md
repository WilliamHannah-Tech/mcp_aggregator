# CAMCP-29 — Mandatory Entra request interceptor

## Objective and limits
Deploy a REQUEST interceptor on the **existing target-free** `CAMCP-GatewayAuth-Dev` AWS AgentCore MCP Gateway. Verify the already authenticated Entra bearer JWT a second time in the trusted interceptor, enforcing `tid`, cryptographic signature, `aud`, `iss`, token timing, delegated `MCP.Access`, allowed client `azp`, and an assigned CAMCP role using the CAMCP-24 verifier.

**CRITICAL:** This stage ALLOWS only `initialize`, `notifications/initialized`, `ping`, and `tools/list` after successful identity validation; it denies all `tools/call` regardless of identity. This is **not CAMCP-30 current entitlement verification**, and not CAMCP-32 per-tool policy. Never expose targets yet. MCP request interceptors only cover Gateway traffic; direct Lambda/SQS bypass requires independent IAM and authorization controls.

## Files
- `src/gateway/identity_interceptor.py`: pure fail-closed request decision engine
- `lambdas/gateway_interceptor/handler.py`: constant-metadata logging, JWKS verifier construction
- `scripts/build_camcp29_asset.py`: build PyJWT and cryptography Linux CPython 3.12 asset
- `infrastructure/stacks/gateway_auth.py`: **opt-in** REQUEST interceptor on existing Gateway stack, IAM role scoped to this Lambda; `passRequestHeaders=true`
- `tests/test_camcp29_interceptor.py`: offline positive and negative checks

## Gate 01 — Prerequisites
1. Complete CAMCP-20/21/22 Entra registration and test-client role assignment; validate token fields.
2. Deploy and verify CAMCP-27 target-free Gateway. Confirm `ListGatewayTargets` returns ZERO.
3. Use a development AWS account, an approved AWS Region, and a reviewed GitHub OIDC deployment principal.
4. Operator must approve passing HTTP authorization header to interceptor; request interceptor may see confidential credentials. Never log event, headers, bearer, raw JWT or user claims.

## Gate 02 — Build and test
From the extracted `camcp-13` directory:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m scripts.build_camcp29_asset
```

The asset builder needs Python pip/package registry access; it pins Linux x86_64 CPython 3.12 wheels. Verify packaged `.so` architecture and cryptography dependencies before production. Keep `dist/` out of git.

## Gate 03 — Deploy the **existing** stack
Replace example IDs. Use `cdk diff` first. These commands create/update the interceptor but never any MCP target:

```bash
cdk diff CAMCP-GatewayAuth-Dev \
  -c target=gateway-auth -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=API_APP_GUID \
  -c enable_interceptor=true -c approved_clients=TEST_CLIENT_GUID

cdk deploy CAMCP-GatewayAuth-Dev \
  -c target=gateway-auth -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=API_APP_GUID \
  -c enable_interceptor=true -c approved_clients=TEST_CLIENT_GUID \
  --require-approval broadening
```

**Warning:** the previous CAMCP-23 `gateway-auth` stack had no interceptor. Do not later redeploy this stack without `-c enable_interceptor=true` because doing so would remove this interceptor. Use a gated CI deployment pipeline with synth checks to ensure it remains present. Fail closed, do not roll back by disabling the interceptor.

## Gate 04 — Live checks (NOT executed in offline package)
Use an authenticated operator to read `GetGateway`/`ListGatewayTargets`; check exactly one REQUEST interceptor, `passRequestHeaders=true`, correct interceptor Lambda ARN, Gateway READY, no target.

For MCP requests against the actual Gateway:
- Missing/invalid bearer rejected by AgentCore JWT authorizer.
- Valid Entra JWT with approved `azp`, `MCP.Access`, and role permits discovery and initialization (no tools exposed).
- Entra JWT with unapproved `azp` denied even if otherwise valid.
- Valid token lacking a CAMCP role denied.
- App-only token denied.
- Forged signature, wrong issuer/audience/tenant, expired token denied.
- Valid token invoking `tools/call` denied while stage 29 is active.
- JWKS unavailable/interceptor timeout must fail closed; verify upstream Gateway behavior.
- Confirm CloudWatch contains only constant component/event/result metadata. Check monitoring and alarm routing.

**Response-code note:** invalid-JWT rejection by Gateway is generally 401; interceptor short-circuit response is 403. Validate AWS status mapping live and do not assume it is identical across methods/SDK versions.

## Gate 05 — Student architecture defense
Explain why JWT validation happens twice; why Entra `azp` is not the same as AgentCore `client_id`; why an app role isn't sufficient for per-repository GitHub authorization; why passing all request headers to an interceptor is a sensitive security change; why no downstream bearer token propagation occurs; why `tools/call` must remain denied pending live entitlement enforcement.

## Gate 06 — Acceptance evidence
Record only Gateway identifier, interceptor ARN, `passRequestHeaders`, target count, nonsecret role configuration, test-case ID, observed status, CloudWatch log group and reviewer signoff. No bearer tokens, JWTs, Graph replies, email addresses or user IDs in evidence.

## Gate 07 — Handoff to CAMCP-30
Integrate CAMCP-25 current entitlement intersection and emergency-revocation checks into the same mandatory REQUEST interceptor. Enforce this before any target attachment. CAMCP-31 attaches protected Lambda target only after 29/30 end-to-end checks; CAMCP-32 extends tool/method authorization and Cedar integration.

## Sources
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-configuration.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-permissions.html
- https://docs.aws.amazon.com/cdk/api/v2/python/aws_cdk.aws_bedrockagentcore/CfnGatewayProps.html
