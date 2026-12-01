# CAMCP-3 — AgentCore MCP Gateway, teaching epic

**Status: source scaffolding only; not integrated or deployed.**

## Purpose and prerequisites
- CAMCP-23 establishes inbound Entra CUSTOM_JWT with a target-free gateway.
- CAMCP-24 verifies `azp`, scopes and roles with authenticated JWT material.
- CAMCP-25 checks the shared emergency revoke marker and current role assignments.
- CAMCP-26 provides offline synthetic test coverage, NOT AWS evidence.
- CAMCP-3 must make these a **real pre-tool enforcement chain**, before gateway targets are attached.

## Staged gates

| Gate | Expected evidence | Security rule |
| --- | --- | --- |
| 01 | Target-free Gateway deployed, version/URL recorded | Require CUSTOM_JWT, tenant, audience and scope |
| 02 | Demo Lambda-only stack synthesized/deployed | No gateway target; direct InvokeFunction restricted to admins/tester |
| 03 | Trusted request interceptor implemented and deployed | `passRequestHeaders` only if required, NEVER log raw Authorization header; re-verify JWT |
| 04 | Graph entitlement + strongly consistent shared revocation adapter wired | No cached positive authorization on emergency revoke; fail closed |
| 05 | Tool-level and method-level authorization tested | tools/list filtered or denied, tools/call explicitly allowed only |
| 06 | Attach whoami/gateway_status Lambda GatewayTarget via CDK | Gateway service role Lambda InvokeFunction restricted |
| 07 | Live positive Entra PKCE and negative wrong-tenant/aud/azp/role tests | No target invocation on denied requests |
| 08 | Direct Lambda, forged identity context, SQS replay tests | All bypass paths blocked |
| 09 | CW/S3 sanitized audit with correlation identifiers | No bearer tokens, passwords, prompt content in logs |

## Initial artifacts supplied
- `infrastructure/stacks/gateway_demo.py`: optional `CAMCP-GatewayDemo-Dev` Lambda stack; **does not attach a target**.
- `src/gateway/demo_tools.py`: two non-sensitive tools; `whoami` deliberately does **not** trust a caller-submitted identity.
- `config/gateway/demo-tool-schema.json`: input schemas for later target.
- `src/gateway/request_policy.py`: intentionally deny-only interception contract, not a deployed authorization system.
- `tests/test_camcp3_gateway.py`: local safe behavior and fail-closed tests.

## Operators
Use a dedicated dev account, tested Entra tenant, fixed account and region. No setup should involve checking secrets into Git.

```
python -m unittest discover -s tests -v
cdk synth CAMCP-GatewayDemo-Dev -c target=gateway-demo -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-GatewayDemo-Dev -c target=gateway-demo -c account=123456789012 -c region=us-east-1
```

Deployment, even of the demo Lambda, requires security review. The Gateway target attachment is intentionally blocked until Gate 03/04 are tested live. See AWS official docs for REQUEST interceptor event shapes, optional `passRequestHeaders` and `transformedGatewayResponse`.

## Explicitly not present
- No deployed request interceptor or Microsoft Graph live entitlement adapter.
- No GatewayTarget, no AWS Gateway invocation, no ability to claim whoami verified identity.
- No GitHub API/remote MCP connection or GitHub credentials.
- No Cedar policy or production permission enforcement.

## Interview demonstration
Student should be able to explain OAuth scopes versus app roles, JWT audience/issuer, Gateway IAM role versus Lambda execution IAM role, request interception, idempotency and failure modes, and live negative security results. The complete lab must demonstrate real AWS evidence before being called production capable.

References:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-api-target-config.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html
