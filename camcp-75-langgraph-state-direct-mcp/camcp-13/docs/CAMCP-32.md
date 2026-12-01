# CAMCP-32 — Per-tool authorization and auditable denials

## Teaching objective
Students must be able to distinguish authentication (CAMCP-23), verified identity/client authorization (CAMCP-24/29), fresh entitlement and emergency deny (CAMCP-25/30), and a **per-tool** decision (CAMCP-32). This lab only authorizes two **read-only** demo tools; GitHub, write operations, and unknown tools are always denied. This is an illustrative policy engine, NOT a replacement for the later Agent II/Cedar per-tool authorization (CAMCP-4/7).

### Design and trust boundary
1. AgentCore validates incoming Entra access JWT using CUSTOM_JWT.
2. Interceptor re-verifies raw signed JWT and checks issuer, audience, client `azp`, scope and user roles. Raw Authorization header is used in memory only.
3. Every request reads strongly consistent DynamoDB emergency-deny marker. Every tool call refreshes current role assignments through Graph, ignoring the short discovery cache.
4. Effective role = signed JWT roles INTERSECTION current assigned roles. If no effective role, DENY.
5. For `tools/call`, require exact `params` keys `name`, `arguments`, name in `{CAMCPDemo___whoami, CAMCPDemo___gateway_status}`, and `arguments == {}`. No extra tool names, arguments, policy objects or user-provided identity. All unknown MCP methods denied. Every failure returns a generic, fixed JSON-RPC 403, not details.
6. If authorized, forward only the sanitized JSON-RPC body to Gateway; do not copy Authorization or security headers downstream. The AWS execution role must remain narrowly restricted to the demo Lambda.
7. Log constant fields plus validated platform-generated AWS request ID only: `{component,event,policy_id,effect,aws_request_id}`. Do NOT log JWT, request contents, identities, tool arguments, Graph responses, secret names or repository metadata. CAMCP/Authorization metric filter counts `DENY`; separate alarms/notification wiring should be validated before production.

### Role to tool matrix
| Role (current AND JWT) | `CAMCPDemo___whoami` | `CAMCPDemo___gateway_status` | Unknown / GitHub / write tools |
|---|---|---|---|
| MCP_Reader | ALLOW | ALLOW | DENY |
| MCP_Developer | ALLOW | ALLOW | DENY |
| MCP_Admin | ALLOW | ALLOW | DENY |
| No current role / revoked / unapproved client | DENY | DENY | DENY |

Admin is not a wildcard, and these two tools return only non-sensitive demo output. Per-repository policy and write permissions are later projects.

## Gate 01 — Offline dependencies
From the extracted `camcp-13` directory:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m scripts.camcp32_acceptance --out evidence/camcp32-offline.json
```

The evidence file explicitly says `OFFLINE_SIMULATED`; it is **not** AWS deployment evidence.

## Gate 02 — Verify prerequisites
Before enabling tool execution, obtain approved signed-off **live** evidence for CAMCP-27 through CAMCP-31 (Entra valid token, wrong token denies, Graph role updates, emergency revocation, interceptor failure, direct Lambda invocation restrictions, exact single target). Validate that CDK has an authenticated AWS profile and approved account. Review graph app-only permissions (Directory.Read.All may be too broad); require a security waiver or narrower entitlement service.

## Gate 03 — Build asset and synthesize
The Lambda asset must be built for Linux Python 3.12. This command installs dependencies and may require the package index:

```bash
python -m scripts.build_camcp29_asset
cdk synth CAMCP-GatewayAuth-Dev \
  -c target=gateway-auth -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=API_GUID \
  -c enable_interceptor=true -c approved_clients=TEST_CLIENT_GUID \
  -c enable_freshness=true -c graph_secret_arn=GRAPH_SECRET_ARN \
  -c gateway_sp_id=GATEWAY_SP_GUID \
  -c reader_role_id=READER_ROLE_GUID -c developer_role_id=DEVELOPER_ROLE_GUID \
  -c admin_role_id=ADMIN_ROLE_GUID \
  -c attach_demo_target=true -c confirm_target_attachment=CAMCP-31-REVIEWED \
  -c enable_tool_policy=true -c confirm_tool_policy=CAMCP-32-REVIEWED
```

Use the **same contexts** for `cdk diff` and `cdk deploy`. Review the interceptor input configuration `passRequestHeaders=true`, Lambda asset hash, env `CAMCP_ENABLE_TOOL_POLICY=true`, exact IAM/target ARNs, CloudWatch metric filter, and retained security resources. Make sure missing flags cannot silently remove interceptor or its policy from a subsequent deploy. Do NOT deploy until security-review signoff.

## Gate 04 — Live positive MCP validation
Using a real CAMCP-22 PKCE token issued for the CAMCP Gateway API, invoke `tools/list` and verify two prefixed tool names, then call each tool with empty arguments; expect only `identity_status=not_forwarded` and handler-local health data. Client tokens may be handled in process for transport but **must not** be pasted into tickets, screenshots or logs.

## Gate 05 — Live negative tests (mandatory)
- Missing token, forged signature, bad audience, wrong tenant, expired token, missing delegated scope, unapproved client `azp`, missing application role, app-only token.
- Invalid tool name, incorrect `CAMCPDemo__whoami` (two underscores), unknown GitHub/write operation, extra arguments, malformed `params`, wrong JSON-RPC method.
- Remove user's current Entra assignment and confirm rejection after Microsoft Graph reflects it; the 30-second local cache **does not bound Graph propagation**. Tool calls force fresh Graph reads.
- Set `revoked=true` using separately authorized admin and confirm existing still-valid token is blocked; prove Graph or DynamoDB outages deny.
- Prove an unauthorized principal cannot invoke `camcp-dev-gateway-demo` or interceptor Lambda directly. Same-account broad Lambda policies and elevated administrators must be reviewed; lack of a Lambda resource policy is insufficient isolation.
- Attempt to replay SQS/EventBridge events with client-asserted principal; reject until the async worker performs independent trusted authorization. The CAMCP-17 worker **does not** provide that yet.

## Gate 06 — CloudWatch evidence
Review `CAMCP/Authorization:DemoToolDenied` and interceptor sanitized log records. Correlate with platform-generated Lambda request IDs (not caller-supplied IDs); logs must contain no bearer tokens, identities, Graph payloads, or MCP arguments. Test an alarm separately; the new metric filter does not itself notify anyone.

## Gate 07 — Rollback, failure and operator defense
Rollback **only** to the previous discovery-only configuration with `enable_interceptor=true` and `enable_freshness=true`, and `enable_tool_policy=false`; do not silently remove the interceptor or allow tool calls without checks. If unsure, detach the GatewayTarget and use the CAMCP-27 target-free posture. Retained DynamoDB and log resources require deliberate cleanup, not automatic deletion.

Students must explain: Why does an Admin role not imply unrestricted GitHub access? Why must Graph roles be intersected with JWT roles? What is the difference between an emergency deny and Graph propagation? Can privileged AWS identities bypass Gateway interception? How do you detect policy denials without logging secrets? Why is the next Agent II/Cedar policy stage still required?

## Status and CAMCP-33 handoff
The local test harness is NOT a live validation. Cloud deployment, AWS IAM negative tests, first successful Gateway `tools/call`, CloudWatch metric evidence and independent security approval remain pending. Prepare evidence with account, region, tool name, status and generated AWS request ID only (no tokens). CAMCP-33 must prove all live positive/negative cases before this story is marked complete.

References:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-tool-naming.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
