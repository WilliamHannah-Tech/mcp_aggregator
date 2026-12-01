# CAMCP-28 — Read-only AgentCore Lambda Demo Tools

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-28  
**Status:** source implementation and offline tests complete; AWS acceptance pending.  
**Dependency:** CAMCP-27 authenticated Gateway remains **target-free**; CAMCP-29/30 interceptor not deployed.

## What students are building

One AWS Lambda function, `camcp-dev-gateway-demo`, that implements exactly two demonstration tool names:

| Tool | Parameters | Safe return | Explicit limitation |
| --- | --- | --- | --- |
| `whoami` | Empty object | `identity_status=not_forwarded` | No user identity until trusted interceptor/principal propagation is integrated |
| `gateway_status` | Empty object | Constant `status=healthy` and `environment=dev` | Describes handler health, **not** Gateway or dependency health |

**AWS AgentCore Lambda target protocol detail:** Tool arguments are the Lambda `event` object. The qualified tool name is available from `context.client_context.custom['bedrockAgentCoreToolName']`, generally `targetName___toolName`, along with Gateway/target/request identifiers. Do **not** route by `event.toolName` or accept a user-supplied `identity`, `roles`, or `Authorization` claim. The code checks the message version, qualified tool name and target metadata; both tools reject any nonempty event arguments. The production handler is `lambdas.gateway_demo.handler.handler` -> `src.gateway.runtime_tools.handle_gateway_invocation`. Older `src.gateway.demo_tools.handle` remains only as offline simulation compatibility; it is **not** the deployed entrypoint.

## Security model / IAM

The CDK stack `CAMCP-GatewayDemo-Dev` explicitly deploys **no** `AWS::BedrockAgentCore::GatewayTarget` and **no** Lambda invocation resource policy, and does not call `grant_invoke`. Its dedicated execution role only allows CloudWatch log stream creation and log delivery scoped to the named log group. No read/write access is granted to DynamoDB, Secrets Manager, KMS, GitHub, IAM or model APIs. The function has a 10-second timeout, 128 MB memory, 2 reserved concurrency, and a 30-day pre-created CloudWatch log group with RETAIN.

**Important nuance:** No Lambda resource policy does NOT stop a same-account AWS IAM principal with `lambda:InvokeFunction` under its own identity policy. For live acceptance, explicitly test using an unprivileged student/test principal that direct invocation is denied. Use IAM/SCP conditions or explicit denies as appropriate. Later CAMCP-31 must grant only the approved Gateway's role exact function permission (and prevent direct bypass).

The handler emits only `event_type`, selected tool, an allowlisted platform request ID, and outcome. It intentionally does not log or echo propagated headers, JWTs, tool arguments, personal identifiers or a full context object. Never enable the Gateway header-propagation feature for this demo.

## Gate 01 — inspect package and run tests (no AWS)

```bash
python -m unittest discover -s tests -v
python -m compileall -q src lambdas infrastructure scripts tests
python -m scripts.camcp28_tools_gate --mode offline \
  --out evidence/camcp28-offline.json
```

The report is marked `OFFLINE_SIMULATED` and `aws_deployed=false`. Unit tests use synthetic Gateway Lambda contexts. These are functional tests, **not** AWS permission or Gateway authentication evidence.

## Gate 02 — inspect CDK and Lambda permissions

Install dependencies per `requirements-dev.txt` and ensure `cdk` CLI is installed. In an **approved sandbox account**, replace `123456789012` with the correct account:

```bash
cdk synth CAMCP-GatewayDemo-Dev -c target=gateway-demo \
  -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-GatewayDemo-Dev -c target=gateway-demo \
  -c account=123456789012 -c region=us-east-1
```

Review synthesized resources: one Lambda; one IAM execution role with logs-only action, log group; no GatewayTarget; no Lambda permission grants, public URLs, API Gateway, outbound secrets, or overly broad permissions. Reject if extra or unexpected resources appear.

## Gate 03 — controlled Lambda-only deployment

```bash
aws sts get-caller-identity --profile camcp-dev
cdk deploy CAMCP-GatewayDemo-Dev -c target=gateway-demo \
  -c account=123456789012 -c region=us-east-1 \
  --require-approval broadening
```

This step deploys only a *not-yet-attached* function; it does **not** turn on MCP tool invocation. Keep the gateway target list empty.

## Gate 04 — read-only AWS verification

```bash
python -m scripts.camcp28_tools_gate --mode verify \
  --account 123456789012 --region us-east-1 \
  --profile camcp-dev --out evidence/camcp28-aws.json
```

The verifier does `sts:GetCallerIdentity`, `lambda:GetFunction`, `lambda:GetPolicy`. It refuses a mismatched account, unexpected runtime/handler/VPC/env vars, or any Lambda resource-based invoke policy. It **does not** inspect all identity-based IAM policies and **does not** prove no target attachment or restricted direct invocation. Those tests are separate gates.

## Gate 05 — negative access controls (manual operator tests)

1. With **unprivileged** student IAM principal, attempt `aws lambda invoke --function-name camcp-dev-gateway-demo ...` and expect `AccessDeniedException`. Do not paste the invocation into an account with admin credentials and mistake its success for a vulnerability; administrators can often invoke directly by design.
2. With authorized **operator** test credentials only, invoke an empty request; because direct Lambda invocation does not provide genuine AgentCore metadata, expect a fail-closed handler error. This demonstrates context verification, not user authorization.
3. Inspect IAM execution role for prohibited actions. Run IAM Access Analyzer or simulator as supporting evidence, followed by live negative IAM tests.
4. Confirm CloudWatch log group retention is 30 days; inspect sanitized log records; prohibit raw request/header/token logging.
5. Run CAMCP-27 Gateway verification and confirm `target_count=0` after deploying demo Lambda. No ability to discover these tools through MCP yet.

### Synthetic runtime behavior

The offline test helper generates `context.client_context.custom` with `bedrockAgentCoreMessageVersion`, `bedrockAgentCoreGatewayId`, `bedrockAgentCoreTargetId`, `bedrockAgentCoreAwsRequestId`, and qualified `bedrockAgentCoreToolName`. This allows a student to exercise the handler without granting a privileged invoke path.

## Gate 06 — student architecture defense

Students must explain the difference between: Gateway CUSTOM_JWT authentication, CAMCP-24/25 entitlement enforcement, Lambda execution-role IAM, Gateway service-role invocation IAM, Lambda resource-based invocation policy, and per-tool Agent II authorization. Why is `whoami` unable to identify a user yet? Why is `gateway_status=healthy` *not* a dependency health check? Why can a privileged same-account user potentially invoke Lambda even without a resource policy? Why does accepting `event.toolName` enable routing confusion?

## Gate 07 — safe handoff to CAMCP-29/30/31

**Do not attach a target.** Next: mandatory request interceptor, verified signed user/client context, current Entra assignments and emergency revocation, method/tool authorization and live bypass checks. Only CAMCP-31 may attach the tools after all these gates pass. Protect against inadvertent direct Lambda invocation and never treat context metadata as user authorization by itself.

## Troubleshooting

- `Missing Gateway invocation context`: normal for direct lambda invokes; do not make context optional.
- `Unknown Gateway tool`: check exact target/tool qualifier `___`, context platform version, and schema naming.
- `Lambda logs not arriving`: inspect log-group ARN and role log-delivery actions; do not give broad `AWSLambdaBasicExecutionRole` automatically.
- `CDK synth unavailable`: install `aws-cdk-lib`, constructs, and AWS CDK CLI; local Python compilation alone does not verify CloudFormation synthesis.
- `Lambda Function resource policy exists`: review before approving; it may be a granted invoke principal that bypasses interceptor authorization.

## Primary references

- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-add-target-lambda.html
- https://docs.aws.amazon.com/cdk/api/v2/docs/aws-cdk-lib.aws_lambda.Function.html
- https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
