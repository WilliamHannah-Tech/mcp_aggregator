# CAMCP-31 — Protected Lambda GatewayTarget

## Purpose
Attach exactly one benign Lambda MCP target to the Entra-authenticated AgentCore Gateway **only after** the CAMCP-29 request interceptor and CAMCP-30 live entitlement + emergency-revocation checks are deployed and confirmed. This story does not permit tool execution yet: the CAMCP-29 interceptor still returns DENY for **all** `tools/call`. CAMCP-32 must implement per-tool authorization.

## Student gates
1. **Prerequisites:** Entra CAMCP-20–26 tenant integration is verified; CAMCP-27 target-free gateway verified; CAMCP-28 Lambda deployed and direct-bypass test recorded; CAMCP-29 REQUEST interceptor deployed and fail-closed tested; CAMCP-30 Graph and DynamoDB freshness adapters deployed and revocation test recorded. No claims of success until actual AWS evidence exists.
2. **Infrastructure review:** Rebuild CAMCP-29 Lambda asset, inspect `cdk diff` for `AWS::BedrockAgentCore::GatewayTarget`, exactly two tools, the specific Lambda ARN, and scoped `lambda:InvokeFunction`. Ensure the interceptor configuration is **preserved**, not removed by forgetting context variables.
3. **Operator approval:** `-c attach_demo_target=true -c confirm_target_attachment=CAMCP-31-REVIEWED` only after G01–G02 have passed. These values are configuration safety switches, **not** runtime authentication or proof of earlier tests.
4. **Deployment:** Update existing `CAMCP-GatewayAuth-Dev` stack, **not** a second Gateway. Keep `enable_interceptor=true` and `enable_freshness=true` and all Graph/Entra settings unchanged from the previous stack.
5. **Target verify:** read-only AWS `scripts.camcp31_target_gate --mode verify` checks one READY/ACTIVE CAMCPDemo target, and that it points to `camcp-dev-gateway-demo`. Confirm via `GetGateway` that REQUEST interceptor and JWT authorizer are still installed.
6. **Negative test:** `tools/list` with approved, current delegated identity may discover `CAMCPDemo___whoami` and `CAMCPDemo___gateway_status`. `tools/call` MUST STILL be denied for all users, including MCP_Admin, until CAMCP-32. Check no Lambda execution count increases from denied calls. Expired/revoked/wrong-client JWT fails.
7. **Bypass and evidence:** With an unprivileged IAM role test `lambda:InvokeFunction` direct invocation denied; separately review same-account IAM roles for wildcard invoke. Collect redacted CloudWatch and CloudFormation metadata; no JWT, Entra client secret, Graph token, username, or prompt payload in artifacts.

## Synthesis (replace all placeholders)
```bash
python -m scripts.build_camcp29_asset
cdk synth CAMCP-GatewayAuth-Dev -c target=gateway-auth \
  -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=API_APP_GUID \
  -c enable_interceptor=true -c approved_clients=TEST_CLIENT_GUID \
  -c enable_freshness=true -c graph_secret_arn=GRAPH_SECRET_ARN \
  -c gateway_sp_id=GATEWAY_SP_GUID -c reader_role_id=READER_ROLE_GUID \
  -c developer_role_id=DEVELOPER_ROLE_GUID -c admin_role_id=ADMIN_ROLE_GUID \
  -c attach_demo_target=true -c confirm_target_attachment=CAMCP-31-REVIEWED
```

Run `cdk diff` with identical contexts, review it, then `cdk deploy` with the same contexts and `--require-approval broadening`. Do not place secret **values** in CDK context.

Verify (read-only):
```bash
python -m scripts.camcp31_target_gate --mode verify \
  --account 123456789012 --region us-east-1 --profile camcp-dev \
  --gateway-id GATEWAY_ID --out evidence/camcp31-target.json
```

## IAM and direct bypass
The gateway service role receives identity-based `lambda:InvokeFunction` ONLY on `camcp-dev-gateway-demo`; the target Lambda execution role remains logging-only. Cross-account targets need resource policy grants; this example is same-account. Restrict who can assume the gateway execution role, who can call Lambda directly, and who can alter the target or interceptor. A gateway-service-role-only allow is **not** a blanket deny to other authorized same-account IAM principals. IAM SCP/permission boundaries and negative tests are necessary.

## Failure and rollback
If target attachment fails, leave it disabled. To detach intentionally, redeploy with the same interception/freshness arguments and `attach_demo_target=false`, confirming CDK diff removes only the GatewayTarget and its invoke policy, not the interceptor. The demo Lambda remains a separate stack. Never delete the Gateway as a rollback shortcut.

## Exit criterion
Gateway target visible and discoverable under approved identity; tool execution denied; IAM boundary tested; all redacted evidence collected; reviewer approves moving to CAMCP-32. Source package alone does not fulfill live acceptance.

## Official references
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-gatewaytarget.html
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-bedrockagentcore-gatewaytarget-mcplambdatargetconfiguration.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-prerequisites-permissions.html
