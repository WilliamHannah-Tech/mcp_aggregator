"""CAMCP-23: target-free AgentCore Gateway with Entra inbound CUSTOM_JWT.

Deploy only after Entra app registrations and real token claims are validated.
MCP targets, policy enforcement and role checks are separate later gates.
"""
from aws_cdk import Stack, CfnOutput, Duration, RemovalPolicy, CfnResource
from aws_cdk import aws_lambda as lambda_, aws_logs as logs
from pathlib import Path
from aws_cdk import aws_iam as iam
from aws_cdk import aws_bedrockagentcore as agentcore
from constructs import Construct
from src.identity.gateway_contract import GatewayIdentitySettings


class GatewayAuthStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *,
                 tenant_id: str, api_client_id: str,
                 interceptor_client_ids=None, freshness_settings=None, attach_demo_target=False,
                 enable_tool_policy=False, policy_engine_mode=None,
                 policy_enforce_confirmation="", policy_canary_evidence="", **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        settings = GatewayIdentitySettings(tenant_id, api_client_id)
        if enable_tool_policy and (interceptor_client_ids is None or
                                   freshness_settings is None or not attach_demo_target):
            raise ValueError('CAMCP-32 requires interceptor, freshness and demo target')
        if attach_demo_target and (interceptor_client_ids is None or freshness_settings is None):
            raise ValueError("CAMCP-31 target requires mandatory REQUEST interceptor AND CAMCP-30 freshness")
        if policy_engine_mode is not None:
            from src.agent_ii.cedar_compiler import guard_policy_configuration
            guard_policy_configuration(attach_target=attach_demo_target,
                interceptor=interceptor_client_ids is not None,
                freshness=freshness_settings is not None,
                tool_policy=enable_tool_policy, mode=policy_engine_mode,
                confirmation=policy_enforce_confirmation,
                canary_evidence=policy_canary_evidence)
        role = iam.Role(
            self, "GatewayServiceRole",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={"StringEquals": {"aws:SourceAccount": self.account}},
            ),
            description="CAMCP AgentCore Gateway service role; no MCP targets yet",
        )
        interceptor_configs = None
        if interceptor_client_ids is not None:
            approved = sorted(set(interceptor_client_ids))
            from src.identity.verified_principal import guid
            if not approved:
                raise ValueError("CAMCP-29 needs at least one approved client ID")
            approved = [guid(v) for v in approved]
            asset_dir = Path("dist/camcp29-interceptor")
            if not (asset_dir / "jwt").is_dir() or not (asset_dir / "lambdas/gateway_interceptor/handler.py").exists():
                raise ValueError("Build Lambda assets first: python -m scripts.build_camcp29_asset")
            name = "camcp-dev-identity-interceptor"
            log_name = f"/aws/lambda/{name}"
            log = logs.LogGroup(self, "InterceptorLog", log_group_name=log_name,
                                retention=logs.RetentionDays.ONE_MONTH,
                                removal_policy=RemovalPolicy.RETAIN)
            fn_role = iam.Role(self, "InterceptorLambdaRole",
                               assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
                               description="CAMCP-29: JWKS validation and fail-closed MCP discovery only")
            fn_role.add_to_policy(iam.PolicyStatement(
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:{log_name}:*"]))
            env_vars={"CAMCP_ENTRA_TENANT_ID": settings.tenant_id,
                      "CAMCP_ENTRA_API_APP_ID": settings.api_client_id,
                      "CAMCP_APPROVED_CLIENTS": ",".join(approved)}
            if freshness_settings is not None:
                import json
                from src.identity.verified_principal import guid
                values=freshness_settings
                env_vars.update({
                    'CAMCP_REQUIRE_FRESHNESS':'true',
                    'CAMCP_GRAPH_SECRET_ARN':values['graph_secret_arn'],
                    'CAMCP_GATEWAY_SERVICE_PRINCIPAL_ID':guid(values['gateway_sp_id']),
                    'CAMCP_ROLE_IDS_JSON':json.dumps({
                        'MCP_Reader':guid(values['reader_role_id']),
                        'MCP_Developer':guid(values['developer_role_id']),
                        'MCP_Admin':guid(values['admin_role_id'])}),
                    'CAMCP_REVOCATION_TABLE':'camcp-dev-revocations',
                    'CAMCP_ENABLE_TOOL_POLICY':'true' if enable_tool_policy else 'false',
                })
                fn_role.add_to_policy(iam.PolicyStatement(
                    actions=['dynamodb:GetItem'],
                    resources=[f'arn:{self.partition}:dynamodb:{self.region}:{self.account}:table/camcp-dev-revocations'],
                    conditions={'StringEquals': {
                        'dynamodb:LeadingKeys': 'TENANT#'+settings.tenant_id}}))
                fn_role.add_to_policy(iam.PolicyStatement(
                    actions=['secretsmanager:GetSecretValue'],
                    resources=[values['graph_secret_arn']]))
            fn = lambda_.Function(self, "IdentityInterceptorLambda",
                                  function_name=name,
                                  runtime=lambda_.Runtime.PYTHON_3_12,
                                  handler="lambdas.gateway_interceptor.handler.handler",
                                  code=lambda_.Code.from_asset(str(asset_dir)),
                                  role=fn_role, log_group=log,
                                  environment=env_vars,
                                  memory_size=256, timeout=Duration.seconds(10),
                                  reserved_concurrent_executions=5)
            role.add_to_policy(iam.PolicyStatement(
                actions=["lambda:InvokeFunction"], resources=[fn.function_arn]))
            interceptor_configs = [agentcore.CfnGateway.GatewayInterceptorConfigurationProperty(
                interception_points=["REQUEST"],
                interceptor=agentcore.CfnGateway.InterceptorConfigurationProperty(
                    lambda_=agentcore.CfnGateway.LambdaInterceptorConfigurationProperty(arn=fn.function_arn)),
                input_configuration=agentcore.CfnGateway.InterceptorInputConfigurationProperty(
                    pass_request_headers=True),
            )]
            if enable_tool_policy:
                # Metric filters consume sanitized, constant-schema log records.
                logs.MetricFilter(self, 'ToolPolicyDeniedMetric',
                    log_group=log,
                    metric_namespace='CAMCP/Authorization',
                    metric_name='DemoToolDenied',
                    filter_pattern=logs.FilterPattern.literal(
                        '{ $.event = "tool_policy_decision" && $.effect = "DENY" }'),
                    metric_value='1')
            CfnOutput(self, "InterceptorLambdaArn", value=fn.function_arn)
            CfnOutput(self, "InterceptorPosture", value=(
                "CAMCP32_EXACT_TWO_READ_ONLY_TOOLS" if enable_tool_policy else
                "DISCOVERY_ONLY_WITH_LIVE_ENTITLEMENTS" if freshness_settings else
                "DISCOVERY_ONLY_DENY_TOOLS_CALL"))
        # Policy engine is optional and disabled by default. LOG_ONLY is observation,
        # not enforcement; the interceptor continues to enforce live entitlement.
        policy_engine_config = None
        policy_engine = None
        if policy_engine_mode is not None:
            policy_engine = CfnResource(self, 'AgentIIPolicyEngine',
                type='AWS::BedrockAgentCore::PolicyEngine',
                properties={'Name':'CAMCPAgentIIPolicyDev',
                    'Description':'CAMCP-41 managed Cedar defense-in-depth for read-only demo actions'})
            policy_arn = policy_engine.get_att('PolicyEngineArn')
            policy_engine_config = agentcore.CfnGateway.GatewayPolicyEngineConfigurationProperty(
                arn=policy_arn.to_string(), mode=policy_engine_mode)
            engine_arn = policy_arn.to_string()
            role.add_to_policy(iam.PolicyStatement(
                actions=['bedrock-agentcore:GetPolicyEngine'],resources=[engine_arn]))
            CfnOutput(self, 'AgentIIPolicyEngineArn', value=engine_arn)
            CfnOutput(self, 'AgentIIPolicyMode', value=policy_engine_mode)
        # No outbound tool permissions. IAM grant above is scoped to interceptor only.
        gateway = agentcore.CfnGateway(
            self, "EntraGateway",
            name="camcp-dev-entra-gateway",
            description="CAMCP dev gateway: Entra authentication boundary, no targets",
            role_arn=role.role_arn,
            protocol_type="MCP",
            interceptor_configurations=interceptor_configs,
            policy_engine_configuration=policy_engine_config,
            authorizer_type="CUSTOM_JWT",
            authorizer_configuration=agentcore.CfnGateway.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=agentcore.CfnGateway.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=settings.discovery_url,
                    allowed_audience=[settings.api_client_id],
                    allowed_scopes=[settings.scope],
                )
            ),
        )
        if policy_engine is not None:
            from src.agent_ii.cedar_compiler import compile_demo_readonly, cfn_policy_properties
            gateway_arn = (f'arn:{self.partition}:bedrock-agentcore:{self.region}:'
                           f'{self.account}:gateway/{gateway.attr_gateway_identifier}')
            role.add_to_policy(iam.PolicyStatement(
                actions=['bedrock-agentcore:AuthorizeAction',
                         'bedrock-agentcore:PartiallyAuthorizeActions'],
                resources=[engine_arn, gateway_arn]))
            policy_plan = compile_demo_readonly(gateway_arn, allow_cdk_token=True)
            cedar_policy = CfnResource(self, 'AgentIIDemoCedarPolicy',
                type='AWS::BedrockAgentCore::Policy',
                properties=cfn_policy_properties(
                    policy_engine.get_att('PolicyEngineId').to_string(),
                    policy_plan.statement))
            cedar_policy.add_dependency(policy_engine)
            CfnOutput(self, 'AgentIIPolicyDefinitionSha256', value=policy_plan.sha256)
        CfnOutput(self, "GatewayIdentifier", value=gateway.attr_gateway_identifier)
        CfnOutput(self, "GatewayUrl", value=gateway.attr_gateway_url)
        CfnOutput(self, "GatewayServiceRoleArn", value=role.role_arn)
        CfnOutput(self, "ExpectedAudience", value=settings.api_client_id)
        CfnOutput(self, "ExpectedDiscoveryUrl", value=settings.discovery_url)
        if attach_demo_target:
            # Attachment is deliberately gated. CAMCP-29/30 still deny ALL
            # tools/call methods, including these two benign tools.
            from src.gateway.target_contract import demo_gateway_target_properties
            target_fn_arn = (f"arn:{self.partition}:lambda:{self.region}:"
                             f"{self.account}:function:camcp-dev-gateway-demo")
            invoke_policy = iam.Policy(
                self, "GatewayDemoInvokeOnly",
                roles=[role],
                statements=[iam.PolicyStatement(
                    actions=["lambda:InvokeFunction"], resources=[target_fn_arn])],
            )
            target_props = demo_gateway_target_properties(
                gateway.attr_gateway_identifier, target_fn_arn)
            target = CfnResource(
                self, "DemoGatewayTarget",
                type="AWS::BedrockAgentCore::GatewayTarget",
                properties=target_props,
            )
            target.add_dependency(invoke_policy.node.default_child)
            CfnOutput(self, "DemoGatewayTargetReference", value=target.ref)
            CfnOutput(self, "DemoExecutionState", value=(
                "ALLOW_EXACT_READ_ONLY_TOOLS_WITH_LIVE_POLICY" if enable_tool_policy
                else "DISCOVERABLE_BUT_TOOLS_CALL_DENIED"))
