"""CAMCP-28: isolated read-only Lambda, NOT a GatewayTarget.

This resource is intentionally not attached to AgentCore until CAMCP-29/30
policy enforcement is validated. No Lambda resource-based invoke grant exists.
"""
from aws_cdk import Stack, Duration, CfnOutput, RemovalPolicy
from aws_cdk import aws_lambda as lambda_, aws_iam as iam, aws_logs as logs
from constructs import Construct


class GatewayDemoStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        function_name = "camcp-dev-gateway-demo"
        log_group_name = f"/aws/lambda/{function_name}"
        log_group = logs.LogGroup(
            self, "DemoLambdaLogGroup", log_group_name=log_group_name,
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.RETAIN,
        )
        role = iam.Role(
            self, "DemoToolRole",
            assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
            description="CAMCP-28 read-only demo tool: dedicated CloudWatch writing only",
        )
        role.add_to_policy(iam.PolicyStatement(
            effect=iam.Effect.ALLOW,
            actions=["logs:CreateLogStream", "logs:PutLogEvents"],
            resources=[f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:{log_group_name}:*"],
        ))
        function = lambda_.Function(
            self, "DemoToolsLambda", function_name=function_name,
            runtime=lambda_.Runtime.PYTHON_3_12,
            handler="lambdas.gateway_demo.handler.handler",
            code=lambda_.Code.from_asset("."),
            role=role, log_group=log_group,
            memory_size=128, timeout=Duration.seconds(10),
            reserved_concurrent_executions=2,
            description="CAMCP-28 read-only demonstration; NOT attached to MCP Gateway",
        )
        CfnOutput(self, "DemoLambdaArn", value=function.function_arn)
        CfnOutput(self, "DemoLogGroupName", value=log_group_name)
        CfnOutput(self, "GatewayTargetState", value="NOT_ATTACHED_PENDING_CAMCP_29_AND_30")
