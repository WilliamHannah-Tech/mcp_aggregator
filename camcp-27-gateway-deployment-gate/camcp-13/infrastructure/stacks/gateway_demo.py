"""CAMCP-3 tool preparation only: NO GatewayTarget is created.
A future guarded deployment will attach targets only after live request-policy gates.
"""
from aws_cdk import Stack, Duration, CfnOutput
from aws_cdk import aws_lambda as lambda_, aws_iam as iam
from constructs import Construct

class GatewayDemoStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        role = iam.Role(self, 'DemoToolRole',
            assumed_by=iam.ServicePrincipal('lambda.amazonaws.com'),
            description='CAMCP-3 demo: CloudWatch logging only; no DynamoDB/Secrets/GitHub rights')
        role.add_to_policy(iam.PolicyStatement(
            actions=['logs:CreateLogGroup','logs:CreateLogStream','logs:PutLogEvents'],
            resources=[f'arn:aws:logs:{self.region}:{self.account}:log-group:/aws/lambda/camcp-dev-gateway-demo:*']))
        function = lambda_.Function(self, 'DemoToolsLambda',
            function_name='camcp-dev-gateway-demo', runtime=lambda_.Runtime.PYTHON_3_12,
            handler='lambdas.gateway_demo.handler.handler',
            code=lambda_.Code.from_asset('.'), role=role, memory_size=128,
            timeout=Duration.seconds(10), description='Not attached to an MCP gateway')
        CfnOutput(self,'DemoLambdaArn',value=function.function_arn)
        CfnOutput(self,'TargetActivation',value='BLOCKED: attach only after CAMCP-24/25 enforcement verified')
