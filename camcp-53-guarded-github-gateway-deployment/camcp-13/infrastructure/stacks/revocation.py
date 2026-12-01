"""CAMCP-30 emergency denial registry. Never TTL-expire revocation entries."""
from aws_cdk import CfnOutput, Stack, RemovalPolicy
from aws_cdk import aws_dynamodb as dynamodb
from constructs import Construct

class RevocationStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        table=dynamodb.Table(self,'EmergencyRevocations',
             table_name='camcp-dev-revocations',
             partition_key=dynamodb.Attribute(name='pk',type=dynamodb.AttributeType.STRING),
             sort_key=dynamodb.Attribute(name='sk',type=dynamodb.AttributeType.STRING),
             billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
             encryption=dynamodb.TableEncryption.AWS_MANAGED,
             point_in_time_recovery=True,
             removal_policy=RemovalPolicy.RETAIN)
        CfnOutput(self,'RevocationTableName',value=table.table_name)
        CfnOutput(self,'RevocationTableArn',value=table.table_arn)
