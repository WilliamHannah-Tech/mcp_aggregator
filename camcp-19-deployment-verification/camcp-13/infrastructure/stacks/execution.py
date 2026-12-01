"""CAMCP-17: narrowly scoped Lambda smoke test and EventBridge -> SQS pipeline."""
from aws_cdk import (
    CfnOutput, Duration, RemovalPolicy, Stack, Tags,
    aws_cloudwatch as cloudwatch,
    aws_cloudwatch_actions as cloudwatch_actions,
    aws_dynamodb as dynamodb,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_lambda as lamb,
    aws_lambda_event_sources as event_sources,
    aws_logs as logs,
    aws_sns as sns,
    aws_sqs as sqs,
)
from constructs import Construct


class ExecutionStack(Stack):
    """No external ingress, credentials, or unrestricted datastore access."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        bus = events.EventBus(self, "WorkflowBus", event_bus_name="camcp-dev-workflows")
        dead_letters = sqs.Queue(
            self, "WorkflowDlq", queue_name="camcp-dev-workflow-dlq",
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
            retention_period=Duration.days(14),
        )
        queue = sqs.Queue(
            self, "WorkflowQueue", queue_name="camcp-dev-workflow-queue",
            encryption=sqs.QueueEncryption.SQS_MANAGED,
            enforce_ssl=True,
            visibility_timeout=Duration.seconds(120),
            retention_period=Duration.days(4),
            dead_letter_queue=sqs.DeadLetterQueue(
                queue=dead_letters, max_receive_count=3,
            ),
        )
        rule = events.Rule(
            self, "WorkflowAcceptedRule", event_bus=bus,
            event_pattern=events.EventPattern(
                source=["camcp.execution"], detail_type=["WorkflowRequested"]
            ),
        )
        # CDK SqsQueue target attaches queue resource policy for events.amazonaws.com.
        rule.add_target(targets.SqsQueue(queue))

        def service_role(short: str) -> iam.Role:
            role = iam.Role(
                self, f"Role{short.title()}",
                role_name=f"camcp-dev-{short}-executor-lambda",
                assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
                description=f"CAMCP {short} execution role, without broad managed policies",
            )
            group = logs.LogGroup(
                self, f"Log{short.title()}",
                log_group_name=f"/aws/lambda/camcp-dev-{short}-executor",
                retention=logs.RetentionDays.ONE_MONTH,
                removal_policy=RemovalPolicy.RETAIN,
            )
            role.add_to_policy(iam.PolicyStatement(
                sid="WriteOnlyOwnLogs", actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:{group.log_group_name}:log-stream:*"],
            ))
            return role

        # Import existing CAMCP-15 table by exact name. This does not create a
        # resource dependency on that stack; deploy CAMCP-Data-Dev first.
        config = dynamodb.Table.from_table_name(self, "ConfigTable", "camcp-dev-config")
        health_role = service_role("health")
        # A fixed demonstration tenant, fixed key, and read-only GetItem.
        # DynamoDB LeadingKeys prevents access to other tenants even if a
        # caller modifies the request payload.
        health_role.add_to_policy(iam.PolicyStatement(
            sid="ReadOwnDemoTenantConfigOnly",
            actions=["dynamodb:GetItem"], resources=[config.table_arn],
            conditions={"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": ["TENANT#demo"]}},
        ))
        health = lamb.Function(
            self, "HealthFunction", function_name="camcp-dev-health-executor",
            role=health_role, runtime=lamb.Runtime.PYTHON_3_12,
            handler="handler.handler", code=lamb.Code.from_asset("lambdas/health"),
            timeout=Duration.seconds(10), memory_size=128,
            environment={"CONFIG_TABLE": "camcp-dev-config", "TENANT_ID": "demo"},
        )
        worker_role = service_role("workflow")
        queue.grant_consume_messages(worker_role)
        worker = lamb.Function(
            self, "WorkflowFunction", function_name="camcp-dev-workflow-executor",
            role=worker_role, runtime=lamb.Runtime.PYTHON_3_12,
            handler="handler.handler", code=lamb.Code.from_asset("lambdas/workflow"),
            timeout=Duration.seconds(15), memory_size=128,
            environment={"ENVIRONMENT": "dev"},
            # NOTE: reserved_concurrent_executions removed for PoC dev account.
            # The account Lambda concurrency quota is at the floor (10); reserving
            # any amount drops unreserved below the required 10. Restore this once
            # a Lambda concurrency quota increase is granted. Event-source
            # max_concurrency=2 below still bounds fan-out without a reservation.
        )
        worker.add_event_source(event_sources.SqsEventSource(
            queue, batch_size=5, report_batch_item_failures=True,
            max_concurrency=2,
        ))
        # A count of DLQ messages is an operational warning. Real notification
        # wiring belongs to CAMCP-16's SNS topic; import by deterministic ARN.
        alert_topic = sns.Topic.from_topic_arn(
            self, "OpsTopic",
            f"arn:{self.partition}:sns:{self.region}:{self.account}:camcp-dev-ops-alerts",
        )
        dlq_alarm = cloudwatch.Alarm(
            self, "DlqAlarm", alarm_name="camcp-dev-workflow-dlq-nonempty",
            metric=dead_letters.metric_approximate_number_of_messages_visible(
                period=Duration.minutes(5), statistic="Maximum"
            ), threshold=1, evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        dlq_alarm.add_alarm_action(cloudwatch_actions.SnsAction(alert_topic))
        for key, value in {
            "WorkflowBusName": bus.event_bus_name,
            "WorkflowQueueUrl": queue.queue_url,
            "WorkflowDlqUrl": dead_letters.queue_url,
            "HealthFunctionName": health.function_name,
            "WorkflowFunctionName": worker.function_name,
        }.items():
            CfnOutput(self, key, value=value)
        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
