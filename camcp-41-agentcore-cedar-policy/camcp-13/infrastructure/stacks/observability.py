"""CAMCP-16: CloudTrail, bounded log retention, alarms and budget guardrails."""
from aws_cdk import (
    CfnOutput, Duration, RemovalPolicy, Stack, Tags,
    aws_budgets as budgets,
    aws_cloudtrail as cloudtrail,
    aws_cloudwatch as cloudwatch,
    aws_cloudwatch_actions as cw_actions,
    aws_logs as logs,
    aws_s3 as s3,
    aws_sns as sns,
    aws_sns_subscriptions as subscriptions,
)
from constructs import Construct


class ObservabilityStack(Stack):
    """Monitoring resources. CloudTrail observes AWS activity, not MCP authorizations."""

    def __init__(self, scope: Construct, construct_id: str,
                 *, budget_email: str | None = None,
                 alert_email: str | None = None,
                 monthly_budget_usd: float = 50.0, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if monthly_budget_usd <= 0:
            raise ValueError("Monthly budget must be positive")

        alerts = sns.Topic(self, "OpsAlerts", topic_name="camcp-dev-ops-alerts",
                           enforce_ssl=True)
        if alert_email:
            alerts.add_subscription(subscriptions.EmailSubscription(alert_email))

        # Service-created logs (CAMCP-14) have separate retention; these groups
        # cover future policy, router and connector events. No sensitive bodies.
        events = logs.LogGroup(
            self, "AgentEvents", log_group_name="/camcp/dev/agent-events",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.RETAIN,
        )
        audit = logs.LogGroup(
            self, "AuditDecisions", log_group_name="/camcp/dev/audit-decisions",
            retention=logs.RetentionDays.THREE_MONTHS,
            removal_policy=RemovalPolicy.RETAIN,
        )

        # Count application-level denials; requires JSON events matching our
        # explicit contract. Alarm on a sustained threshold, not each deny.
        denied = logs.MetricFilter(
            self, "PolicyDenials", log_group=audit,
            filter_pattern=logs.FilterPattern.literal(
                '{ $.event_type = "POLICY_DECISION" && $.decision = "DENY" }'),
            metric_namespace="CAMCP/Authorization", metric_name="PolicyDenials",
            metric_value="1", default_value=0,
        )
        indeterminate = logs.MetricFilter(
            self, "PolicyIndeterminate", log_group=audit,
            filter_pattern=logs.FilterPattern.literal(
                '{ $.event_type = "POLICY_DECISION" && $.decision = "INDETERMINATE" }'),
            metric_namespace="CAMCP/Authorization", metric_name="PolicyIndeterminate",
            metric_value="1", default_value=0,
        )
        # A fail-closed policy error is high signal; one in 5 minutes pages.
        indeterminate_alarm = cloudwatch.Alarm(
            self, "IndeterminateAlarm", alarm_name="camcp-dev-policy-indeterminate",
            metric=indeterminate.metric(period=Duration.minutes(5), statistic="sum"),
            threshold=1, evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        indeterminate_alarm.add_alarm_action(cw_actions.SnsAction(alerts))

        denial_alarm = cloudwatch.Alarm(
            self, "DenialSpikeAlarm", alarm_name="camcp-dev-policy-denial-spike",
            metric=denied.metric(period=Duration.minutes(5), statistic="sum"),
            threshold=10, evaluation_periods=1,
            comparison_operator=cloudwatch.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
            treat_missing_data=cloudwatch.TreatMissingData.NOT_BREACHING,
        )
        denial_alarm.add_alarm_action(cw_actions.SnsAction(alerts))

        trail_bucket = s3.Bucket(
            self, "TrailBucket", block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True, versioned=True,
            removal_policy=RemovalPolicy.RETAIN,
            auto_delete_objects=False,
        )
        # Management events are captured by default; data events are expensive
        # and must be selectively enabled after access/cost review.
        trail_logs = logs.LogGroup(
            self, "TrailLogs", log_group_name="/camcp/dev/cloudtrail",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.RETAIN,
        )
        cloudtrail.Trail(
            self, "ManagementTrail", trail_name="camcp-dev-management",
            bucket=trail_bucket, cloud_watch_log_group=trail_logs,
            include_global_service_events=True,
            is_multi_region_trail=True,
            enable_file_validation=True,
            send_to_cloud_watch_logs=True,
        )

        # AWS Budgets is account-scoped, not a resource-tag-scoped hard cap.
        # Avoid creating a budget without a verified notification destination.
        if budget_email:
            budgets.CfnBudget(
                self, "CostBudget",
                budget=budgets.CfnBudget.BudgetDataProperty(
                    budget_name="camcp-dev-monthly",
                    budget_type="COST", time_unit="MONTHLY",
                    budget_limit=budgets.CfnBudget.SpendProperty(
                        amount=monthly_budget_usd, unit="USD"),
                ),
                notifications_with_subscribers=[
                    budgets.CfnBudget.NotificationWithSubscribersProperty(
                        notification=budgets.CfnBudget.NotificationProperty(
                            notification_type="ACTUAL",
                            comparison_operator="GREATER_THAN",
                            threshold=80.0, threshold_type="PERCENTAGE",
                        ),
                        subscribers=[budgets.CfnBudget.SubscriberProperty(
                            subscription_type="EMAIL", address=budget_email)],
                    ),
                    budgets.CfnBudget.NotificationWithSubscribersProperty(
                        notification=budgets.CfnBudget.NotificationProperty(
                            notification_type="ACTUAL",
                            comparison_operator="GREATER_THAN",
                            threshold=100.0, threshold_type="PERCENTAGE",
                        ),
                        subscribers=[budgets.CfnBudget.SubscriberProperty(
                            subscription_type="EMAIL", address=budget_email)],
                    ),
                ],
            )
        CfnOutput(self, "AlertTopicArn", value=alerts.topic_arn)
        CfnOutput(self, "AuditLogGroup", value=audit.log_group_name)
        CfnOutput(self, "EventLogGroup", value=events.log_group_name)
        CfnOutput(self, "CloudTrailBucket", value=trail_bucket.bucket_name)
        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
