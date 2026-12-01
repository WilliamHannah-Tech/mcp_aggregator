"""CAMCP-15: encrypted multi-tenant metadata and artifacts (dev environment)."""
from aws_cdk import (
    CfnOutput, RemovalPolicy, Stack, Tags,
    aws_dynamodb as dynamodb,
    aws_kms as kms,
    aws_s3 as s3,
)
from constructs import Construct


class DataStack(Stack):
    """Storage only. Other stacks grant narrowly-scoped permissions later."""

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Distinct data-store key from CAMCP-14 smoke-test key. Do not add
        # arbitrary role principals to the key resource policy.
        key = kms.Key(
            self, "StorageKey", alias="alias/camcp-dev-storage",
            description="CAMCP development DynamoDB and S3 encryption key",
            enable_key_rotation=True,
            removal_policy=RemovalPolicy.RETAIN,
        )

        def table(identifier: str, name: str, ttl: bool = False) -> dynamodb.Table:
            return dynamodb.Table(
                self, identifier,
                table_name=f"camcp-dev-{name}",
                partition_key=dynamodb.Attribute(name="pk", type=dynamodb.AttributeType.STRING),
                sort_key=dynamodb.Attribute(name="sk", type=dynamodb.AttributeType.STRING),
                billing_mode=dynamodb.BillingMode.PAY_PER_REQUEST,
                encryption=dynamodb.TableEncryption.CUSTOMER_MANAGED,
                encryption_key=key,
                point_in_time_recovery=True,
                time_to_live_attribute="expires_at" if ttl else None,
                removal_policy=RemovalPolicy.RETAIN,
            )

        # Never use Scan for an authorization decision; perform tenant-qualified
        # exact-key reads instead. No materialized user tokens in these tables.
        config = table("Config", "config")
        trust = table("Trust", "trust")
        executions = table("Executions", "executions", ttl=True)
        idempotency = table("Idempotency", "idempotency", ttl=True)

        def bucket(identifier: str) -> s3.Bucket:
            return s3.Bucket(
                self, identifier,
                block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
                object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
                encryption=s3.BucketEncryption.KMS,
                encryption_key=key,
                bucket_key_enabled=True,
                versioned=True,
                enforce_ssl=True,
                removal_policy=RemovalPolicy.RETAIN,
                auto_delete_objects=False,
            )

        policy_artifacts = bucket("PolicyArtifacts")
        audit_exports = bucket("AuditExports")
        for name, resource in [
            ("ConfigTableName", config.table_name),
            ("TrustTableName", trust.table_name),
            ("ExecutionsTableName", executions.table_name),
            ("IdempotencyTableName", idempotency.table_name),
            ("PolicyArtifactBucketName", policy_artifacts.bucket_name),
            ("AuditExportBucketName", audit_exports.bucket_name),
            ("StorageKeyArn", key.key_arn),
        ]:
            CfnOutput(self, name, value=resource)

        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
        Tags.of(self).add("DataClassification", "InternalMetadata")
