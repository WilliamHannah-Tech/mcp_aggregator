"""CAMCP-14 IAM role and KMS guardrail baseline. No application secrets."""
from aws_cdk import (CfnOutput, Duration, RemovalPolicy, Stack, Tags,
                     aws_iam as iam, aws_kms as kms, aws_lambda as lamb,
                     aws_logs as logs)
from constructs import Construct


class SecurityStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        # Deletion-safe CMK: do not destroy key material during routine teardown.
        key = kms.Key(self, "DataKey", alias="alias/camcp-dev-data",
                      description="CAMCP dev data-envelope encryption key",
                      enable_key_rotation=True,
                      removal_policy=RemovalPolicy.RETAIN,
                      pending_window=Duration.days(30))

        # Each runtime gets a distinct IAM execution identity.  Future epics
        # must add grants to the specific role only when an actual need exists.
        roles = {}
        names = ["identity", "policy", "connector", "audit", "crypto-smoke"]
        for short in names:
            role = iam.Role(
                self, f"Role{short.replace('-', '').title()}",
                role_name=f"camcp-dev-{short}-lambda",
                assumed_by=iam.ServicePrincipal("lambda.amazonaws.com"),
                description=f"CAMCP dev {short} Lambda execution role",
            )
            # No AWSLambdaBasicExecutionRole: it includes logs:* wider than
            # necessary for a role that uses one precreated log group.
            group_name = f"/aws/lambda/camcp-dev-{short}"
            group = logs.LogGroup(self, f"Logs{short.replace('-', '').title()}",
                                  log_group_name=group_name,
                                  retention=logs.RetentionDays.ONE_MONTH,
                                  removal_policy=RemovalPolicy.RETAIN)
            # Explicit access to only this log group's streams.
            role.add_to_policy(iam.PolicyStatement(
                sid="WriteOwnLogs",
                effect=iam.Effect.ALLOW,
                actions=["logs:CreateLogStream", "logs:PutLogEvents"],
                resources=[f"arn:{self.partition}:logs:{self.region}:{self.account}:log-group:{group_name}:log-stream:*"],
            ))
            roles[short] = role
            CfnOutput(self, f"{short.replace('-', '').title()}RoleArn",
                      value=role.role_arn)

        # Demonstration-only KMS grants require this non-secret context.
        # The IAM policy and KMS key resource policy are BOTH constrained.
        crypto_role = roles["crypto-smoke"]
        context = {"StringEquals": {"kms:EncryptionContext:camcp:purpose": "smoke"}}
        crypto_actions = ["kms:Encrypt", "kms:Decrypt"]
        crypto_role.add_to_policy(iam.PolicyStatement(
            sid="CryptoSmokeOnly", effect=iam.Effect.ALLOW,
            actions=crypto_actions, resources=[key.key_arn], conditions=context,
        ))
        key.add_to_resource_policy(iam.PolicyStatement(
            sid="AllowCryptoSmokeOnlyWithContext", effect=iam.Effect.ALLOW,
            # Literal ARN prevents CloudFormation cycle: role policy -> key ARN,
            # while key policy must not depend on role resource Ref/GetAtt.
            principals=[iam.ArnPrincipal(
                f"arn:{self.partition}:iam::{self.account}:role/camcp-dev-crypto-smoke-lambda"
            )],
            actions=crypto_actions, resources=["*"], conditions=context,
        ))
        # The key policy above names the crypto-smoke role by literal ARN. KMS
        # validates that the principal exists when the key is created, so the
        # role resource must be created first. Depend on the CfnRole only (not
        # the role's default policy, which references key_arn) to avoid a cycle.
        key.node.add_dependency(crypto_role.node.default_child)

        lamb.Function(
            self, "CryptoSmokeFunction", function_name="camcp-dev-crypto-smoke",
            runtime=lamb.Runtime.PYTHON_3_12, handler="handler.handler",
            code=lamb.Code.from_asset("lambdas/crypto_smoke"),
            role=crypto_role, timeout=Duration.seconds(20),
            memory_size=128,
            environment={"KMS_KEY_ARN": key.key_arn},
            # Lambda always encrypts environment variables at rest using KMS;
            # this non-secret key ARN does not require a CMK env-key override.
        )

        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
        CfnOutput(self, "DataKeyArn", value=key.key_arn)
        CfnOutput(self, "SmokeFunctionName", value="camcp-dev-crypto-smoke")
