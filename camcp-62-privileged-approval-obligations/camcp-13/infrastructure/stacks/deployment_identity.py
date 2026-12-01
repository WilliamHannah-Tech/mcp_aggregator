"""One-time GitHub Actions OIDC entry role for a bootstrapped CDK account.

Bootstrap resources are owned by CDKToolkit, not this stack.  The Actions
role can assume only the existing CDK bootstrap publishing/deploy/lookup
roles for this account, region and qualifier.  It cannot create IAM users.
"""
from aws_cdk import CfnOutput, Duration, Stack, Tags
from aws_cdk import aws_iam as iam
from constructs import Construct


class DeploymentIdentityStack(Stack):
    def __init__(
        self, scope: Construct, construct_id: str, *,
        github_subject: str, bootstrap_qualifier: str = "hnb659fds", **kwargs
    ) -> None:
        super().__init__(scope, construct_id, **kwargs)
        if not github_subject.startswith("repo:") or "*" in github_subject or "?" in github_subject:
            raise ValueError("GitHub OIDC subject must be an exact repo:... subject")
        if not bootstrap_qualifier.isalnum() or len(bootstrap_qualifier) != 9:
            raise ValueError("CDK bootstrap qualifier must be nine alphanumeric characters")

        provider = iam.OpenIdConnectProvider(
            self, "GitHubOidcProvider",
            url="https://token.actions.githubusercontent.com",
            client_ids=["sts.amazonaws.com"],
        )
        principal = iam.OpenIdConnectPrincipal(
            provider,
            conditions={"StringEquals": {
                "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                "token.actions.githubusercontent.com:sub": github_subject,
            }},
        )
        role = iam.Role(
            self, "GitHubCdkDeployRole",
            role_name="camcp-dev-github-cdk-entry",
            assumed_by=principal,
            description="Exact-subject GitHub OIDC entry role for CDK bootstrap roles",
            max_session_duration=Duration.hours(1),
        )
        # CDK CLI assumes bootstrap roles. These ARNs are deployment-scoped;
        # actual provisioning rights are determined by the CloudFormation
        # execution policy attached *during cdk bootstrap*.
        bootstrap_roles = [
            f"arn:{self.partition}:iam::{self.account}:role/cdk-{bootstrap_qualifier}-{suffix}-role-{self.account}-{self.region}"
            for suffix in ("deploy", "file-publishing", "image-publishing", "lookup")
        ]
        role.add_to_policy(iam.PolicyStatement(
            actions=["sts:AssumeRole"], resources=bootstrap_roles
        ))
        role.add_to_policy(iam.PolicyStatement(
            actions=["cloudformation:DescribeStacks", "cloudformation:ListStacks"],
            resources=["*"],
        ))
        role.add_to_policy(iam.PolicyStatement(
            actions=["ssm:GetParameter"],
            resources=[f"arn:{self.partition}:ssm:{self.region}:{self.account}:parameter/cdk-bootstrap/{bootstrap_qualifier}/version"],
        ))
        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
        CfnOutput(self, "GithubActionsRoleArn", value=role.role_arn,
                  description="GitHub Actions AWS_ROLE_ARN GitHub variable")
        CfnOutput(self, "GitHubSubject", value=github_subject)
