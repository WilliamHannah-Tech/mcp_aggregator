"""CAMCP-13 CDK app: one-time identity foundation."""
import os
from aws_cdk import App, Environment
from infrastructure.stacks.deployment_identity import DeploymentIdentityStack

app = App()
account = app.node.try_get_context("account") or os.getenv("CDK_DEFAULT_ACCOUNT")
region = app.node.try_get_context("region") or os.getenv("CDK_DEFAULT_REGION", "us-east-1")
subject = app.node.try_get_context("github_subject") or os.getenv("GITHUB_OIDC_SUBJECT")
qualifier = app.node.try_get_context("qualifier") or "hnb659fds"
if not account or not str(account).isdigit() or len(str(account)) != 12:
    raise ValueError("Provide a 12-digit AWS account: -c account=123456789012")
if not subject:
    raise ValueError("Provide exact GitHub OIDC subject: -c github_subject=repo:... ")
DeploymentIdentityStack(
    app, "CAMCP-DeploymentIdentity-Dev",
    env=Environment(account=str(account), region=region),
    github_subject=str(subject), bootstrap_qualifier=str(qualifier),
    description="CAMCP-13 exact GitHub OIDC CDK entry role (dev)",
)
app.synth()
