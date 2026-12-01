"""CDK stacks: CAMCP-13 deployment identity and CAMCP-14 security foundation."""
import os
from aws_cdk import App, Environment
from infrastructure.stacks.deployment_identity import DeploymentIdentityStack
from infrastructure.stacks.security import SecurityStack
from infrastructure.stacks.data import DataStack

app = App()
account = app.node.try_get_context("account") or os.getenv("CDK_DEFAULT_ACCOUNT")
region = app.node.try_get_context("region") or os.getenv("CDK_DEFAULT_REGION", "us-east-1")
subject = app.node.try_get_context("github_subject") or os.getenv("GITHUB_OIDC_SUBJECT")
qualifier = app.node.try_get_context("qualifier") or "hnb659fds"
target = app.node.try_get_context("target") or "all"
if not account or not str(account).isdigit() or len(str(account)) != 12:
    raise ValueError("Provide 12-digit AWS account with -c account=123456789012")
if target not in {"identity", "security", "data", "all"}:
    raise ValueError("target must be identity, security, data, or all")
env = Environment(account=str(account), region=str(region))
if target in {"identity", "all"}:
    if not subject:
        raise ValueError("Provide exact GitHub OIDC subject via -c github_subject=...")
    DeploymentIdentityStack(app, "CAMCP-DeploymentIdentity-Dev", env=env,
                            github_subject=str(subject),
                            bootstrap_qualifier=str(qualifier))
if target in {"security", "all"}:
    SecurityStack(app, "CAMCP-Security-Dev", env=env)
if target in {"data", "all"}:
    DataStack(app, "CAMCP-Data-Dev", env=env)
app.synth()
