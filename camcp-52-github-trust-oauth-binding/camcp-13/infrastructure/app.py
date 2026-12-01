"""CDK stacks: CAMCP-13 deployment identity and CAMCP-14 security foundation."""
import os
from aws_cdk import App, Environment
from infrastructure.stacks.deployment_identity import DeploymentIdentityStack
from infrastructure.stacks.security import SecurityStack
from infrastructure.stacks.data import DataStack
from infrastructure.stacks.observability import ObservabilityStack
from infrastructure.stacks.execution import ExecutionStack
from infrastructure.stacks.network import NetworkStack
from infrastructure.stacks.gateway_auth import GatewayAuthStack
from infrastructure.stacks.gateway_demo import GatewayDemoStack
from infrastructure.stacks.revocation import RevocationStack

app = App()
account = app.node.try_get_context("account") or os.getenv("CDK_DEFAULT_ACCOUNT")
region = app.node.try_get_context("region") or os.getenv("CDK_DEFAULT_REGION", "us-east-1")
subject = app.node.try_get_context("github_subject") or os.getenv("GITHUB_OIDC_SUBJECT")
qualifier = app.node.try_get_context("qualifier") or "hnb659fds"
target = app.node.try_get_context("target") or "all"
if not account or not str(account).isdigit() or len(str(account)) != 12:
    raise ValueError("Provide 12-digit AWS account with -c account=123456789012")
if target not in {"identity", "security", "data", "observability", "execution", "network", "gateway-auth", "gateway-demo", "revocation", "all"}:
    raise ValueError("target must be identity, security, data, observability, execution, network, gateway-auth, gateway-demo, or all")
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
if target in {"observability", "all"}:
    budget_email = app.node.try_get_context("budget_email") or os.getenv("CAMCP_BUDGET_EMAIL")
    alert_email = app.node.try_get_context("alert_email") or os.getenv("CAMCP_ALERT_EMAIL")
    budget_limit = float(app.node.try_get_context("budget_usd") or os.getenv("CAMCP_BUDGET_USD", "50"))
    ObservabilityStack(app, "CAMCP-Observability-Dev", env=env,
                       budget_email=budget_email, alert_email=alert_email,
                       monthly_budget_usd=budget_limit)
if target in {"execution", "all"}:
    ExecutionStack(app, "CAMCP-Execution-Dev", env=env)
if target == "gateway-auth":
    tenant_id = app.node.try_get_context("entra_tenant_id")
    api_client_id = app.node.try_get_context("entra_api_client_id")
    if not tenant_id or not api_client_id:
        raise ValueError("gateway-auth requires -c entra_tenant_id=GUID and -c entra_api_client_id=GUID")
    interceptor_enabled = str(app.node.try_get_context("enable_interceptor") or "false").lower() == "true"
    client_ids = None
    if interceptor_enabled:
        raw = app.node.try_get_context("approved_clients")
        if not raw:
            raise ValueError("CAMCP-29 requires -c approved_clients=APP_GUID[,APP_GUID]")
        client_ids = [item.strip() for item in str(raw).split(",") if item.strip()]
    freshness = str(app.node.try_get_context('enable_freshness') or 'false').lower() == 'true'
    kwargs = {}
    if freshness:
        if not interceptor_enabled:
            raise ValueError('CAMCP-30 requires enable_interceptor=true')
        required = {
            'graph_secret_arn': 'graph_secret_arn',
            'gateway_sp_id': 'gateway_sp_id',
            'reader_role_id': 'reader_role_id',
            'developer_role_id': 'developer_role_id',
            'admin_role_id': 'admin_role_id',
        }
        values = {key: app.node.try_get_context(key) for key in required}
        if any(not x for x in values.values()):
            raise ValueError('CAMCP-30 missing Graph secret, Gateway SP or app role IDs')
        kwargs['freshness_settings'] = values
    attach_demo = str(app.node.try_get_context("attach_demo_target") or "false").lower() == "true"
    if attach_demo:
        if not interceptor_enabled or not freshness:
            raise ValueError("CAMCP-31 requires enable_interceptor=true and enable_freshness=true")
        if str(app.node.try_get_context("confirm_target_attachment") or "") != "CAMCP-31-REVIEWED":
            raise ValueError("CAMCP-31 requires -c confirm_target_attachment=CAMCP-31-REVIEWED")
    tool_policy = str(app.node.try_get_context('enable_tool_policy') or 'false').lower() == 'true'
    if tool_policy:
        if not attach_demo or not interceptor_enabled or not freshness:
            raise ValueError('CAMCP-32 tool policy requires target, interceptor, freshness')
        if str(app.node.try_get_context('confirm_tool_policy') or '') != 'CAMCP-32-REVIEWED':
            raise ValueError('CAMCP-32 requires -c confirm_tool_policy=CAMCP-32-REVIEWED')
    engine_enabled = str(app.node.try_get_context('enable_cedar_policy') or 'false').lower() == 'true'
    engine_mode = None
    if engine_enabled:
        from src.agent_ii.cedar_compiler import guard_policy_configuration
        engine_mode = str(app.node.try_get_context('cedar_mode') or 'LOG_ONLY').upper()
        guard_policy_configuration(attach_target=attach_demo,
            interceptor=interceptor_enabled, freshness=freshness,
            tool_policy=tool_policy, mode=engine_mode,
            confirmation=str(app.node.try_get_context('confirm_cedar_enforce') or ''),
            canary_evidence=str(app.node.try_get_context('cedar_canary_evidence') or ''))
    GatewayAuthStack(app, "CAMCP-GatewayAuth-Dev", env=env,
                     policy_engine_mode=engine_mode,
                     policy_enforce_confirmation=str(app.node.try_get_context('confirm_cedar_enforce') or ''),
                     policy_canary_evidence=str(app.node.try_get_context('cedar_canary_evidence') or ''),
                     attach_demo_target=attach_demo,
                     enable_tool_policy=tool_policy,
                     tenant_id=str(tenant_id), api_client_id=str(api_client_id),
                     interceptor_client_ids=client_ids, **kwargs)
if target == "revocation":
    RevocationStack(app,"CAMCP-Revocation-Dev",env=env)
if target == "gateway-demo":
    GatewayDemoStack(app, "CAMCP-GatewayDemo-Dev", env=env)
if target == "network":
    NetworkStack(app, "CAMCP-Network-Dev", env=env)
app.synth()
