"""Generate metadata-only AgentCore outbound credential configurations.
No access tokens, secrets or authorization headers are accepted or produced.
"""
from .registry import GrantMode, OutboundPlan, TrustDenied

def credential_provider_configuration(plan: OutboundPlan, *, return_url: str | None = None) -> dict:
    if plan.grant == GrantMode.IAM_SIGV4:
        if not plan.service_name or plan.provider_arn or plan.scopes or plan.user_binding:
            raise TrustDenied()
        return {"credentialProviderType": "GATEWAY_IAM_ROLE", "credentialProvider": {
            "iamCredentialProvider": {"service": plan.service_name}}}
    if not plan.provider_arn or not plan.scopes:
        raise TrustDenied()
    grant = "AUTHORIZATION_CODE" if plan.grant == GrantMode.DELEGATED_OAUTH else "CLIENT_CREDENTIALS"
    if plan.grant == GrantMode.DELEGATED_OAUTH and not plan.user_binding:
        raise TrustDenied()
    if plan.grant == GrantMode.SERVICE_OAUTH and plan.user_binding:
        raise TrustDenied()
    provider = {"providerArn": plan.provider_arn, "grantType": grant, "scopes": list(plan.scopes)}
    if grant == "AUTHORIZATION_CODE":
        # Caller supplies a previously verified allowlisted return URL from trusted config.
        if not return_url or not return_url.startswith("https://") or any(c in return_url for c in ("@", "#", "?")):
            raise TrustDenied()
        provider["defaultReturnUrl"] = return_url
    elif return_url:
        raise TrustDenied()
    return {"credentialProviderType": "OAUTH", "credentialProvider": {"oauthCredentialProvider": provider}}
