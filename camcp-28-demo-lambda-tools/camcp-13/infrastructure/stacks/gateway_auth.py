"""CAMCP-23: target-free AgentCore Gateway with Entra inbound CUSTOM_JWT.

Deploy only after Entra app registrations and real token claims are validated.
MCP targets, policy enforcement and role checks are separate later gates.
"""
from aws_cdk import Stack, CfnOutput
from aws_cdk import aws_iam as iam
from aws_cdk import aws_bedrockagentcore as agentcore
from constructs import Construct
from src.identity.gateway_contract import GatewayIdentitySettings


class GatewayAuthStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, *,
                 tenant_id: str, api_client_id: str, **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        settings = GatewayIdentitySettings(tenant_id, api_client_id)
        role = iam.Role(
            self, "GatewayServiceRole",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={"StringEquals": {"aws:SourceAccount": self.account}},
            ),
            description="CAMCP AgentCore Gateway service role; no MCP targets yet",
        )
        # No outbound permissions: this stage is authentication-only.
        gateway = agentcore.CfnGateway(
            self, "EntraGateway",
            name="camcp-dev-entra-gateway",
            description="CAMCP dev gateway: Entra authentication boundary, no targets",
            role_arn=role.role_arn,
            protocol_type="MCP",
            authorizer_type="CUSTOM_JWT",
            authorizer_configuration=agentcore.CfnGateway.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=agentcore.CfnGateway.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=settings.discovery_url,
                    allowed_audience=[settings.api_client_id],
                    allowed_scopes=[settings.scope],
                )
            ),
        )
        CfnOutput(self, "GatewayIdentifier", value=gateway.attr_gateway_identifier)
        CfnOutput(self, "GatewayUrl", value=gateway.attr_gateway_url)
        CfnOutput(self, "GatewayServiceRoleArn", value=role.role_arn)
        CfnOutput(self, "ExpectedAudience", value=settings.api_client_id)
        CfnOutput(self, "ExpectedDiscoveryUrl", value=settings.discovery_url)
