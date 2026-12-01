"""CAMCP-18: OPTIONAL private connectivity scaffolding.

This stack intentionally does not create a NAT gateway, deploy a private MCP
server, attach Lambda functions to VPC subnets, or register an AgentCore target.
Those operations are explicit later gates with separate authorization checks.
"""
from aws_cdk import CfnOutput, Stack, Tags, aws_ec2 as ec2
from constructs import Construct


class NetworkStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)

        vpc = ec2.Vpc(
            self, "PrivateMcpVpc",
            vpc_name="camcp-dev-private-mcp",
            ip_addresses=ec2.IpAddresses.cidr("10.84.0.0/20"),
            max_azs=2,
            nat_gateways=0,
            create_internet_gateway=False,
            subnet_configuration=[
                ec2.SubnetConfiguration(
                    name="isolated",
                    subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                    cidr_mask=24,
                ),
            ],
            restrict_default_security_group=True,
            enable_dns_hostnames=True,
            enable_dns_support=True,
        )

        # Optional gateway endpoints: zero hourly endpoint charge, but data
        # processing and associated service charges may still apply.
        vpc.add_gateway_endpoint(
            "S3GatewayEndpoint",
            service=ec2.GatewayVpcEndpointAwsService.S3,
            subnets=[ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED)],
        )
        vpc.add_gateway_endpoint(
            "DynamoGatewayEndpoint",
            service=ec2.GatewayVpcEndpointAwsService.DYNAMODB,
            subnets=[ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_ISOLATED)],
        )

        # Resource-gateway-specific SG. AgentCore's managed Lattice setup will
        # later be configured against VPC, subnet and SG IDs. A second SG is
        # assigned to the actual private MCP service when one is deployed.
        lattice_sg = ec2.SecurityGroup(
            self, "LatticeResourceGatewaySg", vpc=vpc,
            security_group_name="camcp-dev-lattice-resource-gateway",
            description="CAMCP Lattice resource gateway security group",
            allow_all_outbound=False,
        )
        target_sg = ec2.SecurityGroup(
            self, "PrivateMcpTargetSg", vpc=vpc,
            security_group_name="camcp-dev-private-mcp-target",
            description="CAMCP future private MCP service ingress from resource gateway only",
            allow_all_outbound=False,
        )
        # Narrow network reachability to the intended private MCP service port.
        lattice_sg.add_egress_rule(
            target_sg, ec2.Port.tcp(443),
            "HTTPS to approved private MCP service SG only",
        )
        target_sg.add_ingress_rule(
            lattice_sg, ec2.Port.tcp(443),
            "HTTPS from Lattice resource gateway SG only",
        )

        CfnOutput(self, "VpcId", value=vpc.vpc_id)
        CfnOutput(self, "IsolatedSubnetIds", value=",".join(s.subnet_id for s in vpc.isolated_subnets))
        CfnOutput(self, "ResourceGatewaySecurityGroupId", value=lattice_sg.security_group_id)
        CfnOutput(self, "PrivateMcpTargetSecurityGroupId", value=target_sg.security_group_id)
        CfnOutput(self, "NatGatewayCount", value="0")
        Tags.of(self).add("Project", "CAMCP")
        Tags.of(self).add("Environment", "dev")
        Tags.of(self).add("ManagedBy", "CDK")
        Tags.of(self).add("DeploymentMode", "optional-private")
