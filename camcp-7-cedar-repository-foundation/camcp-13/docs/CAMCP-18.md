# CAMCP-18 — MCP network connectivity and trust boundaries

## Decision
The default CAMCP architecture **does not deploy a VPC**. Public SaaS MCP calls (GitHub) are intended to use AgentCore Gateway's authorized remote MCP target mechanism in CAMCP-3/6. Standard Lambda functions remain outside customer VPCs when they do not require private network reachability.

The `CAMCP-Network-Dev` stack is explicitly opt-in and creates *network scaffolding*, not an operating MCP server or a gateway target.

## Connectivity decision matrix

| Origin -> Destination | Network path | Authentication and policy | CAMCP-18 action |
|---|---|---|---|
| Client -> AgentCore Gateway | Managed regional HTTPS endpoint | Entra JWT; Agent II policy and target authorization later | No VPC |
| AgentCore Gateway -> public GitHub MCP | Managed HTTPS remote MCP target | GitHub OAuth per-user, source token never forwarded | No VPC |
| AgentCore Gateway -> VPC hosted MCP | AgentCore managed VPC Lattice resource gateway via `privateEndpoint` | Separate OAuth / IAM auth; endpoint TLS | Use optional private stack then target config later |
| Lambda (non-VPC) -> public HTTPS | Lambda-managed outbound connectivity | IAM/approved destination policy; should use authorized connector tier | No VPC |
| Lambda (VPC) -> private MCP/API | Private subnet within VPC | SG, TLS, tool policy; IAM | Attach specific Lambda later |
| Lambda (VPC) -> public SaaS | No path by default | NAT or approved controlled egress needed | NOT enabled; explicit architecture review |
| Private MCP in another account | Self-managed VPC Lattice + RAM, or connected VPC network | Cross-account grants and scoped authorization | Future extension |
| Corporate/on-prem MCP | DX/VPN reachable VPC + managed/self-managed Lattice | Network connectivity plus OAuth/workload auth | Future extension |

## Optional VPC scaffold
- 10.84.0.0/20 dev VPC, up to 2 AZs; two /24 isolated subnets.
- No internet gateway or NAT gateway; no public subnet.
- S3 and DynamoDB gateway endpoints for workloads *later* placed in those subnets.
- Security group for future AgentCore managed VPC Lattice resource gateway, with outbound HTTPS only to a separate private MCP target SG.
- Private MCP target SG accepts port 443 only from the resource gateway SG.
- Stack exports VPC ID, subnet IDs and security group IDs to be used in CAMCP-3 private target configuration.

**Important:** AgentCore Gateway is a managed service and is not itself launched inside this VPC. Adding a VPC or security group does not automatically route AgentCore traffic through it. After deploying the actual private MCP server, the gateway target must be configured using the AWS-documented `privateEndpoint.managedVpcResource` fields, and the target's native authentication must still be configured.

## Security gates before enabling a private target
1. Confirm `us-east-1` AgentCore VPC egress support **and specific AZs**; resource-gateway networking may need subnet/IP capacity review.
2. Confirm connectivity from selected subnets to MCP server DNS/IP, HTTPS:443 and current TLS trust anchor. For internal certificate authorities follow AgentCore private CA requirements.
3. Confirm IAM service-linked role permissions and target configuration; do not grant global EC2 permissions to runtime Lambdas.
4. Validate target authentication/authorization: Entra inbound identity, provider-specific outbound credentials, Agent II policy, E7/E8/E9 egress gate.
5. Apply explicit client network and GitHub integration bypass controls: an AWS gateway doesn't by itself forbid users directly reaching githubcopilot.com or other public services.
6. Test unauthorized server identity, unauthorized tools, unreachable server, name-resolution failure, wrong certificates, rejected token, and policy service outage. All must fail closed.
7. Ensure no E8/E9 classified content is transferred to AWS if the classification forbids cloud entry; in that case only approved metadata may traverse the control plane.

## Deploy only if a private target is required
```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
cdk synth CAMCP-Network-Dev -c target=network -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-Network-Dev -c target=network -c account=123456789012 -c region=us-east-1
cdk deploy CAMCP-Network-Dev -c target=network -c account=123456789012 -c region=us-east-1 --require-approval broadening
```
`target=all` deliberately does not include this optional VPC. No private MCP or VPC-connected Lambda is deployed by CAMCP-18.

## Expected recurring costs and tradeoffs
The empty VPC, subnets, security groups, and S3/DynamoDB gateway endpoints generally do not have hourly endpoint charges; VPC Lattice resource gateway, private MCP compute, traffic and any interface endpoints **do have service-specific charges**, and AWS prices vary by Region. PrivateLink interface endpoints typically incur hourly and data processing charges. NAT gateways also incur hourly and data charges; omitted by default. Avoid claiming zero cost for the overall private path.

## Acceptance and operational tests
- `cdk synth` produces private isolated VPC in selected Region with no NAT / IGW.
- Verify VPC, subnets, SGs, and gateway endpoints in deployed dev account.
- Confirm isolated Lambda cannot reach external HTTPS without approved egress (when one is attached for negative testing).
- Deploy one minimal authorized private MCP target in a later epic, test Gateway privateEndpoint and tool call with Entra and downstream credentials.
- Verify CloudWatch logs do not capture bearer tokens, prompts containing protected data, or request headers.
- Verify no network-level bypass of agent policy via unapproved connector Lambda.

## Sources
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/vpc-egress-private-endpoints.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-vpc-egress.html
- https://docs.aws.amazon.com/lambda/latest/dg/troubleshooting-networking.html
- https://aws.amazon.com/about-aws/whats-new/2024/04/agentcore-gateway-identity-vpc/
