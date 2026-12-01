"""CAMCP-31: exact CloudFormation definition of a benign MCP Lambda target.

The gateway interceptor remains discovery-only; these tools are NOT callable
until the separate CAMCP-32 tool policy is implemented and validated.
"""
import re

VALID_LAMBDA_ARN = re.compile(r"^arn:aws(?:-[a-z]+)?:lambda:[a-z0-9-]+:[0-9]{12}:function:camcp-dev-gateway-demo$")


def demo_gateway_target_properties(gateway_identifier, lambda_arn):
    if not isinstance(gateway_identifier, str) or not gateway_identifier.strip():
        raise ValueError("Gateway identifier required")
    if not isinstance(lambda_arn, str) or not VALID_LAMBDA_ARN.fullmatch(lambda_arn):
        # CDK tokenized CloudFormation ARNs are allowed when constructing the stack.
        if not isinstance(lambda_arn, str) or not lambda_arn.startswith("arn:") or ":function:camcp-dev-gateway-demo" not in lambda_arn:
            raise ValueError("Target must be the specific CAMCP demo Lambda")
    tools = [
        {"Name": "whoami", "Description": "Reports demo identity boundary; no caller claims",
         "InputSchema": {"Type": "object", "Properties": {}}},
        {"Name": "gateway_status", "Description": "Reports demo handler status only",
         "InputSchema": {"Type": "object", "Properties": {}}},
    ]
    return {
        "Name": "CAMCPDemo",
        "GatewayIdentifier": gateway_identifier,
        "Description": "Read-only CAMCP demo tools; interceptor denies tools/call pending CAMCP-32",
        "TargetConfiguration": {"Mcp": {"Lambda": {
            "LambdaArn": lambda_arn,
            "ToolSchema": {"InlinePayload": tools},
        }}},
    }


def assert_safe_attachment(interceptor_enabled, freshness_enabled, reviewed):
    if not (interceptor_enabled is True and freshness_enabled is True and reviewed == "CAMCP-31-REVIEWED"):
        raise ValueError("Target attachment requires interceptor, freshness, and explicit review")
    return True
