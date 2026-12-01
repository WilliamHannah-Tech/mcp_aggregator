"""CAMCP-28 offline simulation or optional metadata-only AWS gate.

No Lambda InvokeFunction is used. A direct invoke would test functionality but
not prove Gateway authentication and requires explicit operational authorization.
"""
import argparse
import json
import re
from pathlib import Path
from types import SimpleNamespace
from src.gateway.runtime_tools import handle_gateway_invocation

DEFAULT_FUNCTION = "camcp-dev-gateway-demo"


def fake_context(tool):
    return SimpleNamespace(client_context=SimpleNamespace(custom={
        "bedrockAgentCoreMessageVersion": "1.0",
        "bedrockAgentCoreGatewayId": "synthetic-gateway",
        "bedrockAgentCoreTargetId": "synthetic-target",
        "bedrockAgentCoreToolName": f"DemoTarget___{tool}",
        "bedrockAgentCoreAwsRequestId": "synthetic-request",
    }))


def offline_report():
    results = []
    for name in ("whoami", "gateway_status"):
        value = handle_gateway_invocation({}, fake_context(name))
        results.append({"name": name, "passed": value.get("tool") == name,
                        "output_fields": sorted(value)})
    return {"stage": "CAMCP-28", "mode": "OFFLINE_SIMULATED",
            "aws_deployed": False, "gateway_target_attached": False,
            "checks": results}


def verify_aws(account, region, profile, function_name):
    import boto3
    from botocore.exceptions import ClientError
    session = boto3.Session(profile_name=profile, region_name=region)
    actual = session.client("sts").get_caller_identity()["Account"]
    if account != actual:
        raise ValueError("AWS account mismatch: refusing to continue")
    client = session.client("lambda")
    function = client.get_function(FunctionName=function_name)
    config = function["Configuration"]
    if config.get("State") != "Active" or config.get("Runtime") != "python3.12":
        raise RuntimeError("Unexpected Lambda state or runtime")
    if config.get("Handler") != "lambdas.gateway_demo.handler.handler":
        raise RuntimeError("Unexpected handler")
    if config.get("VpcConfig", {}).get("VpcId"):
        raise RuntimeError("Demo function was unexpectedly VPC attached")
    if config.get("Environment", {}).get("Variables", {}):
        raise RuntimeError("Unexpected environment variables in demo Lambda")
    # A resource policy granting an external invoker would be unsafe at this gate.
    policy_present = False
    try:
        policy = client.get_policy(FunctionName=function_name)
        policy_present = bool(json.loads(policy.get("Policy", "{}")).get("Statement"))
    except client.exceptions.ResourceNotFoundException:
        pass
    if policy_present:
        raise RuntimeError("Lambda has a resource-based invoke policy: review before approval")
    return {"stage": "CAMCP-28", "mode": "AWS_READ_ONLY",
            "aws_account_match": True, "function_name": config.get("FunctionName"),
            "function_state": config.get("State"), "runtime": config.get("Runtime"),
            "handler_verified": True, "function_resource_policy_present": False,
            "gateway_target_attached": "NOT_CHECKED_BY_THIS_SCRIPT",
            "iam_identity_policy_negative_test": "PENDING"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["offline", "verify"], default="offline")
    parser.add_argument("--account")
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--profile")
    parser.add_argument("--function", default=DEFAULT_FUNCTION)
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if args.mode == "verify":
        if not args.account or not re.fullmatch(r"[0-9]{12}", args.account):
            parser.error("--mode verify requires exact 12-digit --account")
        report = verify_aws(args.account, args.region, args.profile, args.function)
    else:
        report = offline_report()
    body = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body + "\n", encoding="utf-8")
    print(body)


if __name__ == "__main__":
    main()
