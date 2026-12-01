#!/usr/bin/env python3
"""CAMCP-33: safe evidence-oriented gateway acceptance.

Modes: offline, inspect (AWS read-only), probe (limited HTTP). No deployments,
AWS writes, user identity capture, raw token or response-body evidence.
"""
from __future__ import annotations
import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from scripts.camcp27_gateway_gate import gateway_endpoint_valid, read_all_targets
from scripts.camcp32_acceptance import execute as run_policy_scenarios
from src.identity.gateway_contract import GatewayIdentitySettings

ACCOUNT_RE = re.compile(r"[0-9]{12}\Z")
REGION_RE = re.compile(r"[a-z]{2}(-gov)?-[a-z]+-\d\Z")
GATEWAY_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,99}\Z")
DEMO = frozenset(("CAMCPDemo___whoami", "CAMCPDemo___gateway_status"))


def require_account_region(account: str, region: str) -> None:
    if not ACCOUNT_RE.fullmatch(account) or not REGION_RE.fullmatch(region):
        raise ValueError("Supply expected 12-digit account and AWS Region")


def validate_live_gateway(gateway: dict, targets: list, region: str, settings: GatewayIdentitySettings) -> dict:
    """Contract intentionally conservative: any unknown/absent control fails."""
    auth = gateway.get("authorizerConfiguration", {}).get("customJWTAuthorizer", {})
    intercept = gateway.get("interceptorConfigurations") or []
    checks = {
        "gateway_ready": gateway.get("status") == "READY",
        "mcp_protocol": gateway.get("protocolType") == "MCP",
        "custom_jwt": gateway.get("authorizerType") == "CUSTOM_JWT",
        "exact_entra_discovery": auth.get("discoveryUrl") == settings.discovery_url,
        "exact_api_audience": auth.get("allowedAudience") == [settings.api_client_id],
        "mcp_scope": auth.get("allowedScopes") == ["MCP.Access"],
        "one_interceptor": len(intercept) == 1,
        "one_demo_target": len(targets) == 1 and targets[0].get("name") == "CAMCPDemo",
        "target_ready": len(targets) == 1 and targets[0].get("status") in ("READY", "ACTIVE"),
        "approved_gateway_url": gateway_endpoint_valid(gateway.get("gatewayUrl", ""), region),
    }
    # Do not treat a mere interceptor presence as proof it performs the correct checks.
    return {"checks": checks, "passed": all(checks.values()),
            "warning": "This is metadata inspection, not proof of working authorization or revocation"}


def offline() -> dict:
    policy = run_policy_scenarios()
    return {"stage": "CAMCP-33", "mode": "OFFLINE_SIMULATED",
            "live_aws_tested": False, "live_entra_tested": False,
            "live_end_to_end_passed": False,
            "checks": {"camcp32_policy_scenarios": bool(policy.get("passed")),
                       "policy_scenario_count": len(policy.get("cases", [])),
                       "no_cloud_calls": True},
            "passed": bool(policy.get("passed"))}


def inspect(account: str, region: str, profile: str | None, gateway_id: str, settings: GatewayIdentitySettings, session_factory=None) -> dict:
    require_account_region(account, region)
    if not GATEWAY_RE.fullmatch(gateway_id):
        raise ValueError("Invalid gateway identifier")
    if session_factory is None:
        import boto3
        session_factory = boto3.Session
    session = session_factory(region_name=region, profile_name=profile)
    if session.client("sts").get_caller_identity().get("Account") != account:
        raise PermissionError("Authenticated AWS account mismatch")
    client = session.client("bedrock-agentcore-control")
    gateway = client.get_gateway(gatewayIdentifier=gateway_id)
    targets = read_all_targets(client, gateway_id)
    findings = validate_live_gateway(gateway, targets, region, settings)
    return {"stage": "CAMCP-33", "mode": "AWS_READ_ONLY_INSPECTION",
            "checked_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "account": account, "region": region, "gateway_id": gateway_id,
            "live_aws_tested": True, "live_entra_tested": False,
            "live_end_to_end_passed": False, **findings}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


def request_mcp(url, region, method, params, token=None, opener=None, session=None):
    if not gateway_endpoint_valid(url, region):
        raise ValueError("Refusing unapproved Gateway endpoint")
    body = {"jsonrpc": "2.0", "id": 7, "method": method, "params": params}
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-03-26"}
    if token is not None:
        if not token or "\r" in token or "\n" in token or len(token) > 16384:
            raise ValueError("Invalid bearer length/format")
        headers["Authorization"] = "Bearer " + token
    if session is not None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", session):
            raise ValueError("Invalid MCP session identifier")
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    if opener is None:
        opener = urllib.request.build_opener(NoRedirect())
    try:
        with opener.open(request, timeout=12) as resp:
            status = resp.status
            session_id = resp.headers.get("Mcp-Session-Id")
            content_type = resp.headers.get("Content-Type", "")
            response_data = resp.read(65536)
    except urllib.error.HTTPError as e:
        status = e.code
        session_id = None
        content_type = ""
        response_data = b""
    parsed = None
    if status == 200 and content_type.startswith("application/json"):
        try:
            parsed = json.loads(response_data)
        except (ValueError, UnicodeDecodeError):
            pass
    # Never return body, user identity, token, response headers, or tool results.
    return {"http_status": status, "jsonrpc_success": isinstance(parsed, dict) and "result" in parsed and not (isinstance(parsed.get("result"), dict) and parsed["result"].get("isError") is True),
            "tool_names": sorted(t.get("name") for t in parsed.get("result", {}).get("tools", []) if isinstance(t, dict) and isinstance(t.get("name"), str)) if isinstance(parsed, dict) and method == "tools/list" and isinstance(parsed.get("result"), dict) else None,
            "session": session_id if isinstance(session_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,256}", session_id) else None}


def probe(url, region, token=None, run_demo_calls=False, opener=None) -> dict:
    if not gateway_endpoint_valid(url, region):
        raise ValueError("Invalid Gateway endpoint")
    cases = {}
    for name, bearer in (("missing_token", None), ("malformed_token", "not.a.jwt")):
        response = request_mcp(url, region, "tools/list", {}, bearer, opener)
        cases[name] = {"http_status": response["http_status"], "passed": response["http_status"] == 401}
    if token:
        # MCP session initiation is a prerequisite for some gateway/runtime versions.
        response = request_mcp(url, region, "initialize",
                               {"protocolVersion": "2025-03-26", "capabilities": {},
                                "clientInfo": {"name": "camcp33-acceptance", "version": "1.0"}},
                               token, opener)
        cases["valid_initialize"] = {"http_status": response["http_status"],
                                     "passed": response["http_status"] == 200 and response["jsonrpc_success"]}
        if cases["valid_initialize"]["passed"]:
            discovery = request_mcp(url, region, "tools/list", {}, token, opener, response["session"])
            cases["valid_discovery"] = {"http_status": discovery["http_status"],
                                        "passed": discovery["http_status"] == 200 and set(discovery["tool_names"] or []) == DEMO,
                                        "expected_tool_count": len(DEMO),
                                        "observed_tool_count": len(discovery["tool_names"] or [])}
            if run_demo_calls and cases["valid_discovery"]["passed"]:
                for tool in sorted(DEMO):
                    result = request_mcp(url, region, "tools/call", {"name": tool, "arguments": {}}, token, opener, response["session"])
                    cases["demo_" + tool.split("___", 1)[1]] = {
                        "http_status": result["http_status"], "passed": result["http_status"] == 200 and result["jsonrpc_success"]}
        # Never report that positive authentication succeeded when login/session fails.
    return {"stage": "CAMCP-33", "mode": "LIVE_HTTPS_PROBE", "live_entra_tested": bool(token),
            "live_end_to_end_passed": bool(token and run_demo_calls and cases and all(c["passed"] for c in cases.values())
                                           and "demo_whoami" in cases and "demo_gateway_status" in cases),
            "cases": cases, "passed": all(x["passed"] for x in cases.values())}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mode", choices=("offline", "inspect", "probe"), default="offline")
    ap.add_argument("--account")
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--profile")
    ap.add_argument("--gateway-id")
    ap.add_argument("--tenant-id")
    ap.add_argument("--api-client-id")
    ap.add_argument("--gateway-url")
    ap.add_argument("--token-stdin", action="store_true", help="Read bearer token from stdin; not CLI arguments")
    ap.add_argument("--execute-demo-tools", action="store_true", help="Explicitly call only two read-only demo tools")
    ap.add_argument("--out", type=Path, default=Path("evidence/camcp33-evidence.json"))
    args = ap.parse_args(argv)
    try:
        if args.mode == "offline":
            if args.token_stdin or args.execute_demo_tools:
                raise ValueError("Offline mode does not accept live credentials or tool calls")
            result = offline()
        elif args.mode == "inspect":
            if (not args.account or not args.gateway_id or not args.tenant_id or not args.api_client_id
                    or args.token_stdin or args.execute_demo_tools):
                raise ValueError("Inspect requires --account, --gateway-id, --tenant-id, and --api-client-id")
            settings = GatewayIdentitySettings(args.tenant_id, args.api_client_id)
            result = inspect(args.account, args.region, args.profile, args.gateway_id, settings)
        else:
            if args.execute_demo_tools and not args.token_stdin:
                raise ValueError("Demo calls require token via stdin")
            if not args.gateway_url:
                raise ValueError("Probe requires --gateway-url")
            token = sys.stdin.read(16385).strip() if args.token_stdin else None
            if args.token_stdin and not token:
                raise ValueError("Token requested on stdin but no token supplied")
            result = probe(args.gateway_url, args.region, token, args.execute_demo_tools)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"mode": result["mode"], "passed": result["passed"],
                          "live_end_to_end_passed": result.get("live_end_to_end_passed", False),
                          "evidence": str(args.out)}))
        return 0 if result["passed"] else 1
    except (ValueError, PermissionError, RuntimeError) as exc:
        print("CAMCP-33 gate blocked: " + str(exc), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
