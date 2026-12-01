#!/usr/bin/env python3
"""CAMCP-27: safe AgentCore target-free Gateway deployment/verification helper.

Plan requires no AWS credentials. Verify and probe are read-only. Never store tokens.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from src.identity.gateway_contract import GatewayIdentitySettings

ACCOUNT = re.compile(r"[0-9]{12}\Z")
REGION = re.compile(r"[a-z]{2}(-gov)?-[a-z]+-\d\Z")
GATEWAY_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,99}\Z")
STACK_NAME = "CAMCP-GatewayAuth-Dev"
EXPECTED_NAME = "camcp-dev-entra-gateway"


def validate_inputs(account: str, region: str, tenant: str, api: str) -> GatewayIdentitySettings:
    if not ACCOUNT.fullmatch(account):
        raise ValueError("AWS account must have 12 digits")
    if not REGION.fullmatch(region):
        raise ValueError("Invalid AWS Region")
    return GatewayIdentitySettings(tenant, api)


def plan(account: str, region: str, settings: GatewayIdentitySettings) -> dict:
    args = ["-c", "target=gateway-auth", "-c", f"account={account}", "-c", f"region={region}",
            "-c", f"entra_tenant_id={settings.tenant_id}", "-c", f"entra_api_client_id={settings.api_client_id}"]
    return {"mode": "OFFLINE_PLAN", "stack": STACK_NAME, "region": region,
            "account": account, "expected_discovery_url": settings.discovery_url,
            "expected_audience": settings.api_client_id, "expected_scope": settings.scope,
            "commands": {verb: ["cdk", verb, STACK_NAME, *args, *(["--require-approval", "broadening"] if verb == "deploy" else [])]
                         for verb in ("synth", "diff", "deploy")},
            "warning": "Review CDK diff before executing deploy; no Gateway targets may be attached at this gate."}


def gateway_endpoint_valid(url: str, region: str) -> bool:
    try:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
            return False
        host = (u.hostname or "").lower()
        domain = "amazonaws.com.cn" if region.startswith("cn-") else "amazonaws.com"
        suffix = f".gateway.bedrock-agentcore.{region}.{domain}"
        return host.endswith(suffix) and len(host) > len(suffix) and u.path == "/mcp" and not u.query and not u.fragment
    except (ValueError, TypeError):
        return False


def extract_jwt_config(gateway: dict) -> dict:
    obj = gateway.get("authorizerConfiguration", {}).get("customJWTAuthorizer", {})
    return {"discovery_url": obj.get("discoveryUrl"),
            "allowed_audience": obj.get("allowedAudience", []),
            "allowed_scopes": obj.get("allowedScopes", [])}


def evaluate_gateway(gateway: dict, targets: list, settings: GatewayIdentitySettings, region: str) -> dict:
    cfg = extract_jwt_config(gateway)
    checks = {
        "gateway_ready": gateway.get("status") == "READY",
        "expected_name": gateway.get("name") == EXPECTED_NAME,
        "mcp_protocol": gateway.get("protocolType") == "MCP",
        "custom_jwt_authorizer": gateway.get("authorizerType") == "CUSTOM_JWT",
        "exact_discovery_url": cfg["discovery_url"] == settings.discovery_url,
        "exact_audience": cfg["allowed_audience"] == [settings.api_client_id],
        "required_scope": cfg["allowed_scopes"] == [settings.scope],
        "no_gateway_targets": len(targets) == 0,
        "no_interceptors_yet": len(gateway.get("interceptorConfigurations") or []) == 0,
        "expected_gateway_endpoint": gateway_endpoint_valid(gateway.get("gatewayUrl", ""), region),
    }
    return {"passed": all(checks.values()), "checks": checks,
            "gateway_id": gateway.get("gatewayId"), "gateway_status": gateway.get("status"),
            "target_count": len(targets), "gateway_url": gateway.get("gatewayUrl") if checks["expected_gateway_endpoint"] else None}


def read_all_targets(client, gateway_id: str) -> list:
    items = []
    kwargs = {"gatewayIdentifier": gateway_id, "maxResults": 100}
    seen = set()
    while True:
        resp = client.list_gateway_targets(**kwargs)
        items.extend(resp.get("items", []))
        token = resp.get("nextToken")
        if not token:
            return items
        if token in seen:
            raise RuntimeError("Repeated target pagination token")
        seen.add(token)
        kwargs["nextToken"] = token


def aws_verify(account: str, region: str, profile: str, gateway_id: str, settings: GatewayIdentitySettings, session_factory=None) -> dict:
    if not GATEWAY_ID.fullmatch(gateway_id):
        raise ValueError("Invalid Gateway identifier")
    if session_factory is None:
        import boto3
        session_factory = boto3.Session
    session = session_factory(profile_name=profile, region_name=region)
    identity = session.client("sts").get_caller_identity()
    if identity.get("Account") != account:
        raise RuntimeError("AWS account mismatch: refusing to verify another account")
    client = session.client("bedrock-agentcore-control")
    gateway = client.get_gateway(gatewayIdentifier=gateway_id)
    result = evaluate_gateway(gateway, read_all_targets(client, gateway_id), settings, region)
    result.update({"mode": "READ_ONLY_AWS_VERIFICATION", "account": account, "region": region,
                   "checked_utc": dt.datetime.now(dt.timezone.utc).isoformat()})
    return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe_request(url: str, region: str, token: str | None, opener=None) -> dict:
    if not gateway_endpoint_valid(url, region):
        raise ValueError("Refusing to send request to an unapproved AgentCore HTTPS endpoint")
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
               "MCP-Protocol-Version": "2025-11-25"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    if opener is None:
        opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=12) as response:
            status = response.status
            challenge = response.headers.get("WWW-Authenticate", "")
    except urllib.error.HTTPError as exc:
        status = exc.code
        challenge = exc.headers.get("WWW-Authenticate", "")
    # NEVER capture challenge values, response body, token, response headers, or URL query params.
    return {"http_status": status, "bearer_challenge_present": challenge.lower().startswith("bearer "),
            "passed": status == 401}


def run_probes(url: str, region: str, opener=None) -> dict:
    missing = probe_request(url, region, None, opener)
    malformed = probe_request(url, region, "invalid.camcp27.not-a-jwt", opener)
    return {"mode": "NEGATIVE_HTTP_PROBES_ONLY", "missing_token": missing,
            "malformed_token": malformed, "passed": missing["passed"] and malformed["passed"],
            "notice": "These checks do not test a real signed Entra token, authorization interceptor, or tool invocation."}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=["plan", "verify", "probe"], default="plan")
    p.add_argument("--account", required=True)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--profile", default="camcp-dev")
    p.add_argument("--tenant", required=True)
    p.add_argument("--api-client-id", required=True)
    p.add_argument("--gateway-id", help="Required for live verification and probe")
    p.add_argument("--out", help="Optional sanitized JSON report output")
    args = p.parse_args(argv)
    settings = validate_inputs(args.account, args.region, args.tenant, args.api_client_id)
    if args.mode == "plan":
        result = plan(args.account, args.region, settings)
    else:
        if not args.gateway_id:
            p.error("--gateway-id is required for live modes")
        result = aws_verify(args.account, args.region, args.profile, args.gateway_id, settings)
        if args.mode == "probe":
            if not result["passed"]:
                raise RuntimeError("Gateway metadata validation failed; no HTTP probes performed")
            result["http_negative_probes"] = run_probes(result["gateway_url"], args.region)
    output = json.dumps(result, indent=2, sort_keys=True)
    print(output)
    if args.out:
        dest = Path(args.out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(output + "\n", encoding="utf-8")
    return 0 if result.get("passed", True) and result.get("http_negative_probes", {}).get("passed", True) else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # boto exception could contain remote details; fail closed with an intentionally terse error.
        print(f"CAMCP-27 halted: {type(exc).__name__}", file=sys.stderr)
        sys.exit(2)
