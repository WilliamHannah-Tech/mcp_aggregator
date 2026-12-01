#!/usr/bin/env python3
"""CAMCP-19 safe preflight, plan, and read-only deployed-resource verification."""
from __future__ import annotations
import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

STACKS = [
    ("security", "CAMCP-Security-Dev"),
    ("data", "CAMCP-Data-Dev"),
    ("observability", "CAMCP-Observability-Dev"),
    ("execution", "CAMCP-Execution-Dev"),
]
OPTIONAL = ("network", "CAMCP-Network-Dev")
IDENTITY = ("identity", "CAMCP-DeploymentIdentity-Dev")


def valid_account(value: str) -> bool:
    return bool(re.fullmatch(r"\d{12}", value))


def cdk_args(target: str, account: str, region: str, subject: str | None = None) -> list[str]:
    args = ["-c", f"target={target}", "-c", f"account={account}", "-c", f"region={region}"]
    if subject:
        args.extend(["-c", f"github_subject={subject}"])
    return args


def aws_json(args: list[str], profile: str, region: str) -> dict:
    command = ["aws", *args, "--profile", profile, "--region", region, "--output", "json"]
    p = subprocess.run(command, check=True, capture_output=True, text=True, timeout=45)
    return json.loads(p.stdout)


def redact(text: str) -> str:
    # Never put access tokens or full caller identity responses into evidence.
    return re.sub(r"(?i)(bearer|token|secret|password)\s*[:=]\s*\S+", r"\1=[REDACTED]", text)


def preflight(args: argparse.Namespace) -> dict:
    checks = {"account_format": valid_account(args.account),
              "region_format": bool(re.fullmatch(r"[a-z]{2}-[a-z]+-\d", args.region)),
              "python": sys.version_info >= (3, 12),
              "aws_cli": shutil.which("aws") is not None,
              "cdk_cli": shutil.which("cdk") is not None}
    try:
        import aws_cdk  # noqa: F401
        checks["cdk_python"] = True
    except ImportError:
        checks["cdk_python"] = False
    if args.live:
        if not checks["aws_cli"]:
            checks["aws_caller_matches_expected"] = False
        else:
            who = aws_json(["sts", "get-caller-identity"], args.profile, args.region)
            checks["aws_caller_matches_expected"] = who.get("Account") == args.account
    return checks


def deployment_plan(account: str, region: str, include_network: bool, subject: str | None) -> list[dict]:
    items = ([IDENTITY] if subject else []) + STACKS + ([OPTIONAL] if include_network else [])
    steps = []
    for target, stack in items:
        context = cdk_args(target, account, region, subject if target == "identity" else None)
        steps.append({"stack": stack, "target": target,
                      "synth": ["cdk", "synth", stack, *context],
                      "diff": ["cdk", "diff", stack, *context],
                      "deploy": ["cdk", "deploy", stack, *context, "--require-approval", "broadening"]})
    return steps


def verify(args: argparse.Namespace) -> dict:
    """Read-only evidence checks; never reads tokens or item contents."""
    who = aws_json(["sts", "get-caller-identity"], args.profile, args.region)
    if who.get("Account") != args.account:
        raise RuntimeError("AWS identity account does not match expected account; stopping")
    report: dict = {"verified_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "account": args.account, "region": args.region, "checks": {}}
    required = STACKS + ([OPTIONAL] if args.include_network else [])
    for _, stack in required:
        obj = aws_json(["cloudformation", "describe-stacks", "--stack-name", stack], args.profile, args.region)
        entries = obj.get("Stacks", [])
        if len(entries) != 1:
            raise RuntimeError(f"Expected exactly one stack named {stack}")
        state = entries[0].get("StackStatus", "UNKNOWN")
        report["checks"][f"stack:{stack}"] = {"status": state, "pass": state in {"CREATE_COMPLETE", "UPDATE_COMPLETE"},
          "outputs": {x.get("OutputKey"): x.get("OutputValue") for x in entries[0].get("Outputs", [])}}
    for name in ["config", "trust", "executions", "idempotency"]:
        table = aws_json(["dynamodb", "describe-table", "--table-name", f"camcp-dev-{name}"], args.profile, args.region)["Table"]
        report["checks"][f"dynamodb:{name}"] = {"pass": table.get("TableStatus") == "ACTIVE" and table.get("BillingModeSummary", {}).get("BillingMode", "PROVISIONED") == "PAY_PER_REQUEST" and table.get("SSEDescription", {}).get("Status") == "ENABLED",
                                                  "status": table.get("TableStatus"), "sse_status": table.get("SSEDescription", {}).get("Status")}
        pitr = aws_json(["dynamodb", "describe-continuous-backups", "--table-name", f"camcp-dev-{name}"], args.profile, args.region)
        status = pitr.get("ContinuousBackupsDescription", {}).get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
        report["checks"][f"pitr:{name}"] = {"pass": status == "ENABLED", "status": status}
    for name in ["camcp-dev-health-executor", "camcp-dev-workflow-executor"]:
        fn = aws_json(["lambda", "get-function-configuration", "--function-name", name], args.profile, args.region)
        report["checks"][f"lambda:{name}"] = {"pass": fn.get("State") == "Active" and fn.get("Runtime", "").startswith("python"), "state": fn.get("State"), "runtime": fn.get("Runtime")}
    return report


def save_report(report: dict, destination: str | None) -> None:
    content = json.dumps(report, indent=2, sort_keys=True)
    if destination:
        dst = Path(destination)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content + "\n", encoding="utf-8")
        print(f"Evidence saved: {dst}")
    else:
        print(content)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CAMCP-19 deployment verification gate (no write operations)")
    parser.add_argument("mode", choices=["preflight", "plan", "verify"])
    parser.add_argument("--account", required=True)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--profile", default="camcp-dev")
    parser.add_argument("--include-network", action="store_true")
    parser.add_argument("--github-subject", default=None)
    parser.add_argument("--live", action="store_true", help="Use AWS read-only call in preflight")
    parser.add_argument("--out")
    args = parser.parse_args(argv)
    if not valid_account(args.account):
        parser.error("--account must be a 12-digit AWS account number")
    try:
        if args.mode == "preflight":
            data = preflight(args)
            save_report({"checks": data}, args.out)
            return 0 if all(data.values()) else 2
        if args.mode == "plan":
            save_report({"steps": deployment_plan(args.account, args.region, args.include_network, args.github_subject)}, args.out)
            return 0
        report = verify(args)
        save_report(report, args.out)
        return 0 if all(item["pass"] for item in report["checks"].values()) else 3
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, RuntimeError, KeyError) as exc:
        print(f"Verification error: {redact(str(exc))}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
