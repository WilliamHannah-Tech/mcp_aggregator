import contextlib
import io
import json
import unittest
from unittest.mock import patch, MagicMock
from src.gateway.runtime_tools import handle_gateway_invocation, ToolInvocationError
from scripts.camcp28_tools_gate import fake_context, offline_report, verify_aws


class GatewayToolRuntimeTests(unittest.TestCase):
    def run_tool(self, tool, args=None):
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            result = handle_gateway_invocation({} if args is None else args, fake_context(tool))
        return result, stdout.getvalue()

    def test_status_healthy(self):
        result, _ = self.run_tool("gateway_status")
        self.assertEqual(result["status"], "healthy")
        self.assertEqual(result["identity_status"], "not_forwarded")

    def test_whoami_does_not_forge_claims(self):
        result, _ = self.run_tool("whoami")
        self.assertEqual(result["identity_status"], "not_forwarded")
        self.assertNotIn("user_id", result)

    def test_context_name_cannot_be_overridden_by_event(self):
        with self.assertRaises(ToolInvocationError): self.run_tool("whoami", {"toolName": "gateway_status"})

    def test_nonempty_arguments_rejected(self):
        with self.assertRaises(ToolInvocationError): self.run_tool("gateway_status", {"who": "admin"})

    def test_unapproved_context_tool_rejected(self):
        with self.assertRaises(ToolInvocationError): self.run_tool("delete_all_repos")

    def test_missing_context_rejected(self):
        with self.assertRaises(ToolInvocationError): handle_gateway_invocation({}, None)

    def test_missing_metadata_rejected(self):
        c = fake_context("whoami")
        del c.client_context.custom["bedrockAgentCoreGatewayId"]
        with self.assertRaises(ToolInvocationError): handle_gateway_invocation({}, c)

    def test_bad_version_rejected(self):
        c = fake_context("whoami")
        c.client_context.custom["bedrockAgentCoreMessageVersion"] = "3.0"
        with self.assertRaises(ToolInvocationError): handle_gateway_invocation({}, c)

    def test_bad_qualified_name_rejected(self):
        c = fake_context("whoami")
        c.client_context.custom["bedrockAgentCoreToolName"] = "whoami"
        with self.assertRaises(ToolInvocationError): handle_gateway_invocation({}, c)

    def test_sensitive_metadata_not_logged(self):
        c = fake_context("whoami")
        c.client_context.custom["bedrockAgentCorePropagatedHeaders"] = {"Authorization": "Bearer FAKESECRET"}
        with contextlib.redirect_stdout(io.StringIO()) as captured:
            output = handle_gateway_invocation({}, c)
        self.assertNotIn("FAKESECRET", captured.getvalue() + json.dumps(output))
        self.assertNotIn("Authorization", captured.getvalue() + json.dumps(output))

    def test_log_is_structured_minimal(self):
        _, log = self.run_tool("whoami")
        self.assertEqual(json.loads(log)["event_type"], "camcp.demo_invocation")
        self.assertNotIn("token", log)

    def test_offline_report(self):
        report = offline_report()
        self.assertFalse(report["aws_deployed"])
        self.assertEqual(len(report["checks"]), 2)
        self.assertTrue(all(row["passed"] for row in report["checks"]))

    def test_missing_account_rejected_before_live_api(self):
        from scripts.camcp28_tools_gate import main
        with self.assertRaises(SystemExit): main(["--mode", "verify"])

    def test_cdk_has_no_target_attachment(self):
        from pathlib import Path
        stack = (Path(__file__).parents[1] / "infrastructure/stacks/gateway_demo.py").read_text()
        self.assertNotIn("CfnGatewayTarget(", stack)
        self.assertNotIn("add_permission(", stack)
        self.assertIn("log_group=log_group", stack)
        self.assertIn("reserved_concurrent_executions=2", stack)

    def test_cdk_iam_no_sensitive_actions(self):
        from pathlib import Path
        stack = (Path(__file__).parents[1] / "infrastructure/stacks/gateway_demo.py").read_text()
        for fragment in ("dynamodb:", "s3:", "secretsmanager:", "iam:PassRole", "bedrock:InvokeModel"):
            self.assertNotIn(fragment, stack)

    def test_aws_account_mismatch_prevents_inspection(self):
        mock_session = MagicMock()
        mock_session.client.return_value.get_caller_identity.return_value = {"Account": "111111111111"}
        with patch("boto3.Session", return_value=mock_session):
            with self.assertRaisesRegex(ValueError, "AWS account mismatch"):
                verify_aws("222222222222", "us-east-1", None, "camcp-dev-gateway-demo")

    def test_aws_resource_policy_cannot_be_present(self):
        mock_session = MagicMock()
        sts = MagicMock()
        sts.get_caller_identity.return_value = {"Account": "111111111111"}
        lam = MagicMock()
        lam.get_function.return_value = {"Configuration": {"State": "Active", "Runtime": "python3.12", "Handler": "lambdas.gateway_demo.handler.handler", "FunctionName": "camcp-dev-gateway-demo"}}
        lam.get_policy.return_value = {"Policy": '{"Statement": [{"Effect": "Allow"}]}'}
        mock_session.client.side_effect = lambda name: sts if name == "sts" else lam
        with patch("boto3.Session", return_value=mock_session):
            with self.assertRaisesRegex(RuntimeError, "resource-based invoke policy"):
                verify_aws("111111111111", "us-east-1", None, "camcp-dev-gateway-demo")


if __name__ == "__main__": unittest.main()
