"""Offline safety tests for the deployment gate."""
import unittest
from unittest.mock import patch
from scripts.camcp_gate import STACKS, deployment_plan, valid_account, redact, verify
from types import SimpleNamespace


class GateTests(unittest.TestCase):
    def test_account_validation(self):
        self.assertTrue(valid_account("123456789012"))
        self.assertFalse(valid_account("123"))
        self.assertFalse(valid_account("12345678901a"))

    def test_default_plan_has_four_stacks(self):
        p = deployment_plan("123456789012", "us-east-1", False, None)
        self.assertEqual([x["stack"] for x in p], [x[1] for x in STACKS])
        self.assertFalse(any("Network" in x["stack"] for x in p))

    def test_optional_network_never_default(self):
        p = deployment_plan("123456789012", "us-east-1", True, None)
        self.assertEqual(p[-1]["stack"], "CAMCP-Network-Dev")

    def test_identity_requires_explicit_subject(self):
        p = deployment_plan("123456789012", "us-east-1", False, "repo:example/project:environment:dev")
        self.assertEqual(p[0]["stack"], "CAMCP-DeploymentIdentity-Dev")
        self.assertIn("github_subject=repo:example/project:environment:dev", p[0]["synth"])

    def test_dry_run_plan_never_executes(self):
        self.assertTrue(all(x["deploy"][0] == "cdk" for x in deployment_plan("123456789012", "us-east-1", False, None)))

    def test_redaction(self):
        self.assertNotIn("abcdef", redact("token=abcdef"))

    @patch("scripts.camcp_gate.aws_json")
    def test_fails_fast_on_wrong_aws_account(self, aws):
        aws.return_value = {"Account": "000000000000"}
        args = SimpleNamespace(account="123456789012", region="us-east-1", profile="dev", include_network=False)
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            verify(args)
        self.assertEqual(aws.call_count, 1)


if __name__ == "__main__":
    unittest.main()
