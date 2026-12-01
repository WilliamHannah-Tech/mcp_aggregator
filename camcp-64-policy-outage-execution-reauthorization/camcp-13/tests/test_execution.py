import importlib.util
import json
import os
import pathlib
import unittest
from unittest.mock import patch, MagicMock

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load_handler(folder):
    spec = importlib.util.spec_from_file_location(
        f"handler_{folder}", ROOT / "lambdas" / folder / "handler.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.worker = load_handler("workflow")

    def event(self, message_id, detail, source="camcp.execution"):
        return {"messageId": message_id, "body": json.dumps({
            "source": source, "detail-type": "WorkflowRequested", "detail": detail})}

    def test_good_workflow_event(self):
        e = self.event("msg1", {"tenant_id": "demo", "correlation_id": "corr_1"})
        self.assertEqual(self.worker.handler({"Records": [e]}, None), {"batchItemFailures": []})

    def test_partial_batch_retries_only_invalid_messages(self):
        good = self.event("good", {"tenant_id": "demo", "correlation_id": "c1"})
        bad = self.event("bad", {"tenant_id": "demo", "correlation_id": "c2", "test_mode": "force_retry"})
        self.assertEqual(self.worker.handler({"Records": [good, bad]}, None),
                         {"batchItemFailures": [{"itemIdentifier": "bad"}]})

    def test_reject_wrong_source(self):
        e = self.event("x", {"tenant_id": "demo", "correlation_id": "c1"}, "external.unknown")
        self.assertEqual(self.worker.handler({"Records": [e]}, None)["batchItemFailures"][0]["itemIdentifier"], "x")

    def test_reject_bad_identifier(self):
        e = self.event("x", {"tenant_id": "bad/id", "correlation_id": "c1"})
        self.assertEqual(self.worker.handler({"Records": [e]}, None)["batchItemFailures"][0]["itemIdentifier"], "x")

    def test_health_uses_fixed_key_only(self):
        health = load_handler("health")
        client = MagicMock()
        client.get_item.return_value = {"Item": {"status": {"S": "ok"}}}
        with patch.dict(os.environ, {"CONFIG_TABLE": "camcp-dev-config"}), patch.dict("sys.modules", {"boto3": MagicMock(client=MagicMock(return_value=client))}):
            # boto3 imported during module load, so override global reference explicitly.
            health.boto3.client = MagicMock(return_value=client)
            result = health.handler({"pk": "TENANT#attacker"}, MagicMock(aws_request_id="abc"))
        self.assertEqual(result, {"status": "ok", "config_found": True})
        self.assertEqual(client.get_item.call_args.kwargs["Key"]["pk"], {"S": "TENANT#demo"})

    def test_cdk_static_guardrails(self):
        content = (ROOT / "infrastructure/stacks/execution.py").read_text()
        for token in ["ForAllValues:StringEquals", "dynamodb:LeadingKeys", "max_receive_count=3",
                      "report_batch_item_failures=True", "visibility_timeout=Duration.seconds(120)",
                      "reserved_concurrent_executions=2", "targets.SqsQueue(queue)",
                      "QueueEncryption.SQS_MANAGED", "enforce_ssl=True", "WorkflowDlq"]:
            self.assertIn(token, content)
        self.assertNotIn("AWSLambdaFullAccess", content)

if __name__ == "__main__":
    unittest.main()
