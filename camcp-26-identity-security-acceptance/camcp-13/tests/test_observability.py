import unittest
from pathlib import Path
from src.shared_observability import policy_event, scrub

ROOT = Path(__file__).resolve().parents[1]

class ObservabilityTests(unittest.TestCase):
    def test_secret_key_redaction(self):
        value = scrub({"authorization": "Bearer abc.def", "nested": {"api_key": "x"}})
        self.assertEqual(value["authorization"], "[REDACTED]")
        self.assertEqual(value["nested"]["api_key"], "[REDACTED]")

    def test_text_token_redaction(self):
        self.assertNotIn("github_pat_abcdef123", scrub("try github_pat_abcdef123"))
        self.assertNotIn("Bearer abc123", scrub("Authorization: Bearer abc123"))

    def test_event_contract(self):
        result = policy_event(correlation_id="c-1", tenant_id="tenant-a",
                              decision="INDETERMINATE", policy_version="v1")
        self.assertEqual(result["event_type"], "POLICY_DECISION")
        with self.assertRaises(ValueError):
            policy_event(correlation_id="c-1", tenant_id="a", decision="UNKNOWN", policy_version="v1")

    def test_stack_security_controls(self):
        text = (ROOT / "infrastructure/stacks/observability.py").read_text()
        for term in ("enable_file_validation=True", "is_multi_region_trail=True",
                     "enforce_ssl=True", "BLOCK_ALL", "RetentionDays.ONE_MONTH",
                     "PolicyIndeterminate", "budget_email", "CfnBudget"):
            self.assertIn(term, text)

if __name__ == "__main__":
    unittest.main()
