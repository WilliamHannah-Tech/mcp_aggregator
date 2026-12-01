"""Dependency-free checks for CAMCP-14 least-privilege design invariants."""
from pathlib import Path
import unittest
ROOT = Path(__file__).resolve().parents[1]
SECURITY = (ROOT / "infrastructure/stacks/security.py").read_text()
HANDLER = (ROOT / "lambdas/crypto_smoke/handler.py").read_text()

class SecurityStaticTests(unittest.TestCase):
    def test_kms_key_retained(self):
        self.assertIn("RemovalPolicy.RETAIN", SECURITY)
        self.assertIn("enable_key_rotation=True", SECURITY)

    def test_context_present_on_both_policy_sides(self):
        self.assertIn("kms:EncryptionContext:camcp:purpose", SECURITY)
        self.assertIn("conditions=context", SECURITY)
        self.assertIn("key.add_to_resource_policy", SECURITY)

    def test_smoke_no_credential_exfiltration(self):
        self.assertNotIn('"ciphertext":', HANDLER.lower())
        self.assertNotIn('"plaintext":', HANDLER.lower())
        self.assertNotIn("print(", HANDLER)

    def test_roles_are_distinct(self):
        for name in ("identity", "policy", "connector", "audit", "crypto-smoke"):
            self.assertIn(name, SECURITY)

if __name__ == "__main__":
    unittest.main()
