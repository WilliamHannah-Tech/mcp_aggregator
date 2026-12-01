from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parents[1] / "infrastructure/stacks/data.py"

class TestDataStackStatic(unittest.TestCase):
    def test_tables_pay_per_request_pitr_and_retain(self):
        text = SRC.read_text()
        for symbol in ("PAY_PER_REQUEST", "point_in_time_recovery=True", "RemovalPolicy.RETAIN", "CUSTOMER_MANAGED"):
            self.assertIn(symbol, text)

    def test_s3_security_controls(self):
        text = SRC.read_text()
        for symbol in ("BLOCK_ALL", "enforce_ssl=True", "versioned=True", "bucket_key_enabled=True", "auto_delete_objects=False"):
            self.assertIn(symbol, text)

    def test_ttl_configured(self):
        self.assertIn('"expires_at" if ttl else None', SRC.read_text())

if __name__ == "__main__":
    unittest.main()
