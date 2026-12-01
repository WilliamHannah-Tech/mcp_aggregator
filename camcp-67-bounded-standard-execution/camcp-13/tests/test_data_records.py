import unittest
from src.data.records import (
    config_key, trust_key, execution_key, idempotency_key,
    trust_record, create_if_absent, read_tenant_record,
)


class FakeTable:
    def __init__(self):
        self.records = {}
    def put_item(self, Item, ConditionExpression):
        assert ConditionExpression == "attribute_not_exists(pk) AND attribute_not_exists(sk)"
        k = (Item["pk"], Item["sk"])
        if k in self.records:
            raise ValueError("ConditionalCheckFailed")
        self.records[k] = Item
    def get_item(self, Key, ConsistentRead):
        assert ConsistentRead
        return {"Item": self.records.get((Key["pk"], Key["sk"]))}


class TestDataRecords(unittest.TestCase):
    def test_keys_qualify_by_tenant(self):
        self.assertNotEqual(trust_key("tenant-a", "github"), trust_key("tenant-b", "github"))
        self.assertEqual(config_key("tenant-a", "policy")["sk"], "CONFIG#policy")
        self.assertEqual(execution_key("tenant-a", "abc")["sk"], "EXEC#abc")
        self.assertEqual(idempotency_key("tenant-a", "abc")["sk"], "OP#abc")

    def test_injection_like_identifiers_rejected(self):
        for tenant in ("foo#bar", "", "../x", "tenant/a"):
            with self.assertRaises(ValueError):
                trust_key(tenant, "github")

    def test_new_trust_defaults_pending(self):
        r = trust_record("acme", "github", "github-provider", "v1")
        self.assertEqual(r["status"], "PENDING_REVIEW")
        self.assertNotIn("access_token", r)

    def test_atomic_duplicate_fails_and_tenant_reads(self):
        table = FakeTable()
        item = trust_record("acme", "github", "github-provider", "v1")
        create_if_absent(table, item)
        with self.assertRaisesRegex(ValueError, "ConditionalCheckFailed"):
            create_if_absent(table, item)
        self.assertEqual(read_tenant_record(table, "acme", "SERVER#github"), item)
        self.assertIsNone(read_tenant_record(table, "another", "SERVER#github"))

    def test_read_does_not_accept_arbitrary_sort_key(self):
        with self.assertRaises(ValueError):
            read_tenant_record(FakeTable(), "acme", "HACK#github")


if __name__ == "__main__":
    unittest.main()
