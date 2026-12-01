"""Smoke test: fixed tenant GetItem; no arbitrary key or secret retrieval."""
import json
import logging
import os
import boto3

LOG = logging.getLogger("camcp.health")
LOG.setLevel(logging.INFO)


def handler(event, context):
    table = boto3.client("dynamodb")
    result = table.get_item(
        TableName=os.environ["CONFIG_TABLE"],
        Key={"pk": {"S": "TENANT#demo"}, "sk": {"S": "CONFIG#health"}},
        ConsistentRead=True,
    )
    # Never return config document values; only evidence of access.
    found = "Item" in result
    LOG.info(json.dumps({"event_type": "HEALTH_CHECK", "config_found": found,
                         "aws_request_id": getattr(context, "aws_request_id", "local")},
                        separators=(",", ":")))
    return {"status": "ok", "config_found": found}
