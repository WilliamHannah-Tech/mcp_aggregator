"""CAMCP metadata key and validation helpers; no AWS network access."""
import re
from datetime import datetime, timezone

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def tenant_pk(tenant_id: str) -> str:
    return "TENANT#" + _id(tenant_id, "tenant_id")


def trust_key(tenant_id: str, server_id: str) -> dict[str, str]:
    return {"pk": tenant_pk(tenant_id), "sk": "SERVER#" + _id(server_id, "server_id")}


def config_key(tenant_id: str, kind: str) -> dict[str, str]:
    return {"pk": tenant_pk(tenant_id), "sk": "CONFIG#" + _id(kind, "kind")}


def execution_key(tenant_id: str, execution_id: str) -> dict[str, str]:
    return {"pk": tenant_pk(tenant_id), "sk": "EXEC#" + _id(execution_id, "execution_id")}


def idempotency_key(tenant_id: str, operation_id: str) -> dict[str, str]:
    return {"pk": tenant_pk(tenant_id), "sk": "OP#" + _id(operation_id, "operation_id")}


def now_epoch_seconds() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def trust_record(tenant_id: str, server_id: str, provider_ref: str, policy_version: str) -> dict:
    """Return an APPROVAL-PENDING trust record; never auto-approve new servers."""
    record = trust_key(tenant_id, server_id)
    record.update({
        "status": "PENDING_REVIEW",
        "credential_provider_ref": _id(provider_ref, "provider_ref"),
        "policy_version": _id(policy_version, "policy_version"),
        "created_at": now_epoch_seconds(),
    })
    return record


def create_if_absent(table, record: dict):
    """Use DynamoDB's atomic create condition, not a read-then-write race."""
    return table.put_item(
        Item=record,
        ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
    )


def read_tenant_record(table, tenant_id: str, sort_key: str):
    """Exact-key tenant scoped read. Authorization must be verified upstream."""
    _id(sort_key.split("#", 1)[-1], "sort identifier")
    if not (sort_key.startswith("SERVER#") or sort_key.startswith("CONFIG#")
            or sort_key.startswith("EXEC#") or sort_key.startswith("OP#")):
        raise ValueError("unsupported sort key type")
    return table.get_item(Key={"pk": tenant_pk(tenant_id), "sk": sort_key}, ConsistentRead=True).get("Item")
