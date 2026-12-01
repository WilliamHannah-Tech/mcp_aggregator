"""CAMCP-14 KMS smoke: no secrets or plaintext emitted in response/logs."""
import os
import boto3


def handler(event, context):
    key_arn = os.environ["KMS_KEY_ARN"]
    client = boto3.client("kms")
    purpose = {"camcp:purpose": "smoke"}
    # Constant test payload only; never use real user or enterprise data.
    data = b"camcp-security-smoke-v1"
    encrypted = client.encrypt(KeyId=key_arn, Plaintext=data,
                               EncryptionContext=purpose)
    decrypted = client.decrypt(CiphertextBlob=encrypted["CiphertextBlob"],
                               KeyId=key_arn, EncryptionContext=purpose)
    return {"ok": decrypted["Plaintext"] == data,
            "operation": "kms-context-roundtrip",
            "request_id": getattr(context, "aws_request_id", "local")}
