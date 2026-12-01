# CAMCP-15 — DynamoDB and S3 data foundation

## Scope

This increment extends CAMCP-13/14; it introduces `CAMCP-Data-Dev` without modifying the existing security key. It does **not** create GitHub OAuth credentials, connect GitHub MCP, or deploy the Entra identity gateway. No runtime IAM permissions are granted for data stores in this epic. Those must be intentionally granted at the consuming service boundary.

## DynamoDB resources

| Table | PK | SK examples | Notes |
|---|---|---|---|
| `camcp-dev-config` | `TENANT#<tenant_id>` | `CONFIG#policy` | policy references/tenant config, no credentials |
| `camcp-dev-trust` | `TENANT#<tenant_id>` | `SERVER#github` | target metadata, approval status, credential provider *reference* only |
| `camcp-dev-executions` | `TENANT#<tenant_id>` | `EXEC#<uuid>` | compact execution state, optional TTL |
| `camcp-dev-idempotency` | `TENANT#<tenant_id>` | `OP#<id>` | conditional write reservation, optional TTL |

All tables use PAY_PER_REQUEST, customer-managed KMS encryption, PITR, and RETAIN. The `expires_at` attribute is Unix seconds; TTL deletion is asynchronous. Authorization must reject expired records on read; TTL alone does not enforce expiry. Never infer authorization solely from the tenant ID in a user-supplied request. Validate user tenant claims and use scoped IAM and a trusted data-access layer.

`src/data/records.py` contains pure metadata key utilities, atomic `put_item` with `attribute_not_exists` condition, and a tenant-scoped `get_item` pattern. This is **illustrative data access**, not the eventual authorization implementation. For concurrent workers, idempotency state transitions must include owner tokens, version checks, TTL checks and handling for expired-but-not-yet-deleted records.

## S3 resources

Two CDK-generated bucket names (exported as outputs):
- `PolicyArtifacts`: policy templates/bundles; versioned, SSE-KMS, block public, TLS only, bucket owner enforced.
- `AuditExports`: sanitized event exports; versioned, SSE-KMS, block public, TLS only, bucket owner enforced.

Both RETAIN on destroy. Versioning is **not immutable audit retention**. For regulatory WORM retention, introduce S3 Object Lock at bucket creation with a reviewed retention policy, or a separate governed immutable archive bucket. Application code must prohibit confidential payloads in traces or ordinary metadata exports.

An independent storage CMK `alias/camcp-dev-storage` is created in this stack (the CAMCP-14 smoke key remains separate). This avoids broadening the smoke key's purpose and avoids unnecessary cross-stack dependencies. Grant narrowly scoped future roles the required DynamoDB/S3 actions and KMS usage only when implementing those services.

## Dependency isolation

`CAMCP-Data-Dev` is independent of the optional GitHub OIDC deployment identity stack: `-c target=data` requires no GitHub OIDC subject. `-c target=all` includes identity + security + data and needs the GitHub OIDC subject configured.

## Local validation

```bash
python -m unittest discover -s tests -v
python -m compileall -q infrastructure src tests
```

## Cloud verification commands

From the extracted `camcp-13/` directory with an authenticated AWS CLI profile:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
npm install --global aws-cdk@2
export AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
cdk synth CAMCP-Data-Dev -c target=data -c account="$AWS_ACCOUNT_ID" -c region=us-east-1
cdk diff CAMCP-Data-Dev -c target=data -c account="$AWS_ACCOUNT_ID" -c region=us-east-1
cdk deploy CAMCP-Data-Dev -c target=data -c account="$AWS_ACCOUNT_ID" -c region=us-east-1 --require-approval broadening
```

Inspect `cdk diff` for key-policy grants, retention, DDB PITR, bucket policies, and the table/bucket names. After deployment, verify table encryption and PITR via `aws dynamodb describe-table` and `aws dynamodb describe-continuous-backups`, bucket encryption via `aws s3api get-bucket-encryption`, public access blocks via `aws s3api get-public-access-block`, versioning via `aws s3api get-bucket-versioning`, and a negative unauthorized-access test using a **non-admin** IAM role.

## Live acceptance tests (not performed in this source package)

1. CDK synth, diff and deployment succeed using an approved AWS account and Region.
2. Four tables are on-demand, encrypted with the intended CMK, PITR enabled; TTL configured on executions/idempotency.
3. Both buckets have enforced TLS, public access blocked, versioning, SSE-KMS, and RETAIN.
4. Two tenants cannot access each other's records through the **authorization layer**, and an unauthorized runtime IAM principal is rejected. Data model alone does not guarantee tenant isolation.
5. A conditional duplicate write is rejected in DynamoDB under concurrency.
6. No application token or secret is stored in trust-registry records.
7. Rollback and retention behavior documented and confirmed. `cdk destroy` intentionally leaves retained resources and KMS keys.

## Open security decisions

- Whether production audit exports require Object Lock compliance or governance mode.
- Whether to give each tenant separate KMS keys/tables/buckets under stronger isolation requirements.
- Production retention periods and data classification/egress policy per bucket.
- IAM permissions for future identity, policy, connector and audit Lambdas must be reviewed in their own stories.
