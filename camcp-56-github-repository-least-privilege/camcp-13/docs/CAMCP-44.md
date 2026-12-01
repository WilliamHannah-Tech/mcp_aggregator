# CAMCP-44 — Protected MCP Registry Reads and Controlled Writes

## Objective

Secure the *existing* `camcp-dev-trust` table. Lambda/Gateway readers must have read-only permissions; a separately approved administrative workflow may create, update, and emergency-disable records. Never hold GitHub OAuth credentials in this table. This is **source + offline security validation**, not an AWS deployment.

## Architecture / trust boundary

```text
MCP / agent / HTTP input [untrusted]
            |
       Gateway identity -> CAMCP-25 current roles and revoke
            |
   READ-ONLY runtime IAM principal -> Dynamo GetItem(ConsistentRead=True)
            |                        -> CAMCP-43 V1 read_contract()
     deny on missing, stale, disabled, tampered, outage

Separate security-approved IAM principal + ticket + review
            |
    CAMCP-44 admin writer -> Dynamo TransactWriteItems
            |                 - conditional new version
            |                 - conditional append-only audit entry
            v
     `camcp-dev-trust` (AWS KMS encryption, PITR)
```

**Source of authority:** `RegistryAuthority` is a *typed assertion*, not proof that the caller completed MFA, was issued an IAM session with a privileged trust policy, or has an approved change ticket. Enforce all of these in a separate, independently controlled administrator service before constructing it. Do not use a Lambda that a general agent may invoke to publish registry changes.

## Seven gates

1. **Inspect existing table.** Verify `CAMCP-Data-Dev` contains `camcp-dev-trust`, with `pk` / `sk`, encryption, PITR and appropriate KMS policy; avoid deploying a duplicate table. Record table ARN and AWS account.
2. **Separate IAM identities.** Runtime's policy: exact-table `dynamodb:GetItem`, tenant-leading-key condition. Administrator's separate role: exact-table conditional `TransactWriteItems` and `PutItem`. A deny against wildcard `UpdateItem`, `DeleteItem`, `Scan`, `Query`, and broad `DynamoDB:*` should be demonstrated for runtime. Review customer-managed KMS key permissions. Real administrators with broad IAM permissions still present a bypass risk.
3. **Exact-key reader.** Try `tenant_123/github_mcp` valid record; then missing, foreign tenant, stale version, disabled, tampered record, and Dynamo outage. Verify `ConsistentRead=True` and only CAMCP-43 `RegistryContractV1` accepted, never legacy unversioned records.
4. **Create with change control.** Security-approved actor + reviewed ticket + revision=1. Dynamo transaction puts the V1 `SERVER#` record with `attribute_not_exists` condition and matching `AUDIT#` record with its own not-exists condition. Both must commit, or neither. Do not grant normal MCP caller or Agent II runtime this administrative capability.
5. **Update with compare-and-swap.** Require `revision == old_revision + 1`, plus conditional `registry_version == old_revision`, with audit in same transaction. Simulate two administrators starting from same revision: only one update may win; rejected writer must reread/reapprove, not force-overwrite.
6. **Emergency disable.** Publish `state=DISABLED` at the next revision, with the same atomic audit write. Reader immediately denies after the strongly consistent read. Test concurrent update, service outage, stale cached version, queue replay and direct AWS access. The runtime must not cache a previous ALLOW to bypass disablement.
7. **Architecture defense / live evidence.** Capture STS role ARN, least-privilege IAM simulation, actual Dynamo transactions, record and audit hashes (no user data/tokens), strong-read consistency, conflict denials, a disabled-target invocation denial and restoration/rollback behavior. Independent security reviewer signs the evidence. Do not claim production-ready status from unit tests.

## Operational control requirements

- Dynamo transaction is atomic, but an administrator with broad table write permissions might mutate audit history. For immutable/compliance-grade history, replicate sanitized change events to independently controlled CloudTrail/EventBridge/S3 Object Lock or an approved append-only audit service; verify configured immutability **in AWS**. The same-table `AUDIT#` record alone is not WORM storage.
- `dynamodb:LeadingKeys` restricts partition keys, **not sort-key prefixes**. DynamoDB transactional `Put` IAM authorization uses `dynamodb:PutItem` with `dynamodb:EnclosingOperation=TransactWriteItems`, **not** a standalone `dynamodb:TransactWriteItems` IAM action. IAM policies in the package are example statements and must be attached to distinct identities with permission-boundary, KMS key, and change-control review. They do not prove audit entries are immutable.
- A submitted ticket string does not prove approval. The administrator service must verify the ticket against approved workflow and bind it to the reviewed record digest and admin identity.
- Reserved hostname checks do not prevent DNS rebinding, malicious CNAMEs or redirects. Network egress policies, pinned approved destinations and TLS validation are independent mandatory gates.
- A digest detects modifications but is not a signature or trusted authority. Reject direct client-supplied `RegistryAuthority`/`RegistryContractV1` and untrusted callers of the admin writer.
- This stage does not create a live GatewayTarget, GitHub OAuth provider or consent flow; those are CAMCP-45 to CAMCP-50.

## Offline lab

```bash
python -m unittest discover -s tests -v
python -m scripts.camcp44_registry_demo --out evidence/camcp44-offline.json
```

`OFFLINE_SIMULATED` means no AWS API calls. No production credentials required.

## Negative acceptance checklist

| Case | Expected |
|---|---|
| Runtime tries to write record | IAM AccessDenied (live proof required) |
| Unapproved actor attempts create | Deny |
| Duplicate creation / lost update | Transaction canceled, no mutation |
| Successful revision update | Exactly one new immutable history entry and current record |
| Transaction's audit entry collides | Entire transaction canceled |
| Foreign tenant or disabled target | Reader denies |
| Registry outage | Reader and writer fail closed |
| Emergency disable followed by replay | Denied before any outbound credential exchange |
| Direct DynamoDB write / service IAM bypass | Denied for unprivileged test principals |

## Handoff to CAMCP-45

Create AgentCore Identity delegated GitHub OAuth credentials only after a reviewed `ACTIVE` registry entry and separate delegated user consent. No tokens stored or forwarded in DynamoDB. Every invocation re-read the current registry revision and current user authorization before accessing the credential provider.
