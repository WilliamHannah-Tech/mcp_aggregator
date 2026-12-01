# CAMCP-1 — AWS Foundation & CDK Recovery Handoff

**Status: preparation only / no cloud deployment.** This archive is an **independent recovery-and-acceptance package**, **NOT** a reconstruction of the original CAMCP-13–19 CDK implementation. Do not deploy a second stack blindly. Retrieve source from its authoritative repository before executing CDK commands.

- Jira Epic: https://theowaf.atlassian.net/browse/CAMCP-1
- Scope: CDK v2 Python, Lambda-first single-tenant DEV in us-east-1, short-lived GitHub Actions OIDC, separate CI/runtime roles, KMS, DynamoDB, S3, CloudWatch, CloudTrail, EventBridge, SQS/DLQ, optional VPC.
- Reconciliation: original CDK source for CAMCP-13 through CAMCP-19 was not present in the accessible cumulative CAMCP-106 source tree. Preserve earlier work and verify from GitHub before edits.

## Offline verification

```bash
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python -m scripts.camcp1_readiness review --ledger evidence/camcp1-live-ledger.json --out evidence/camcp1-readiness.json
```

Second command exits 2 intentionally: original live signed evidence and source provenance are not authenticated.

## Source contract

`src/foundation_readiness.py` pins 16 live acceptance gates to the seven existing Jira stories and strictly rejects altered catalog entries. A full table of PASS values, even with plausible evidence references, never self-certifies deployment or production security.

## Recovery prerequisites

1. Locate the authoritative infrastructure repo and previous CAMCP-13–19 source, pin an immutable commit and review existing stack names and CloudFormation state. Do not overwrite or redeploy without a diff.
2. Record approved AWS DEV account and us-east-1 (or approved variance), CDK/bootstrap versions and IAM deployment identity.
3. Check environment and regional availability of later AgentCore features; CAMCP-1 itself excludes Gateway provisioning.
4. Re-run CDK synth, least-privilege analysis, unit and security tests against recovered source.
5. Deploy only under explicitly approved DEV change control with recorded budget and rollback steps; no automatic execution from this package.
6. Independently verify S3/KMS/DynamoDB, CloudTrail/logging, Lambda role, SQS/DLQ, alarms and supported networking.
7. Sign original evidence and hand off outputs to CAMCP-2 and CAMCP-3.
