# CAMCP-74 — Step Functions and Lambda Execution Handoff

## Epic CAMCP-8 (eight stories)

- CAMCP-67: bounded 13-state Standard ASL; tasks reference undeployed Lambdas.
- CAMCP-68: trusted Lambda contracts; placeholder handlers unconditionally DENIED.
- CAMCP-69: human callback approval contract, one-time claim, protected vault/dispatcher not deployed.
- CAMCP-70: SQS/EventBridge intake contracts; all messages intentionally reported failed until actual admission is implemented.
- CAMCP-71: DynamoDB optimistic version pointer and SSE-KMS S3 immutable object contract; live version-pinned resume blocked.
- CAMCP-72: external GitHub write idempotency and UNKNOWN_OUTCOME reconciliation contracts; no permitted write target.
- CAMCP-73: 32 DEV/STAGING live security gate ledger, all NOT_RUN.
- CAMCP-74: 24 operator controls plus 100-point eight-section student defense, all operator controls NOT_RUN.

## Operator owners and actual evidence required

1. **AWS platform owner:** real CDK synth/diff and approved deployment; documented account/Region, IAM execution role, Lambda artifacts, exact Step Functions definition; minimize retained execution-history content.
2. **Identity/security owner:** real Entra JWT, current Graph, consent and emergency revocation; Cedar live `ENFORCE`, direct IAM bypass protection, no service fallback.
3. **Workflow/callback owner:** same-account protected callback token vault, actual reviewer MFA, one-time claims and real callback + replay/timeout tests.
4. **Event operator:** verified EventBridge/SQS source bindings, `ReportBatchItemFailures` mapping, DLQ policy, actual duplicate/out-of-order tests.
5. **State/storage owner:** KMS, S3 VersionId, exact content hash, DynamoDB version CAS, TTL as cleanup only, verified safe resume.
6. **GitHub security owner:** approved tool catalog and independent GitHub permission, exact args/branch, durable ledger, unknown-outcome commit provenance; writes remain forbidden pending review.
7. **Independent reviewer:** original AWS/GitHub/Entra evidence, approved IAM/resource diff, measured canaries, signed findings, rollback signoff.

## Release position

**SOURCE PACKAGE COMPLETE. LIVE SECURITY INCOMPLETE.** The current 32 CAMCP-73 live gates and 24 CAMCP-74 operator controls are NOT_RUN. The checker never produces `production_certified=true` and does not have credentials, SDK calls or cloud update paths. Do not close the epic as deployed/secure on the basis of a cumulative unittest count.

## Local verification

```bash
export PYTHONPATH=src:.
python -m unittest discover -s tests -q
python -m scripts.camcp74_handoff --mode template --out evidence/camcp74-operator-manifest.json
python -m scripts.camcp74_handoff --mode review --manifest evidence/camcp74-operator-manifest.json --live-ledger evidence/camcp73-live-ledger.json --out evidence/camcp74-review.json
```

Expected unfilled-review process exit code: **2**.
