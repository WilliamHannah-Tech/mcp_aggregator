# CAMCP-1 — Seven-Gate AWS Foundation Recovery, Validation and Handoff Lab

## Mission
Prepare students to recover and independently validate the original AWS CDK infrastructure **without silently replacing infrastructure**. All seven CAMCP-13 through CAMCP-19 stories currently require live DEV validation. The exercises below must be adapted to the approved sandbox account; do not copy secrets into evidence. E8/E9 data does not enter cloud inference/logging.

### Gate 01 — Source and identity provenance (CAMCP-13)
Identify source repository, tagged/immutable revision and cloud account, verified region, CDK and boto dependencies, `cdk.json`, stacks, GitHub Actions workflow and deployment-role OIDC trust. Inspect CDK context and avoid cross-account deploy. Validate that no long-term access key is required. Record evidence hashes and reviewer.

### Gate 02 — Security (CAMCP-14)
Review IAM roles and service trust with least privilege; separate deploy/runtime roles; confirm KMS customer-managed key policy, grants, rotation decision and encryption context. Scan synthesized templates for wildcards and public resources. Review source secrets. Confirm audit access does not require logging tokens.

### Gate 03 — Storage (CAMCP-15)
Verify DynamoDB tenant prefixes, idempotency conditional writes/TTL and IAM partitions. Verify S3 encryption, versioning for artifacts, block public access and retention design. Prove expected access denied from unauthorised principal; classify data so E8/E9 cannot flow into cloud storage.

### Gate 04 — Observability and cost (CAMCP-16)
Verify explicitly retained/redacted CloudWatch logs, metric filters and alarms, CloudTrail AWS control-plane (plus data events where required), budget notification delivery and permissions. Document why CloudTrail does not substitute for app-level decision audit. Record expected recurring costs.

### Gate 05 — Runtime queues (CAMCP-17)
Deploy only the approved smoke Lambda with exact role and authorized config read; exercise SQS/DLQ and EventBridge with synthetic messages, replay and cancellation. Test failure isolation, queue visibility and idempotency. Document why SQS alone cannot ensure exactly-once external effects.

### Gate 06 — Networking and incident rollback (CAMCP-18)
Check no baseline NAT gateway or standing EC2/ECS/EKS. Document approved public HTTPS target and optional private endpoints. Confirm direct MCP bypass cannot be assumed blocked by a NAT or VPC attachment. Rehearse safe incident stop, queue disable and resource rollback without tearing down unrelated stacks.

### Gate 07 — Independent acceptance (CAMCP-19)
Run approved `cdk synth`, diff, deploy, smoke, repeat-deploy and scope-limited teardown. Independently check outputs needed by CAMCP-2 and CAMCP-3. Supply source manifest, AWS request IDs, original service logs, KMS/S3/CloudTrail evidence and separate reviewer/signature. All live gates must be observed, not self-reported.

## Fail-closed troubleshooting

| Symptom | Verify | Safe response |
|---|---|---|
| CDK synthesizes wrong account/region | Environment and OIDC role | Abort; correct approved context |
| KMS denied | Encryption context/key policy/grant | Do not widen to `kms:*`; isolate minimum permission |
| Lambda cannot read config | DynamoDB item partition and IAM | Verify only authorized partition is readable |
| Message redelivered | Visibility/receipt/idempotency store | Quarantine unknown effect; do not blindly retry writes |
| Unexpected costs | Alarms/budgets/log retention/NAT | Disable offending approved workload; retain evidence |
| S3 public or E8/E9 egress | Bucket policy, IAM, classification | Stop dispatch; rotate secrets if exposure suspected |
| CloudTrail gaps | Event selection and retention | Block release; do not fabricate evidence |

## Independent 100-point defense

- Source recovery, reproducible CDK/bootstrap and OIDC identity — 20
- IAM/KMS, isolation and secrets — 20
- DynamoDB/S3 classification, idempotency and encryption — 20
- Observability, cost and audit — 15
- Async Lambda/EventBridge/SQS fault recovery — 15
- Network boundaries and rollback — 5
- Original source evidence and CAMCP-2/3 handoff — 5

A score >=80 is an academic pass only. Any hardcoded secret, unauthorised deployment, E8/E9 external/cloud leak, wildcard write policy without scoped exception, or fabricated original evidence is an automatic fail. No student score authorizes production release.

## Release hold

Gates F01–F16 must be backed by original DEV service receipts and independently authenticated evidence. No actual AWS calls are made by the offline acceptance package. CAMCP-11 security A01–A32 and CAMCP-12 final F01–F28 must also be completed before production approval.
