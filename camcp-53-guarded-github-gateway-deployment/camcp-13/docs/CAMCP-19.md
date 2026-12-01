# CAMCP-19 — Deployment, teardown, and verification runbook

**Status:** Source implementation delivered; AWS acceptance tests **not** yet executed. This runbook covers CAMCP-13–18.

## Scope and hard gates
- Account: dedicated AWS dev account. Region default: `us-east-1`.
- Never use an account/Region other than the one explicitly verified by `aws sts get-caller-identity`.
- CDK bootstrap uses a separately authorized operator session. Never assume a GitHub OIDC deployment role can bootstrap itself.
- Review the CDK bootstrap CloudFormation execution policy **before** using it; default bootstrap execution permissions may be much broader than the entry role.
- Identity stack requires the **exact actual** GitHub OIDC `sub` claim. Repo name/branch/environment variants and immutable-ID subjects are not interchangeable. Obtain observed claim safely; do not record an identity token.
- `CAMCP-Network-Dev` is opt-in and not part of the standard foundation deployment.
- `CAMCP-Execution-Dev` refers by name to resources in `CAMCP-Data-Dev` and `CAMCP-Observability-Dev`; deploy those first.

## 1. Prepare the operator workstation

Install Python >= 3.12, AWS CLI v2, Node.js LTS, and AWS CDK CLI v2. Configure short-lived AWS credentials, preferably SSO/assumed role.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
npm install --global aws-cdk@2
python -m unittest discover -s tests -v
python -m compileall -q infrastructure src lambdas scripts tests
```

Use your **real** account/Region values:

```bash
export AWS_PROFILE=camcp-dev
export AWS_REGION=us-east-1
export AWS_ACCOUNT_ID=$(aws sts get-caller-identity --profile "$AWS_PROFILE" --query Account --output text)
python scripts/camcp_gate.py preflight --account "$AWS_ACCOUNT_ID" --profile "$AWS_PROFILE" --region "$AWS_REGION" --live --out evidence/preflight.json
```

`preflight` exits nonzero if CLI, Python CDK, version, or expected AWS identity requirements are not met.

## 2. CDK bootstrap — privileged, one time

From an administrator-authorized session, first review CDK bootstrap IAM/CloudFormation execution permissions and limit use to the dedicated dev account. Do not casually run the default administrator policy in production.

```bash
cdk bootstrap "aws://${AWS_ACCOUNT_ID}/${AWS_REGION}" --profile "$AWS_PROFILE"
```

CAMCP-13's deployment identity stack uses an exact OIDC subject. Only create it after confirming GitHub repository/environment subject mapping and whether the AWS account already has an OIDC provider (duplicate provider may require integration changes).

## 3. Synthesis and deployment order

Deploy in order: security -> data -> observability -> execution. The identity stack may be deployed before the others, but only after the subject and bootstrap trust review.

Generate the **plan without executing anything**:

```bash
python scripts/camcp_gate.py plan --account "$AWS_ACCOUNT_ID" --region "$AWS_REGION" --out evidence/deployment-plan.json
```

For each stack, run synth -> diff -> human review -> deploy. Example:

```bash
cdk synth CAMCP-Security-Dev -c target=security -c account="$AWS_ACCOUNT_ID" -c region="$AWS_REGION"
cdk diff CAMCP-Security-Dev -c target=security -c account="$AWS_ACCOUNT_ID" -c region="$AWS_REGION"
cdk deploy CAMCP-Security-Dev -c target=security -c account="$AWS_ACCOUNT_ID" -c region="$AWS_REGION" --require-approval broadening
```

Repeat with `(target, stack)` pairs:

1. `(data, CAMCP-Data-Dev)`
2. `(observability, CAMCP-Observability-Dev)` (supply alert/budget email only when intentionally requested)
3. `(execution, CAMCP-Execution-Dev)`

**Optional network**: run synth/diff/deploy separately with `(network, CAMCP-Network-Dev)` only after a private target requires it. No NAT by default.

**Important:** The project uses context-selected targets; do not run a blanket `cdk deploy --all` until dependency order and context behavior are examined.

## 4. Read-only post-deployment verification

```bash
python scripts/camcp_gate.py verify --account "$AWS_ACCOUNT_ID" --profile "$AWS_PROFILE" --region "$AWS_REGION" --out evidence/aws-foundation.json
```

This script checks: expected CloudFormation statuses/outputs; four DynamoDB tables (ACTIVE, on-demand, SSE-KMS enabled); PITR; and health/workflow Lambda availability. It performs read-only AWS requests and intentionally does **not** fetch table items, secrets, logs, or plaintext data. This is a partial acceptance check, not a production compliance certification.

### Additional manual acceptance tests and evidence
| Test | How | Expected | Evidence |
|---|---|---|---|
| KMS context enforcement | Invoke CAMCP-14 crypto-smoke; separately attempt unauthorized/missing encryption context using test principal | Allowed round-trip succeeds; missing/wrong context denied | Sanitized invocation result and CloudTrail request IDs |
| DynamoDB access boundary | Assume health Lambda role through approved test harness and attempt another tenant's key | `AccessDenied` | IAM principal, resource, action, timestamp (no confidential item) |
| Idempotency | Perform two conditional writes with same operation key in dev | Exactly one succeeds | Redacted conditional failure/result |
| S3 public access | Inspect bucket public access block, encryption, versioning and policies | All private/encrypted; HTTPS enforced | AWS CLI metadata output |
| EventBridge + SQS | Publish approved metadata-only WorkflowRequested event | One workflow receipt; trace ID logged | Event ID and redacted trace |
| DLQ | Deliberately send an invalid event with a test marker | Retry then DLQ, alarm changes state | Queue message count, alarm record |
| SNS | Confirm email subscriptions, test delivery through controlled alarm transition | Notification delivered | Receipt with no secrets |
| CloudTrail | Inspect management-event trail, delivery status and logging bucket | Trail actively logging | Redacted trail status |
| Cost guardrail | Verify optional AWS Budget configuration and confirmed notification email | Alert configured; not a hard spend ceiling | Budget metadata |
| No-VPC path | Confirm no private VPC stack deployed by default | No NAT/IGW fees introduced by this project | CFN stack list |
| Negative permissions | Simulate explicit IAM denies, then corroborate with live calls | Fail closed | IAM simulation + live denied action |

**Caution:** IAM Policy Simulator can differ from effective live authorization, especially KMS/resource policies. Simulator is advisory, not a substitute for real negative access tests.

## 5. Least-privilege permission matrix
| Principal | Allowed | Specifically not granted |
|---|---|---|
| CI entry role | Assume exact CDK bootstrap roles scoped to account/Region | General IAM admin by direct attached role policy |
| Health Lambda | Read fixed demo-tenant config item and write own logs | Other tenant reads, token secrets, GitHub writes |
| Workflow Lambda | Consume designated SQS queue, write own logs | GitHub credentials, arbitrary DynamoDB writes |
| Policy Lambda (future) | Its own logging and explicitly granted policy reads | Arbitrary KMS decrypt, direct SaaS calls |
| Connector Lambda (future) | Its own logging; later authorized target-specific broker | Organization-wide SaaS superuser access |
| Crypto-smoke Lambda | Context-constrained KMS Encrypt/Decrypt, own logs | General KMS key usage or unrestricted decrypt |
| Audit Lambda (future) | Own logs; later append/write approved audit sink | Modify arbitrary policy or user identity |

## 6. Threat model (initial)
| Threat | Control | Remaining gap |
|---|---|---|
| Compromised GitHub Action tries cross-repo assume role | Exact OIDC `aud` and `sub` trust; environment approval | Verify immutable-ID subject handling and existing IdP configuration |
| Overpowered CDK bootstrap execution role | Restrict and review execution policy; separate privileged bootstrap | Requires live IAM and CloudFormation diff review |
| Cross-tenant DynamoDB read | Tenant-qualified keys and scoped IAM / trusted access layer | Data keys alone do not enforce isolation; later Cedar policies |
| MCP bearer token leak in logs | Redaction and metadata-only event schemas | Must validate all future handlers and third-party SDK logging |
| Replay of GitHub side-effect message | Conditional idempotency write, unique operation id | Worker does not yet execute writes; enforce in later implementation |
| Failed queue messages silently lost | SQS DLQ + CloudWatch/SNS | Live alarm and delivery testing pending |
| Accidental stack deletion | DynamoDB/S3/KMS RETAIN and PITR/versioning | Retained resources still incur costs and require separate cleanup |
| Unexpected AWS bill | Budget thresholds and alarm | Budgets do not automatically cap spending |

## 7. Rollback and teardown

On a failed create/update, inspect CloudFormation stack events and CDK diff. For rollback of infrastructure changes, prefer a reviewed CDK revert and redeployment, not manual edits. Do not automatically delete data-bearing stacks.

Potential teardown order, **only after backups/data disposition approval**:
1. Execution
2. Optional network (if deployed and no targets attached)
3. Observability (retain audit trail objects and ensure alternate audit available)
4. Data (tables/buckets retained; verify and account for orphan resources)
5. Security (KMS keys retained; do not delete until all encrypted objects are retired)
6. Deployment identity (only after disabling relevant CI workflows)

Use `cdk diff`/CloudFormation change sets before destructive operations. **This package contains no automatic teardown command.** Retained resources may remain billable and impede redeployments with fixed names. Coordinate deletion of retained data and KMS keys separately.

## 8. Handoff to CAMCP-2/3

Produce an environment handoff document containing: verified account and Region, deployed stack ARNs and output names, trust boundaries, KMS and table/bucket references, log group and SNS details, runtime role ARNs, CI role ARN and exact OIDC trust constraints, policy/routing open items, and evidence links. **Do not put credentials or tokens in the handoff**.

CAMCP-2 will add Entra OIDC issuer/audience/user permissions. CAMCP-3 will add AgentCore Gateway. Neither is deployed in this epic. A real GitHub MCP authorization test belongs to later integration epics.
