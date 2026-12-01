# CAMCP-14: IAM + KMS security foundation

## Deployment boundaries

- CAMCP-13 identity stack establishes the entry identity for authorized CI, not a security guarantee of the CDK bootstrap execution role. Review and restrict CloudFormation execution permissions separately.
- CAMCP-14 deploys `CAMCP-Security-Dev`: a retained, rotation-enabled customer-managed symmetric KMS key; five distinct future/smoke Lambda execution roles with explicit log-stream-only permissions; a crypto smoke Lambda.
- Future identity, policy, connector, and audit Lambda roles receive **no KMS crypto grants** by default.
- The smoke Lambda can only encrypt/decrypt using `alias/camcp-dev-data` and encryption context `camcp:purpose=smoke`.
- Both role identity permissions and explicit key resource policy restrict the smoke crypto operations, though KMS IAM enablement through the default root key policy means **the account's other authorized IAM principals may still be granted permissions by administrators**. This is not account-wide isolation.

## Operator commands

From the repository root with a provisioned AWS account and CDK v2:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m compileall -q infrastructure lambdas tests
cdk synth CAMCP-Security-Dev -c target=security -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-Security-Dev -c target=security -c account=123456789012 -c region=us-east-1
cdk deploy CAMCP-Security-Dev -c target=security -c account=123456789012 -c region=us-east-1 --require-approval broadening
aws lambda invoke --function-name camcp-dev-crypto-smoke --payload '{}' /tmp/camcp-smoke.json
cat /tmp/camcp-smoke.json
```

Deploy only after the CDK bootstrap is configured and the required change has been reviewed. The literal account ID is a placeholder. Use an authorized AWS CLI profile or temporary STS credentials.

### Negative authorization tests

1. The smoke function should succeed with the fixed context `camcp:purpose=smoke`.
2. Under the smoke role, `kms:Decrypt` without the required context or with any other context must be denied. The current Lambda does not expose arbitrary context selection; use a dedicated authorized test harness that assumes this role or an isolated test function to verify the policy.
3. Identity, policy, connector, and audit roles must not possess key encrypt/decrypt grants in this baseline.
4. Verify no wildcard `kms:*`, `iam:*`, or `AdministratorAccess` grants in synthesized runtime role policies.
5. Verify IAM role names, log retention and KMS retention/rotation with deployed CloudFormation and IAM APIs.

## Threat model notes

- Avoid KMS key policies that expose key material across tenants. Later multi-tenant deployments will need explicit isolation; a single shared development CMK is not proof of tenant isolation.
- A key policy can provide access to the account principal, enabling IAM delegation. Restricting one runtime role does not restrict the administrator or all other principals in the AWS account.
- KMS encryption contexts are non-secret and logged; do not include tokens, emails, or personal data in them.
- KMS key aliases are account/region scoped. A second deployment in the same account/region with the same aliases/named roles will conflict; use separate accounts for environments or parameterize names before expansion.
- Use distinct KMS grants per actual storage integration in CAMCP-15; do not preemptively give S3/DynamoDB workers cryptographic privileges.
- KMS key retention prevents accidental crypto-shredding, but cleanup requires deliberate operator action and may incur costs.

## Handoff / exit gate

Local compile/tests are necessary, not sufficient. Mark CAMCP-14 done only after successful `cdk synth`, reviewed `cdk diff`, authorized deployment, positive + negative KMS tests, and IAM inspection in the dev account.
