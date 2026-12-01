# CAMCP-13 deployment runbook

**Scope:** dev account, `us-east-1`, CDK bootstrap + one-time GitHub OIDC entry role. No AWS resources have been provisioned by this repository until an authorized operator runs these commands.

## Preconditions
- AWS account with approved administrative bootstrap identity, AWS CLI v2, Node.js 22, Python 3.12, CDK v2 CLI.
- Verify current account with `aws sts get-caller-identity --profile camcp-dev`.
- Select GitHub repository and verify its *actual* OIDC `sub` claim. New GitHub repositories may use immutable repository IDs. Do not guess the `sub` claim or use `repo:owner/*`.
- Existing GitHub OIDC provider? Do not deploy a duplicate IAM provider. Import/reuse provider via CDK or manually adjust the stack before deployment.

## 1. Prepare dependencies
```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
npm install --global aws-cdk@2
```

## 2. One-time privileged CDK bootstrap
Bootstrap is an **administrator-controlled** operation. Do not run `cdk bootstrap` from GitHub Actions.

```bash
export AWS_PROFILE=camcp-dev
export AWS_ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export AWS_REGION=us-east-1
cdk bootstrap "aws://${AWS_ACCOUNT_ID}/${AWS_REGION}" --profile "$AWS_PROFILE"
```

**Security gate:** The default CDK bootstrap CloudFormation execution role is commonly highly privileged. Before granting CI deployments, restrict its CloudFormation execution permissions to the project-approved policy set and review its trust chain. For production use a separate controlled bootstrap template or policy tailored to deployed services. This starter does **not** assert that bootstrap defaults are least privilege.

## 3. Create GitHub entry role (administrator-only)
```bash
export GITHUB_OIDC_SUBJECT='repo:OWNER/REPO:ref:refs/heads/main'
cdk synth CAMCP-DeploymentIdentity-Dev -c account="$AWS_ACCOUNT_ID" -c region="$AWS_REGION" -c github_subject="$GITHUB_OIDC_SUBJECT"
cdk deploy CAMCP-DeploymentIdentity-Dev -c account="$AWS_ACCOUNT_ID" -c region="$AWS_REGION" -c github_subject="$GITHUB_OIDC_SUBJECT" --profile "$AWS_PROFILE"
```

Note: If workflow uses a GitHub Environment, its `sub` may be `repo:OWNER/REPO:environment:dev`; newer repositories may instead use immutable IDs. The **same exact subject** must be configured in the role trust and GitHub workflow. The environment must use required reviewers and branch protection as applicable. The `deploy.yml` workflow uses `environment: dev`, so configure `GITHUB_OIDC_SUBJECT` for its real environment-specific token subject, not the branch-only example above.

## 4. Configure GitHub repository environment `dev`
Set environment variables `AWS_ACCOUNT_ID`, `AWS_REGION`, `AWS_ROLE_ARN`, and `GITHUB_OIDC_SUBJECT`. `AWS_ROLE_ARN` comes from the stack's `GithubActionsRoleArn` output; it is not a secret. Configure environment protection rules and allowed deployment branches.

Run the manual `Deploy CAMCP dev CDK` workflow to verify short-lived OIDC auth and synthesis. It deliberately does not deploy a stack from CI until the bootstrap execution policy has been hardened and a future implementation stack is ready.

## 5. Tests
```bash
pytest -q
python -m compileall -q infrastructure
cdk synth CAMCP-DeploymentIdentity-Dev -c account=123456789012 -c region=us-east-1 -c github_subject='repo:OWNER/REPO:environment:dev'
```

## Rollback
Disable the GitHub workflow/environment first, revoke trust (remove the OIDC role), and only then remove the identity stack after reviewing consumers. Do not remove `CDKToolkit` until all dependent CDK stacks and assets have been decommissioned. Never automate destructive teardown against production.
