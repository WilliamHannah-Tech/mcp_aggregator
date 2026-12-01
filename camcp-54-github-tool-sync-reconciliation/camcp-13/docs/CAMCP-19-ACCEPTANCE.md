# CAMCP-19 acceptance evidence checklist

## Local source gate
- [ ] `python -m unittest discover -s tests -v` success
- [ ] `python -m compileall -q infrastructure src lambdas scripts tests` success
- [ ] CDK Python dependency installed and `cdk synth` passes for each selected stack
- [ ] `cdk diff` reviewed; IAM changes approved
- [ ] Documented account, Region, bootstrap permissions and OIDC subject

## AWS deployment gate
- [ ] CloudFormation stack statuses completed for security/data/observability/execution
- [ ] KMS smoke positive and negative encryption-context tests
- [ ] DynamoDB PITR/SSE/conditional write tests
- [ ] S3 versioning, TLS, SSE-KMS and public access verified
- [ ] Lambda positive config access and negative tenant access tests
- [ ] EventBridge -> SQS -> Lambda -> DLQ/alarms tests
- [ ] CloudTrail management-event delivery verified
- [ ] SNS subscription confirmed and alarm routed
- [ ] Cost budget email verified, if enabled
- [ ] Evidence scrubbed of secrets; retained artifact paths recorded
- [ ] Rollback and teardown review documented

## Status
**Not complete** until both local synthesis and live AWS deployment gates pass. Do not mark prior CAMCP-13–18 stories done solely because source ZIPs exist.
