# CAMCP-17 — Lambda execution baseline and asynchronous messaging

## Scope

The stack `CAMCP-Execution-Dev` adds a fixed-tenant health Lambda, a private EventBridge custom bus, a rule scoped to `camcp.execution` / `WorkflowRequested`, an encrypted SQS queue and DLQ, and an SQS worker Lambda. This is a platform smoke test, **not yet a full MCP executor or policy-enforcing service**. The GitHub integration is not enabled here.

## Dependencies

Deploy `CAMCP-Data-Dev` (config table) and `CAMCP-Observability-Dev` (SNS alerts topic) first. Existing stack names are referenced by deterministic resource names; CDK cannot enforce cross-stack deployment order because these are imported resources. Identity and security foundations are independent. Need operator permission to invoke Lambda and publish to EventBridge for tests; those rights are not granted to application runtime roles.

## Architecture

`EventBridge custom bus -> narrowly matched rule -> SQS queue -> Lambda worker` with `maxReceiveCount=3 -> SQS DLQ`. The worker returns `batchItemFailures` and logs sanitized metadata only. EventBridge is *not* public ingress: AWS IAM must explicitly authorize PutEvents on the custom bus. SQS guarantees at-least-once delivery; CAMCP-15's idempotency table must be integrated before executing write side effects.

## Install, synth, deploy

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
cdk synth CAMCP-Execution-Dev -c target=execution -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-Execution-Dev -c target=execution -c account=123456789012 -c region=us-east-1
cdk deploy CAMCP-Execution-Dev -c target=execution -c account=123456789012 -c region=us-east-1 --require-approval broadening
```

Replace the account ID. Deploy data and observability first; check SNS subscription confirmation separately.

## Smoke tests (authorized operator)

Create the **non-sensitive** fixed tenant config record first:

```bash
aws dynamodb put-item --table-name camcp-dev-config --item '{"pk":{"S":"TENANT#demo"},"sk":{"S":"CONFIG#health"},"status":{"S":"ready"}}' --condition-expression 'attribute_not_exists(pk) AND attribute_not_exists(sk)' --region us-east-1
aws lambda invoke --function-name camcp-dev-health-executor --payload '{}' --cli-binary-format raw-in-base64-out /tmp/camcp-health-result.json --region us-east-1
cat /tmp/camcp-health-result.json
```

For the queue pipeline:

```bash
aws events put-events --entries '[{"EventBusName":"camcp-dev-workflows","Source":"camcp.execution","DetailType":"WorkflowRequested","Detail":"{\"tenant_id\":\"demo\",\"correlation_id\":\"smoke-001\"}"}]' --region us-east-1
```

Observe worker's CloudWatch log group `/aws/lambda/camcp-dev-workflow-executor`. Test retry by providing detail `"test_mode":"force_retry"`, wait for at least three receives and verify the message arrives in `camcp-dev-workflow-dlq`. Do **not** run this injection in a production system. Review the DLQ alarm, the SNS topic subscriber confirmation and event age metrics.

### Negative verification

- Verify worker cannot call `secretsmanager:GetSecretValue` or read config from DynamoDB; no rights are granted.
- Invoke health Lambda with a client-controlled tenant ID and verify it still reads only `TENANT#demo`.
- Confirm the health role cannot read a different tenant key: IAM `dynamodb:LeadingKeys` condition is limited to `TENANT#demo`.
- Publish an EventBridge event with another source; verify the rule doesn't route it to the queue.
- Confirm no public API endpoint is exposed.
- Ensure the failure test never logs event detail, prompt, credentials or full messages.

## Production boundaries and follow-up

- **No data-plane authorization yet**: EventBridge/IAM is the ingress boundary in this stage. Later CAMCP-7 will enforce user, role, classification and tool policies before any real action.
- **No idempotency write on this skeleton**: processing has no side effect beyond logging; integrate CAMCP-15 conditional write before real GitHub operations.
- **Potential concurrency scaling**: worker limit is intentionally low for cost and to avoid runaway tests.
- **Encrypted queues**: SQS-managed keys, not CMK; this intentionally does not require service KMS grants. Evaluate CMK when required by security classification.
- **Log structure**: only event_type, tenant_id and correlation_id are emitted. Future integration should use shared observability scrubber/contract and must never log raw payloads.
- The event source mapping requires queue visibility timeout >= six times Lambda timeout. At 120 sec and 15 sec, this is satisfied.
- Cloud deployment and alarm functionality are not established until AWS-backed tests are run.
