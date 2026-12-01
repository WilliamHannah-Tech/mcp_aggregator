# CAMCP-30 — Live entitlement and emergency revocation

## Scope and safety

This stage connects CAMCP-25 to CAMCP-29's REQUEST interceptor. Every request validates a signed Entra user JWT, checks a DynamoDB emergency deny marker using a **strongly consistent read**, then intersects signed token roles with current Entra app-role assignments. Normal entitlement role cache = 30 seconds; non-ping operations force a fresh Graph read. `tools/call` **remains denied unconditionally**. Do not attach a GatewayTarget.

Graph assigned-role replication may lag. The 30-second cache is **not** a guarantee of 30-second revocation. For emergencies, activate the deny marker independently of Microsoft Graph and test end-to-end.

## GATE 01 — Entra permissions

Create a dedicated single-tenant confidential app for read-only Microsoft Graph access. Admin-consent `Directory.Read.All` only if tenant review approves; consider a curated privileged entitlement service instead for production. Put the client ID and secret in an AWS Secrets Manager secret (`{ "client_id": "...", "client_secret": "..." }`) encrypted using the account default AWS managed Secrets Manager KMS key. Do not put the secret in CDK context, GitHub, source files, SQS, or logs. The Lambda role gets `GetSecretValue` only on the selected ARN. If using a customer-managed KMS key, grant precisely scoped decrypt permissions separately.

**Graph integration:** `GET /users/{oid}/appRoleAssignments?$count=true`, `ConsistencyLevel: eventual`, filter `resourceId` to the Gateway Enterprise Application object ID and map exact appRoleId GUIDs; supports direct group assignments per Graph documentation. Unexpected app role IDs, malformed assignments, pagination errors, HTTP/network failures => deny. The code pins Graph to `https://graph.microsoft.com/v1.0` and does not accept arbitrary URL hosts. Dedicated app uses OAuth2 client-credentials flow; not forwarded Entra end-user token.

## GATE 02 — Deploy revocation registry

```
cdk synth CAMCP-Revocation-Dev -c target=revocation -c account=123456789012 -c region=us-east-1
cdk diff CAMCP-Revocation-Dev -c target=revocation -c account=123456789012 -c region=us-east-1
cdk deploy CAMCP-Revocation-Dev -c target=revocation -c account=123456789012 -c region=us-east-1
```

Table `camcp-dev-revocations` uses PAY_PER_REQUEST, PITR, AWS managed at-rest encryption, RETAIN and **NO TTL**. Primary keys `pk=TENANT#<tenant_guid>`, `sk=USER#<user_oid>`. Read-only Lambda IAM gets `dynamodb:GetItem` and tenant `LeadingKeys`; only separate authorized security operators can update the table. Never let public MCP users update revoke state.

## GATE 03 — Build interceptor asset

```
python -m scripts.build_camcp29_asset
python -m unittest discover -s tests -v
```

Rebuild the asset **after** applying CAMCP-30 source updates. Lambda does not run in the isolated CAMCP-18 VPC; it must reach Microsoft endpoints. Budget for Graph throttling and Secrets Manager reads. AWS Lambda Python managed-runtime SDK includes boto3; vendor a pinned boto3 for production reproducibility.

## GATE 04 — Opt-in CDK update

```
cdk synth CAMCP-GatewayAuth-Dev -c target=gateway-auth -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=<TENANT_GUID> -c entra_api_client_id=<API_CLIENT_GUID> \
  -c enable_interceptor=true -c approved_clients=<TEST_CLIENT_GUID> -c enable_freshness=true \
  -c gateway_sp_id=<GATEWAY_ENTERPRISE_APP_OBJECT_GUID> -c reader_role_id=<ROLE_GUID> \
  -c developer_role_id=<ROLE_GUID> -c admin_role_id=<ROLE_GUID> \
  -c graph_secret_arn=<SECRET_ARN>
```

Repeat the exact context for `cdk diff` and `cdk deploy`; omission of `enable_freshness=true` on a later deployment would remove live checks! Require deployment pipeline policy enforcement to prevent this downgrade. Inspect CloudFormation output, Lambda permissions, Graph secret ARN, KMS, and Gateway interceptor attachment. CDK context only receives the **secret ARN**, not secret bytes.

## GATE 05 — Offline tests

```
python -m unittest discover -s tests -v
```

Simulate fresh roles, stale JWT, emergency deny, Graph outage, DynamoDB outage, wrong tenant, malformed Graph nextLink, and denied `tools/call`. Verify no token, headers or secret in output and logs.

## GATE 06 — Live acceptance

Use approved test identities and a harmless target-free Gateway. Confirm: (1) valid signed role + live role allows `tools/list`; (2) remove live role, check denial after Graph reflects removal; (3) emergency deny stops discovery on subsequent request; (4) a DynamoDB read fault denies; (5) Graph unauthorized/outage denies; (6) signed JWT remains valid but permission revoked; (7) `tools/call` always denied; (8) no bearer/token/user secret in CloudWatch. Use CloudTrail and operator evidence without PII. Confirm no targets attached and Lambda direct invoke restrictions. Require security reviewer sign-off.

## GATE 07 — Asynchronous and future work

Do not serialize `VerifiedPrincipal` into SQS and trust it on replay. Attach trusted re-auth and revocation check to every eventual tool execution, including EventBridge/SQS retries, Step Functions and delegated MCP calls. Client token expiration and user absence must be handled with a separately reviewed identity-delegation model. Per-tool policy and Cedar integration are CAMCP-32/CAMCP-7.

## Recovery

Emergency deny record should remain retained. Do not run teardown automatically. Keep `enable_interceptor=true` and `enable_freshness=true` in all subsequent Gateway deployments; reverting to CAMCP-29 without those flags removes live entitlement enforcement (though tools/call remains denied in the current code). Use a change-controlled CDK deployment and inspect diffs.

Docs: https://learn.microsoft.com/en-us/graph/api/user-list-approleassignments?view=graph-rest-1.0 ; https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html
