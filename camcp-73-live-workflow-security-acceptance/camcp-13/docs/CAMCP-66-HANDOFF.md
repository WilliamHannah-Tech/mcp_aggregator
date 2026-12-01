# CAMCP-7 Cedar security source-development handoff

**Completed source stories:** CAMCP-59, CAMCP-60, CAMCP-61, CAMCP-62, CAMCP-63, CAMCP-64, CAMCP-65, CAMCP-66. **Incomplete live security acceptance:** all 26 CAMCP-65 live tests and 20 CAMCP-66 operator controls remain `NOT_RUN` in the distributed evidence templates. Leave Jira story and parent epic open for deployment validation.

The high-level release criterion is intersection of Entra verified identity, current Graph role, Cedar exact qualified Gateway tool `ENFORCE` decision, enterprise repo/path/ref approval, GitHub delegated principal permissions, and distinct one-time human approval for privilege. Never use source-level `REVIEW_ONLY` or receipt digests as execution permits.

## Handoff owners

- IAM/Gateway administrator: separate update privileges and execution role, preserve target and engine mode.
- Identity administrator: verify issuer/audience/signature, per-user consent, current emergency deny and credential vault isolation.
- Cedar policy owner: obtain live tools/list, validate against AWS-generated schema, review all semantic findings and deny canaries.
- Repository owner: approve exact owner/repo/path/ref and GitHub account permissions.
- Approval-service owner: independent human MFA, role separation, one-operation nonce, durable atomic claim, immutable signed audit.
- Runtime operator: reauthorize right before every synchronous call and queue attempt, block direct target bypass and stale ALLOW cache.
- Security reviewer: inspect original AWS/Entra/GitHub/Dynamo/SQS evidence and actual signatures; verify incident containment and rollback.
- Instructor: score students individually against eight-category 100-point rubric and twenty oral questions.

## Runbook order

1. Verify DEV/STAGING environment budgets and authorized test users.
2. Inspect actual Gateway and target MCP schemas and policy engine IAM.
3. Run strict Cedar schema and semantic validation; fix all findings.
4. Record `LOG_ONLY` allow/deny observations, separately from real enforcement.
5. Obtain independent release approval; restrict and audit `UpdateGateway`.
6. Confirm actual `ENFORCE` and 26 end-to-end negative and positive live tests, plus 20 operator controls.
7. Confirm direct bypass, async retry, user revocation, incident monitoring, rollback and evidence authenticity.
8. Grade and review individual student architecture defenses; record outcomes separate from production signoff.

## Hard release blockers

No actual Cedar parser/schema validation, policy engine mode update, live IAM/Entra/Graph/GitHub permission calls, durable approval issuer/CAS testing, outbound Gateway execution or queue worker replay testing is performed by CAMCP-66. The live ledger cannot authenticate submitted signatures and cannot declare a production environment secure. Approvals and status remain human-controlled; code cannot grant them.
