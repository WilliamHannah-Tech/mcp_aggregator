# CAMCP-58 / CAMCP-6 GitHub Remote MCP epic handoff

## Delivered at source level

- CAMCP-51: official read-only endpoint, tool catalog and schema fingerprint review.
- CAMCP-52: exact registry/provider/GatewayTarget trust and OAuth binding.
- CAMCP-53: locally SDK-validated, review-only deployment request; protected admission not wired and no cloud deploy.
- CAMCP-54: target state and tool-sync drift reconciliation; no live synchronization.
- CAMCP-55: per-user, per-tenant consent and credential association contract; no real token retrieval.
- CAMCP-56: exact repository, path, ref and tool argument restrictions; not a real GitHub read.
- CAMCP-57: 22-case live acceptance ledger, all NOT_RUN; 20 synthetic adversarial cases.
- CAMCP-58: unified seven-gate operations runbook, 100-point individual defense, 16 operator controls and structural handoff script.

## Production release blockers: none resolved by running source tests

1. **Live AWS:** actual deployed AgentCore Gateway, strongly consistent IAM-scoped registry, admin writer, exact GatewayTarget attachment, Cedar/Agent II ENFORCE, CloudTrail, CloudWatch, KMS, budget, TLS egress and policy bypass test.
2. **Real Entra:** signed issuer/audience/azp validation, current Graph role, emergency deny and measurable revocation at dispatch/retry.
3. **Real OAuth:** approved GitHub OAuth App, provider client credentials stored safely, unique AgentCore Identity callback and separately pinned `defaultReturnUrl`, per-user consent and validated vault binding; no Entra passthrough or service fallback.
4. **Actual GitHub remote MCP:** authorized `tools/list` for real approved read-only endpoint, signed catalog approval, drift quarantine, controlled sync and scoped qualified tool permissions.
5. **Repository policy:** actual GitHub repo permission denial independently of narrower enterprise policy; exact path/ref checks enforced by production request adapter; never assume `readOnlyHint` or `/readonly` is repository policy.
6. **Execution resilience:** no direct target bypass; no unauthorized new tools after sync; SQS idempotency and execution-time reauthorization; bounded redacted log/audit and non-public-network egress.
7. **Security acceptance:** all 22 CAMCP-57 live cases, all 16 CAMCP-58 operator controls, reviewer signature and cryptographically verified external evidence; original manifest checker never certifies them.

## Stage gates and dependency on CAMCP-1–5

CAMCP-6 cannot be deemed operational merely because CAMCP-50 or earlier epics have complete source. Many prior 18-gate records remain NOT_RUN. Before any externally reachable MCP target is enabled, the security owner must verify the inbound IAM/Entra auth pipeline, outbound isolated identity vault, tool policy ENFORCE and same-tenant registry in actual AWS. Use source-only mode in classrooms without verified live controls.

## Safe next step

1. Designate AWS DEV account owner, restricted integration operator, separate registry admin, Entra admin, GitHub OAuth App owner and independent security reviewer.
2. Make separate live-environment evidence record for the 22 GitHub gates; do not overwrite sample offline evidence.
3. Perform reviewed installation; only then run real two-user GitHub repo read/deny checks and catalog drift tests.
4. Fill the 16 operational controls with real evidence and reviewer references; rerun checker; independently authenticate references and signatures.
5. Leave CAMCP-6 and CAMCP-58 open in Jira until deployment plus security acceptance actually occurs.

**Risk reminder:** offline `REVIEW_ONLY` permits no tool execution. An operator filled all PASS fields does not create a secure production system.
