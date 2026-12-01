# CAMCP-41 — Managed Cedar policy, with explicit observation and promotion

**Stage:** implementation and offline validation, **not** live acceptance.

## Outcome

Create one opt-in AgentCore Policy Engine, associate it with the existing Entra JWT Gateway in `LOG_ONLY`, author one Cedar policy permitting *only* `CAMCPDemo___whoami` and `CAMCPDemo___gateway_status` to OAuth users on that exact Gateway, validate it using the AWS-generated tool schema, and stage a deliberate `ENFORCE` promotion. The interceptor (CAMCP-29/30/32) **must remain active regardless of Cedar mode**.

This Cedar policy is **not** the comprehensive Agent II Python evaluator. It does **not** understand E1–E9 classification, Graph current role assignments, emergency deny, inference routes, or obligations. Those checks remain at trusted execution boundaries. No unapproved agents, models or privileged tools are exposed.

**Critical distinctions:**
- **Gateway engine mode `LOG_ONLY`**: ALL engine decisions are advisory; even policy-level `ACTIVE` cannot deny. The original interceptor must enforce the request.
- **Policy enforcement mode `ACTIVE`**: participates only when engine is `ENFORCE`.
- **Gateway engine mode `ENFORCE`**: real allow/deny decisions, implicit default deny for tools not covered by a permit. A separate `forbid` policy overrides all permits.
- `tools/list` is a meta-action with no tool input context; tool discovery is not proof a subsequent call is authorized.
- Policy applies to MCP tools. AgentCore Policy does **not** automatically govern MCP resource/prompt read methods. Existing interceptor still checks incoming MCP methods.

## Trust/data flow

`Entra JWT -> AgentCore CUSTOM_JWT -> mandatory CAMCP-29/30/32 REQUEST interceptor -> AgentCore Cedar tool check -> named Lambda GatewayTarget`.

For data-classified inference and asynchronous jobs, use *independent* CAMCP-35–40 trusted policy/obligation/worker checks and network and IAM enforcement. Do not convert policy fingerprints or offline evaluations into credentials.

## Seven teaching gates

### Gate 01 — Prerequisite security proof

Collect and review the AWS/Entra evidence for CAMCP-27 through CAMCP-33. At minimum prove approved OAuth PKCE caller, correct issuer/audience, mandatory interceptor installed, current Graph roles, strong Dynamo revoke, scoped demo Lambda invocation, sanitized logs and direct IAM bypass denial. If not done, `BLOCKED`—do **not** attach policy to a live target.

### Gate 02 — Offline policy compilation

```bash
python -m unittest discover -s tests -q
python -m scripts.camcp41_cedar --gateway-arn arn:aws:bedrock-agentcore:us-east-1:123456789012:gateway/REPLACE_GATEWAY_ID --out evidence/camcp41-offline.json
```

Evidence is **OFFLINE_STATIC_POLICY_PLAN**. Check the exact two action names, `AgentCore::OAuthUser` principal type, specific gateway resource, and SHA-256 digest. The offline compiler is *not* a Cedar parser and cannot validate against AWS's live generated tool schema.

### Gate 03 — CDK plan (`LOG_ONLY`)

Confirm all CAMCP-32 context and credentials required in `docs/CAMCP-32.md`, plus:

```bash
cdk diff CAMCP-GatewayAuth-Dev \
  -c target=gateway-auth -c account=123456789012 -c region=us-east-1 \
  -c entra_tenant_id=TENANT_GUID -c entra_api_client_id=API_APP_GUID \
  -c enable_interceptor=true -c approved_clients=CLIENT_GUID \
  -c enable_freshness=true -c graph_secret_arn=SECRET_ARN \
  -c gateway_sp_id=GATEWAY_SP_GUID -c reader_role_id=GUID \
  -c developer_role_id=GUID -c admin_role_id=GUID \
  -c attach_demo_target=true -c confirm_target_attachment=CAMCP-31-REVIEWED \
  -c enable_tool_policy=true -c confirm_tool_policy=CAMCP-32-REVIEWED \
  -c enable_cedar_policy=true -c cedar_mode=LOG_ONLY
```

The stack will add one `AWS::BedrockAgentCore::PolicyEngine` and one `AWS::BedrockAgentCore::Policy`, and attach the engine to the existing `AWS::BedrockAgentCore::Gateway` in `LOG_ONLY`. Check **no deletion** of the interceptor, JWT authorizer, target, revocation check or existing Lambda permissions. **Never** run CDK with omitted security flags for an existing Gateway: omission can remove configuration.

### Gate 04 — Policy-engine IAM inspection

On the Gateway execution role review exact-scoped `GetPolicyEngine` against engine ARN and `AuthorizeAction` and `PartiallyAuthorizeActions` against *both* engine and exact Gateway ARN. Review control-plane rights separately: only authorized deployers can call `UpdateGateway`, because that permission could replace `ENFORCE` with `LOG_ONLY` or remove the engine. No wildcard Lambda invokes, no public policy mutations.

### Gate 05 — Live schema and observation

Only after Gate 01–04 evidence, stage `cdk deploy` using **the same flags**. Wait for policy `ACTIVE` status and check AWS Cedar validation status. Execute current CAMCP-33 approved and denied test identities (including wrong azp, revoked user, missing role, malformed tool arguments, unknown tool, direct Lambda). Capture sanitized Policy decision traces and intercept-deny evidence; no bearer tokens/PII/payloads. Any mismatch => rollback/stop.

A `LOG_ONLY` policy that reports `DENY` while an interceptor already denied a request does **not** demonstrate that Cedar enforcement denied it. The Gateway engine must be switched to ENFORCE and independently observed to prove that.

### Gate 06 — Manual controlled promotion to `ENFORCE`

Require security reviewer approval, live schema confirmation, successful canary evidence and a controlled change window. CDK guard requires both:

```bash
-c cedar_mode=ENFORCE \
-c confirm_cedar_enforce=CAMCP-41-ENFORCE-REVIEWED \
-c cedar_canary_evidence=reviewed:CAMCP-41-CANARY-123
```

**These are review flags, not proof**. Keep `enable_cedar_policy=true` and **all earlier flags**, compare `cdk diff`, and have an independent reviewer confirm the actual canary evidence. Expect a brief fail-closed interval if policy creation/activation and Gateway mode transition overlap; avoid live workload until status is confirmed. Verify two demo calls succeed for authorized callers and unknown tool/invalid client/revoked role fail. Remove permissions to `UpdateGateway` from untrusted deploy roles.

### Gate 07 — Resilience, rollback and student defense

Exercise deliberately absent/wrong action, new unapproved GatewayTarget, policy-engine outage, missing IAM permission and policy status transitions. Record the difference between Gateway `LOG_ONLY` and policy `LOG_ONLY`, and measure denial and policy propagation timing. **Rollback** must not silently change the engine to `LOG_ONLY` and thereby admit tools: use a reviewed target-off/interceptor-deny maintenance posture, keep authorizer/interceptor intact and verify before re-enabling. Document costs, policy evaluation latency, CloudWatch storage and operator ownership.

## Acceptance ledger

| Case | Required result | Local evidence | Live evidence |
|---|---|---|---|
| Two named tools in Cedar permit | Exact actions | Offline plan | AWS schema validated |
| Unknown tool | Implicit deny | Static rule | ENFORCE denied |
| Wrong client `azp` | Interceptor deny | Prior simulated tests | Live denied |
| Removed Entra role | Interceptor deny | Prior simulated tests | Live denied |
| Missing Dynamo or Graph | Fail closed | Prior simulated tests | Live denied |
| Gateway's policy evaluation IAM | Scoped engine + gateway | CDK source check | IAM simulator/review |
| Direct Lambda invocation | Denied unprivileged | Pending | Live denied |
| Async queued replay | Denied worker | Reference only | BLOCKED pending production worker |
| Classification/egress bypass | Blocked protected executor | Reference only | BLOCKED pending production egress |
| Reviewer signoff | Signed evidence | NOT_RUN | NOT_RUN |

## Security review handoff

- Agent II E1–E9 routing, obligations and classification do not fit into the current two zero-argument MCP tool Cedar rules. Model routing policy is enforced by trusted executor and IAM/network, not policy tags invented by the agent.
- Organization-wide permissions must prevent direct invocation of target Lambda by untrusted identities.
- Use live AWS schema validation for the exact Gateway, never trust static examples or a local regex as formal Cedar validation.
- Cross-account policy engine and governance changes require independent change review.

Authoritative docs:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-schema-constraints.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-policy.html
- https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-bedrockagentcore-policyengine.html
