# CAMCP-4 — Agent II policy foundation (Gates 01–08)

**Status:** source-only reference model. No live AWS/Entra/Cedar policy attachment, model invocation, or tool execution. All exercises are simulated. **Do not accept client-supplied identity / classification as authoritative.**

## Mission
Provide a deterministic authorization-and-routing policy decision point for enterprise model calls, backed by Pydantic v2 strict contracts. Agent II supplements (does not supersede) CAMCP-24/25 identity and CAMCP-32 method/tool policy. Downstream SaaS permission and egress enforcement remain independent.

## Canonical enums
- `AIRoute`: `EXTERNAL_FM`, `COMPANY_CLOUD_LLM`, `COMPANY_ONPREM_LLM`
- `RoutingStatus`: `SELECTED`, `BLOCKED`, `NO_VIABLE_ROUTE`, `NULL`
- `FallbackStrategy`: `NONE`, `NEXT_VIABLE`
- `PolicyEffect`: `ALLOW`, `DENY`, `RESTRICT`, `INDETERMINATE`
- `UserRoutePreference`: `ORGANIZATION_DEFAULT`, `COMPANY_ONLY`, `ONPREM_ONLY`
- `DataClassification`: E1 through E9; **E7 company-managed inference only; E8/E9 company on-prem only.** These are project-specific classification semantics and must be signed off by the data governance owner.

## Evaluation
1. Establish verified Entra principal and **current** effective roles through CAMCP-24/25, with emergency revocation read. Do not directly deserialize a user-supplied request as verified identity.
2. Establish authoritative classification and the requested tool/capability; reject unsupported tools/capabilities and role/tool mismatches.
3. Intersect organization-approved routes, classification routes, user preference, available authorized providers.
4. If explicit preferred route is missing, block unless fallback strategy is NEXT_VIABLE, in which case select deterministic next viable route.
5. Return a decision containing version, effect, status, selected route, reason and obligations. `RESTRICT` never permits execution until each obligation is enforced; `INDETERMINATE` is fail-closed.
6. Enforce route egress and credentials on the target execution boundary; a route decision by itself does not prevent an agent from calling disallowed networks.
7. Log sanitized decision identifiers, reason code, version and obligations; exclude prompts, OAuth tokens and raw data.

## Student lab gates
- **Gate 01:** Explain threat model: JWT authenticity ≠ current entitlement ≠ tool authorization ≠ data egress.
- **Gate 02:** Install requirements in an isolated environment; run existing regression tests.
- **Gate 03:** Inspect immutable Pydantic models and canonical enums, including negative validation.
- **Gate 04:** Run `python -m scripts.camcp4_policy_demo --out evidence/camcp4-offline.json`.
- **Gate 05:** Prove E7 cannot use EXTERNAL_FM; E8 and E9 cannot leave company on-prem; replay with missing on-prem provider.
- **Gate 06:** Prove DENY, RESTRICT, INDETERMINATE cannot authorize a downstream operation without satisfied obligations.
- **Gate 07:** Propose a live integration adapter with request-bound verified principal, authoritatively classified data, immutable policy version, and audited decision. Do NOT attach model or MCP write targets in this gate.
- **Gate 08:** Architecture defense: show what must be enforced by AgentCore Policy/Cedar, IAM, network egress, and each downstream provider.

## Deployment and operator acceptance gates
- Implement production policy storage, provenance/version validation and signed policy deployment.
- Bind policy decisions to Entra/CAMCP-24/25 trusted identities, source data labels, request correlation IDs, tool ARN and parameters.
- Attach a real AgentCore Policy Engine to Gateway only after validating generated Cedar schemas and grants. Start with LOG_ONLY for comparison **only while other mandatory enforcement remains active**; LOG_ONLY alone does not block unwanted calls. Switch to ENFORCE after live negative tests.
- Grant the Gateway role `bedrock-agentcore:GetPolicyEngine`, `bedrock-agentcore:AuthorizeAction`, `bedrock-agentcore:PartiallyAuthorizeActions` on exact relevant resource ARNs. Review resource management permissions separately.
- Protect the async/SQS path with independent policy authorization, current role checks and idempotency; Gateway policy cannot protect direct queue invocation.
- Test E7/E8/E9 with intentionally disallowed providers and direct network egress probes; verify deny even if agent requests a fallback.
- Emergency kill-switch and fail-closed behavior required on every route selection.
- Collect redacted CloudWatch policy decisions and reviewer signoff before changing Jira epic status.

## Cedar handoff (CAMCP-7)
Current project source is a local *reference evaluator*, not a complete compiler to valid Cedar. Tool/action authorization can be represented in AgentCore Policy using Cedar permit/forbid rules with an attached policy engine; data route obligations must also be enforced at the executor and egress boundary. Do not attempt to directly map every dynamic route rule into Cedar without validated Gateway tool schemas and execution context. Cedar does not automatically control a model API endpoint outside the Gateway.

References:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authoring-guide.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html
- https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GatewayPolicyEngineConfiguration.html
