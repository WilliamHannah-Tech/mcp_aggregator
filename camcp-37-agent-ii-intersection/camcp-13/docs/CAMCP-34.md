# CAMCP-34 — Enterprise MCP Operator Manual and Student Defense

**Release:** instructor source package, 2026-11-30. **System state:** source/offline tests only. No Entra, AWS, OAuth or Gateway live deployments have been completed by this package.

## A. Operator mission and scope
This runbook governs the CAMCP-3 dev MCP Gateway, NOT an enterprise production authorization system. The only authorized initial GatewayTarget is `CAMCPDemo` with two empty-argument, read-only tools: `CAMCPDemo___whoami` and `CAMCPDemo___gateway_status`. Never connect production GitHub credentials, privileged tool handlers, organization secrets, or regulated data during this lab. The downstream OAuth broker and full Agent II/Cedar policy are separate CAMCP epics.

**Trust chain:** Entra single-tenant PKCE test client -> AgentCore Gateway CUSTOM_JWT -> REQUEST Lambda interceptor -> cryptographic re-verification and approved `azp` -> Graph current role intersection -> strongly consistent DynamoDB emergency revocation -> exact demo tool allowlist -> Lambda target. Interception is not the same as an organization-wide prohibition on direct Lambda or async access.

## B. Account, tenant and permission prerequisites
1. Get approved 12-digit AWS dev account, Region, permission-bound deployment role, cost budget owner and incident-response contact. Do not use production account or credentials.
2. Get approved Entra tenant GUID, Gateway API app client GUID, test-client GUID, Gateway Enterprise Application service principal object GUID, three app-role IDs and delegated `MCP.Access` consent. Store IDs in protected deployment configuration, not bearer tokens.
3. Review CAMCP-20–26 live identity evidence, CAMCP-13–19 infrastructure gate, then CAMCP-27–33 Gateway controls. **No previous ZIP is proof of a deployed service.**
4. Microsoft Graph confidential client credential belongs in Secrets Manager; security approves the broad Directory.Read.All permission before installation, ideally replaces it with narrower curated entitlement service in a later stage. No raw OAuth tokens in files or environment snapshots.
5. Every deployment must preserve `enable_interceptor=true`, `enable_freshness=true`, approved_clients, and if intended to invoke tools `enable_tool_policy=true`. `attach_demo_target=true` requires explicit review and verified evidence. Removing such flags from a later CDK deployment can remove controls.
6. Do not attach targets before negative tests prove unauthorized discovery, failed tool invocation and revocation behavior. If there are missing prerequisites, stop at the target-free Gateway stage.

## C. Reproducible deployment and read-only inspection
Run from extracted `camcp-13/`. Commands are illustrative; see the exact context/flags in `docs/CAMCP-20.md` through `docs/CAMCP-33.md`. Keep a protected, peer-reviewed record of actual context inputs and expected AWS account. CLI `cdk diff` is a mandatory human review step.

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m scripts.camcp26_acceptance --out evidence/camcp26-offline.json
python -m scripts.camcp32_acceptance --out evidence/camcp32-offline.json
python -m scripts.camcp33_acceptance --mode offline --out evidence/camcp33-offline.json
python -m scripts.camcp34_defense --mode template --out evidence/camcp34-review.json
```

Deployment order: (1) review GitHub OIDC/CDK bootstrap; (2) security/data/observability/execution foundation; (3) create Entra API, role assignments, PKCE client with approved tenant; (4) Gateway target-free `CAMCP-GatewayAuth-Dev` and JWT probes; (5) Lambda demo `CAMCP-GatewayDemo-Dev`; (6) Dynamo revocation stack `CAMCP-Revocation-Dev` and controlled Graph secret; (7) interceptor + freshness to existing Gateway stack, with no targets; (8) verify live failures; (9) target attachment after review; (10) demo policy; (11) CAMCP-33 live acceptance with 2 approved tool calls and negative tests; (12) security signoff. The feature flags in the synthesized CFN must be reviewed at each step; no broad `cdk deploy --all`.

For live read-only metadata evidence:
```bash
python -m scripts.camcp33_acceptance --mode inspect \
  --account 123456789012 --region us-east-1 --profile camcp-dev \
  --gateway-id ACTUAL_GATEWAY_ID --tenant-id ENTRA_TENANT_GUID \
  --api-client-id API_CLIENT_GUID --out evidence/camcp33-aws-inspection.json
```
For unauthorized HTTP probes:
```bash
python -m scripts.camcp33_acceptance --mode probe \
  --gateway-url 'https://REAL.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp' \
  --region us-east-1 --out evidence/camcp33-negative-http.json
```
Positive tool probes require a real PKCE token from secure stdin plus `--token-stdin --execute-demo-tools`. The built-in client may not parse every MCP SSE/session variant: protocol incompatibility => **INCONCLUSIVE**, not a passing security result. Use a version-matched MCP SDK client when necessary.

## D. Identity, policy and access matrix
| Boundary | Trusted input | Required enforcement | Never trust |
| --- | --- | --- | --- |
| Entra/API | OAuth authorization-code PKCE, delegated CAMCP API token | issuer, signature, audience, scope, expiration | Microsoft Graph access token as substitute |
| Gateway | CUSTOM_JWT | tenant-bound discovery URL, exact audience, MCP.Access | bearer claims decoded without verification |
| Request interceptor | raw bearer only in memory | signed JWT re-validation, approved `azp`, app role | caller JSON / headers claiming principal |
| Graph current roles | authenticated service principal | exactly intended Gateway SP / mapped roles | old JWT roles alone, Graph failure |
| Dynamo deny | tenant/user exact key, consistent read | emergency deny on every request | missing store, client-provided revocation flags |
| Tool policy | verified principal + current effective roles | exact tool name, empty args, deny unknown | broad `MCP_Admin` implies any tool |
| Target Lambda | gateway service role and private asset | scoped invoke permissions + resource/IAM limits | no resource policy as proof of no same-account direct access |
| Async worker | independently authenticated/reauthorized work | no bearer in queues, independently recheck before side effects | serialized `verified_principal` in SQS |

Runtime roles must not have Graph or Dynamo **write** permissions. Security operator who writes emergency revocation must be separated from the interceptor. Review account admins, deployment roles, CloudFormation execution role, SCPs and permission boundaries for direct bypass.

## E. Incident playbooks
### E1. Suspected token leakage
Stop new target exposure, disable compromised client/credentials in Entra, use emergency Dynamo deny for affected user, rotate exposed credentials, and preserve sanitized evidence. Determine whether interceptor logs or CloudWatch logs contain bearer strings; restrict and remediate evidence. A single compromised token may remain valid until expiration; Graph assignment revocation alone is not instant.

### E2. Revocation not effective
Confirm exact AWS account/tenant, `enable_freshness`, live interceptor, correct SP ID, consistent DynamoDB read, and emergency marker. Check which role Graph currently returns; measure observed propagation, never assert a 30-second guaranteed end-to-end SLA. If unable to prove deny, detach target or revert to deny-all tool policy rather than bypassing the gate.

### E3. Gateway 401 vs policy denial
401/missing credentials or JWT rejection: examine issuer, audience, scope, discovery and clock skew; do not log token. 403/JSON-RPC denial: examine client `azp`, role, live entitlement, revocation and per-tool policy via **sanitized** decision IDs. Distinguish real policy denial from an unsupported MCP protocol envelope.

### E4. Graph or DynamoDB outage
Interceptor must fail closed; create an incident record and notify operators. Do not fall back to token role, allow-all or stale entitlement data for sensitive operations. Confirm CloudWatch alarm coverage and revoke/deny still functions for the dev environment.

### E5. Direct Lambda or queued-event bypass
Disable the unapproved invoke path; review IAM principals and boundary policies. Gateway policy does not govern direct Lambda invocations and EventBridge/SQS consumers. Treat independent async authorization as a blocking dependency before real side effects.

### E6. Unexpected cost or traffic
Verify AWS Budget notification (notification is NOT a spending cap). Inspect AgentCore Gateway usage, Lambda invocations/duration, CloudWatch ingestion, Graph traffic, Dynamo read consumption, Secrets Manager calls, CloudTrail/S3 requests and optional VPC costs. Set an approved instructor-led request budget; do not flood the Gateway with negative tests. Current rates change: use the official pricing page before estimating.

## F. Rollback and teardown
1. For failed security acceptance, **block calls first** by disabling approved demo tool policy or detaching the target, preserving the mandatory interceptor. Never roll back to a Gateway configuration without the interceptor while tools remain attached.
2. Compare `cdk diff` and intended stack dependencies before changing target attachment. Check that later `cdk deploy` context preserves the required controls.
3. Revoke test users/consent and rotate test credentials with approved tenant procedures. Separately clear emergency-deny markers only with authorized signoff; automatic deletion is prohibited.
4. Treat DynamoDB tables, S3 audit buckets, CloudWatch logs, KMS keys and CloudTrail storage with RETAIN policies as potentially surviving `cdk destroy`; preserve forensics and budget, and follow retention approvals. Destroy target first, gateway second, dependent resources after review.
5. Never use a teardown script against an account without an exact STS account match and operator change approval.

## G. Evidence, acceptance and release decision
Use `docs/CAMCP-34-EVIDENCE.md` and `scripts/camcp34_defense.py`. Each live gate is explicitly `PASS`, `FAIL`, `BLOCKED`, or `NOT_RUN`, with sanitized evidence reference and reviewer note. Mark one gate `PASS` only from actual observed live evidence—not from simulated unit tests or an operator guess. Require `CAMCP-33` L01–L18 live acceptance; L16 (async replay) is **BLOCKED** until worker-side reauthorization is implemented, so current epic is not production-ready.

The manifest checker is **an administrative quality gate, not a cryptographic attestation**: it checks completeness and leakage patterns but cannot independently prove the real-world tests occurred. A security reviewer must compare evidence with AWS/Entra logs and sign the release decision.

## H. Handoff contracts
- **CAMCP-4 (Agent II):** consume only the trusted, verified principal and effective roles; preserve enum policy contracts; enforce classification/routing/capabilities before each tool. Return ALLOW/DENY/INDETERMINATE with sanitized reason. No `INDETERMINATE` as allow.
- **CAMCP-5 (MCP-to-MCP):** independent outbound credential flow; never forward inbound Entra bearer to GitHub or another SaaS target. OAuth user delegation vs app credentials are different. Downstream target must independently authorize operations.
- **CAMCP-7 (Cedar):** central policy enforcement at Gateway + application-level checks. Current CAMCP-32 exact allowlist is a demo, not the full policy system.
- **CAMCP-8/9/10:** Step Functions, LangGraph and CrewAI must check authorization again before side effects, including retry and replays.

## I. Operator references
- AWS interceptor behavior, security, retries: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors.html
- Interceptor contracts: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
- AWS pricing: https://aws.amazon.com/bedrock/agentcore/pricing/
- Internal docs: CAMCP-19, CAMCP-25, CAMCP-29, CAMCP-30, CAMCP-31, CAMCP-32, CAMCP-33.
