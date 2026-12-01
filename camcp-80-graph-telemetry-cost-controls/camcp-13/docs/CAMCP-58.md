# CAMCP-58: Enterprise GitHub Remote MCP Operator Runbook

**Epic:** CAMCP-6 GitHub Remote MCP Integration  
**Story:** CAMCP-58  
**Status:** source implementation validated locally; live AWS/Entra/GitHub approval **NOT RUN**  
**Scope:** DEV/STAGING, approved GitHub hosted remote MCP read-only candidate at `https://api.githubcopilot.com/mcp/readonly`

## The contract for this laboratory

This manual is a single, ordered operational entry point for CAMCP-51–57. It **does not** establish that the integration is deployed. Student source models, SHA-256 planning digests, a successful unit test, a model saying `GRANTED`, a target showing `READY`, and a GitHub `readOnlyHint` are **not** live authorization evidence. A service may offer read-only tools while an underlying GitHub OAuth App token has broadly privileged `repo` scope. There must never be a silent fallback from a failed user-delegated flow to a service account.

**Mandatory trust equation:** current valid Entra identity AND current tenant-specific enterprise entitlement AND approved target/catalog/registry revision AND per-user AgentCore Identity OAuth consent AND exact tool/repository/path/ref permission AND GitHub's own repository authorization AND hardened egress/worker dispatch. No single one substitutes for another.

## Architecture inventory and responsible teams

| Layer | Source story | Live owner and evidence |
| --- | --- | --- |
| AWS account, KMS, retained data, logs, budgets | CAMCP-13–19 | Platform team; AWS account/Region, IAM, KMS, budget alarm, audit sink |
| Signed Entra access JWT, Graph roles, emergency deny | CAMCP-20–26 | Identity team; issuer/audience/client, signed negative token, fresh role/revocation tests |
| AgentCore Gateway, interceptor and scoped tool policy | CAMCP-27–34 | Platform and security; gateway/target listing, Cedar ENFORCE vs LOG_ONLY, direct bypass denies |
| Agent II classification and execution-time authorization | CAMCP-35–42 | Security; exact qualified tools, E1–E9 routing, redaction, SQS retry gate |
| MCP target trust registry, credential isolation | CAMCP-43–50 | Registry administrator, security officer; strong GetItem, transactional writer, protected audit |
| Remote endpoint and reviewed tool catalog | CAMCP-51 | Integration owner; actual observed `tools/list` and approved schema hashes |
| GitHub trust and OAuth provider | CAMCP-52 | Identity/admin; GitHub OAuth App, distinct AgentCore callback, reviewed scope approval |
| Guarded target request and deployment | CAMCP-53 | Restricted AWS target deployer; independent admission, exact STS account and rollback |
| Target sync and drift quarantine | CAMCP-54 | Integration admin; no unsafe automatic authorization for newly indexed tools |
| Verified per-user consent | CAMCP-55 | Identity security; test user A, test user B, revocation and no vault cross-binding |
| GitHub repository metadata policy | CAMCP-56 | Repo owner; exact owner/repo/path/ref; deny global search and writes |
| 22 live security gates | CAMCP-57 | Independent security tester; sanitized signed evidence ledger |
| Operator handoff and student defense | CAMCP-58 | Operations owner and examiner; 16-control handoff, graded viva |

## Gate 01 — Prerequisites and zero-trust inventory

1. Obtain documented authorization to operate in a specific **DEV/STAGING** AWS account and Region. Verify with read-only STS `GetCallerIdentity` before making any privileged change. Record only account/role references, never session credentials.
2. Inventory the current Entra application, authorized public client, Gateway, Agent II interceptor, Cedar policy status, IAM execution role, trust table, KMS keys, CloudTrail and CloudWatch alarms. A `LOG_ONLY` policy is **not enforcement**.
3. Verify strong-consistent registry reader is read-only and registry administrative writer is on a separate IAM role with conditional-version writes and audit. Test direct DynamoDB denial using the actual runtime role. A synthetic identity model cannot prove this.
4. Check budget alerts, CloudWatch log retention, and that no always-on compute/NAT is introduced merely for GitHub remote MCP. Record cleanup costs for test users, gateway target and metrics.
5. Abort if prerequisite live enforcement (especially CAMCP-29/30/32, CAMCP-40/41, CAMCP-44) is absent. No real GitHub target should be exposed to students before these controls are enforced.

**Evidence:** sanitized AWS inventory references, reviewed network diagram, IAM policy change ticket, source commit and account ID masked according to class policy.

## Gate 02 — OAuth provider and administrator-approved trust

1. Create an approved GitHub OAuth App using official GitHub settings. Client secret lives only in a reviewed secret store/AgentCore Identity provider configuration, never DynamoDB, screenshots, chat, student files or source control.
2. Configure AgentCore Identity's GitHub outbound authorization-code provider under the approved AWS account and Region.
3. Receive AgentCore Identity's **unique credential-provider callback URL** and register it exactly in GitHub. The GatewayTarget **`defaultReturnUrl`** is a **different** enterprise application URL. Do not interchange these.
4. Review requested GitHub scopes. `read:user` / `user:email` cannot read private repository content. GitHub OAuth App `repo` is broad and may include writes; acquire independent approval and narrow the real tool and repository authorization at Gateway. Prefer a more restrictive application integration when it meets actual requirements.
5. Register the approved tenant-qualified `SERVER#github_mcp` record through the separate CAMCP-44 writer, with change-ticket ownership, version, expiration, exact HTTPS endpoint, provider ARN and approved scope set. No tokens in registry.
6. Compile CAMCP-52 registration review: exact tenant, provider ARN, Gateway ARN, credential callback, approval ticket, catalog version and target configuration must agree.

**Negative checks:** wrong provider ARN, wrong callback, client ID mismatch, expired approval, wrong tenant, malicious target URL and token passthrough all DENY.

## Gate 03 — Guarded GatewayTarget deployment and return URL

1. Run CAMCP-53's **offline** request compiler; inspect the generated `CreateGatewayTarget` shape with the installed boto3/botocore model. Example endpoint `https://api.githubcopilot.com/mcp/readonly`; listing `DEFAULT`; outbound OAuth `AUTHORIZATION_CODE`; exactly one approved credential provider. Omit metadata header forwarding entirely.
2. Review the independent administrative admission mechanism; the reference `apply_reviewed_create()` callback is not supplied by this source package. Never mock an admission callback with `lambda _: True` in a privileged session.
3. Record target resource ownership, deterministic idempotency request ID, expected IAM principal, explicit change window and rollback owner. Protect against same-name target races and stale trust approvals.
4. Under an approved admin operation, inspect GatewayTarget status using AWS read-only APIs. Target authorization may require completion of control-plane OAuth before `READY`; `CREATE_PENDING_AUTH` is **not** permission to invoke tools. Do not print or save sensitive `authorizationData`, authorization URLs, codes, session URIs or tokens.
5. If target creation is not explicitly approved or prerequisites fail, record `BLOCKED` or `NOT_RUN`; do not claim success or attempt deploy.

**Rollback:** disable the target in the strongly consistent trust registry, deny all qualified tools in Gateway/Cedar, disable the relevant credential-provider grant, stop dispatch and queue workers; only update/delete target if its AWS state permits it. Retain sanitized audit evidence. Observe AWS pending-authorization restrictions.

## Gate 04 — Tool synchronization is not authorization

1. Review the **actual** discovered `tools/list`, prompts/resources and schema version in a live authorized session; compare against CAMCP-51 approved tool names, canonical inputSchema hashes and `readOnlyHint` metadata. The shipped example tool schemas are synthetic and must not be treated as approved live inventory.
2. `DEFAULT` listing indexes tools during creation, update and explicit `SynchronizeGatewayTargets`. `DYNAMIC` is not interoperable with outbound three-legged OAuth. Static `mcpToolSchema` targets are not synchronizable until static schemas are removed.
3. Refuse synchronization during `CREATE_PENDING_AUTH`, `UPDATE_PENDING_AUTH` and `SYNCHRONIZE_PENDING_AUTH`. Admin authorization for control-plane synchronization is distinct from employee's delegated OAuth consent.
4. When GitHub adds/removes/alters a tool/schema, quarantine **new or changed qualified tools** through the actual Gateway policy first. Capture the delta, undergo admin change review and a fresh tenant/role policy review, then permit only approved capabilities. A green sync HTTP response cannot be the authorization signal.
5. Test a newly indexed tool directly: the deployed Gateway/Cedar/Agent II must deny invocation even though discovery lists it. Verify this at runtime, not only in CAMCP-54's offline comparison.

**Rollback:** preserve last approved catalog fingerprint and revision; immediately deny all unexpected tool names and disable the target if the approved tool set cannot be enforced.

## Gate 05 — Per-user consent and repository-level least privilege

1. Test with two separately authorized real employees A and B (and separate test tenants where available). Both sign in using the protected Entra JWT pathway: validated signature, issuer, audience, `azp`, active role, emergency revocation and actual signed user subject. User-ID-only client headers must not select another user's AgentCore Identity vault connection.
2. Each employee completes their own outbound GitHub OAuth consent flow. Verify session binding and correct GitHub identity under AgentCore Identity, never read or log raw credentials.
3. Confirm A cannot use B's credential association, and B cannot use A's; make explicit missing/expired/revoked consent tests. On failure **deny**, never automatically substitute a service credential.
4. For approved `get_file_contents`, allow exact owner/repo/path/ref only, **and** require GitHub's actual user permission. Block `search_repositories`, GitHub writes, unknown tools, path traversal and unapproved refs for this first deployment.
5. Execute both halves of the permission intersection: GitHub allows but enterprise forbids; enterprise allows but GitHub forbids. Both must produce DENY, with sanitized time/trace references.
6. Reauthorize immediately before dispatch and again at every async retry, including when consent or role was revoked between planning and dispatch. Check direct target/Lambda/API calls cannot bypass Gateway security policies.

**Evidence:** denied and permitted tool operation metadata only; no response content, repository private files, token, subject ID, email, authorization URL or session URI in student evidence.

## Gate 06 — Operations, incidents, cost and recovery

**Read-only checks:** target lifecycle state; reviewed target association; catalog hash and drift; no unreviewed headers; agent policy in ENFORCE; current consent/revocation; CloudTrail change log; CloudWatch denial/latency metric; KMS and trust-table read failures; SQS DLQ age and worker access role; budget threshold; audit sink retention.

**Incident response sequence:** (a) declare and preserve sanitized event ID, (b) emergency disable registry target and current grants, (c) enforce default-deny at Gateway/Agent II/Cedar, (d) revoke user consent or rotate provider secret as appropriate, (e) stop unsafe queued work and enforce worker reauthorization, (f) restrict outbound egress and check redirects/DNS, (g) preserve CloudTrail/CloudWatch and independent append-only evidence, (h) review and remediate, (i) restore only after independent security approval and current negative tests.

**Common troubleshooting:**

| Symptom | Security-respecting check | Do **not** do |
| --- | --- | --- |
| OAuth callback mismatch | Compare provider-issued callback registered in GitHub and separately approved app return URL | Disable state/session binding or use wildcards |
| Target stuck pending auth | Check sanitized target state and authorized operator's completion procedure | Log or email authorization URLs/codes |
| 401 / 403 on GitHub read | Verify user consent, actual GitHub repo permission and scope with owner | Fall back to app-wide service grant |
| Tools missing after sync | Inspect listing mode, static schema and actual target readiness | Set DYNAMIC for an outbound 3LO target |
| Newly added GitHub tool | Quarantine by exact qualified tool policy; review schema drift | Auto-permit after successful sync |
| Cross-user access attempted | Recheck Entra signed subject and vault binding under IAM role | Trust a caller-submitted user ID |
| Revocation delayed | Measure current Graph/registry/Identity check and worker retry latency | Assume a 30-second cache TTL proves global propagation |
| Direct bypass possible | Fix resource IAM, network egress and invocation path | Rely solely on a Python preflight |

**Cost/operations budget:** avoid permanent polling and provisioned compute for this hosted integration unless justified; account for Gateway requests, Identity operations, CloudWatch logs, DynamoDB strongly consistent reads, KMS usage and SQS retries. AWS service pricing may change; verify current price and budget alarm before deployment.

## Gate 07 — Live evidence, independent review, rollback exam

CAMCP-57's `camcp57.github-live.v1` ledger has **22 live cases GH01–GH22**, not passed by running its offline harness. CAMCP-58 adds **16 operational controls**. Both manifests are `NOT_RUN` in the reference source.

```bash
# Offline unit suite:
python -m unittest discover -s tests -q

# Generate an operator manifest (no AWS/GitHub calls):
python -m scripts.camcp58_handoff --mode template \
  --out evidence/camcp58-operator-manifest.json

# Generate the separate 22-case live ledger (still NOT_RUN):
python -m scripts.camcp57_acceptance --mode template \
  --out evidence/camcp57-live-ledger.json

# Review metadata after an approved team performs and documents live tests:
python -m scripts.camcp58_handoff --mode review \
  --manifest evidence/camcp58-operator-manifest.json \
  --live-ledger evidence/camcp57-live-ledger.json \
  --out evidence/camcp58-review.json
```

**Expected on fresh templates:** exit `2`, `operator_counts.NOT_RUN=16`, `github_live_counts.NOT_RUN=22`, `handoff_structurally_complete=false`, `production_certified=false`. This is the correct result.

The checker performs **structural validation only**, including environment match, ordered gates and safe evidence references. It does not check that the reference points to genuine AWS/GitHub evidence, validate human identities or verify signatures. Completion is not certification; authorized independent security staff must verify evidence before approving production.

Refer to [`CAMCP-58-STUDENT-DEFENSE.md`](CAMCP-58-STUDENT-DEFENSE.md) for the full 100-point exam and [`CAMCP-58-HANDOFF.md`](CAMCP-58-HANDOFF.md) for the next-epic operational handoff.

## Official operational references

- [AWS AgentCore MCP Gateway target behavior and 3LO authorization](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html)
- [AWS SynchronizeGatewayTargets API](https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_SynchronizeGatewayTargets.html)
- [GitHub official remote MCP documentation](https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md)
- [GitHub OAuth App authorization](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)
