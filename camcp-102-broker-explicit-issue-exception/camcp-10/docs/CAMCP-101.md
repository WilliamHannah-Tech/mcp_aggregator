# CAMCP-101 — User-Bound GitHub OAuth & Official MCP Target

**Scope:** User-consented GitHub OAuth for the official GitHub MCP target; dedicated sandbox repository, no app-only privilege inheritance, verified target/tool schema, and separately approved one-use issue creation.

**Current outcome: OFFLINE_OAUTH_MCP_REHEARSAL_ONLY.** This lab does not exchange an OAuth token, connect to GitHub, configure an AWS resource, execute an MCP tool, or create an issue. Values in the protected catalog are **fixtures** and are not live attestations. The 16 DEV/STAGING acceptance checks below are NOT_RUN.

## Security prerequisites

1. Register a **dedicated demonstration repository** owned by an explicitly approved organization/user; obtain the real repository ID and immutable revision. No production repositories for testing.
2. Inventory the AWS account, region and AgentCore Gateway from CAMCP-100; confirm Entra OIDC discovery, JWT issuer/audience, Cedar ENFORCE and subject/tenant binding from actual service logs.
3. Register an AgentCore Identity outbound OAuth provider and GitHub OAuth application approved by Security. For MCP server targets, AWS documents authorization-code (user-delegated, 3LO) and token exchange (OBO) as supported outbound mechanisms; **do not choose client-credentials for this employee-bound workflow**. Verify the selected grant works with the actual GitHub provider and selected AgentCore target before deployment.
4. Verify minimum effective GitHub repository permissions from provider-generated token/installation metadata; there is **no universal scope-string equivalence** between GitHub OAuth apps and fine-grained GitHub App permissions. `repo:read` and `issues:write` in the local harness are *logical fixtures*, not deployable OAuth scopes. Do not deploy them verbatim without provider verification.
5. Ensure no direct GitHub MCP path bypasses protected Gateway/broker evaluation. If enterprise-wide controls cannot establish this, document and accept the explicit residual risk before deploying any write capability.
6. Require network/transport E7/E8/E9 egress compliance and redacted audit logs, including provider error messages, token refresh, fallback and replay.

## Seven gates

### Gate 01 — Authorized source inventory

Create a protected run inventory with original Entra tenant/subject/client, GitHub account mapping, Gateway ID/region, approved demo repository, official remote MCP endpoint, Cedar revision, trace, and separate inbound/outbound audiences. Record originals in a restricted, reviewable evidence store. Never place bearer tokens, secrets or authorization codes in a screenshot or GitHub issue.

### Gate 02 — Delegated outbound OAuth

Configure an authorized GitHub OAuth provider and connect it to the AgentCore Gateway MCP target in DEV. Use the provider's user-consented authorization-code flow or a genuinely supported user-bound token exchange, **not** a shared service credential. Demonstrate the distinct subject/resource binding and expiration/revocation. Capture original service logs and external account/permission evidence without recording tokens.

### Gate 03 — Official MCP target and authenticated catalog

Register the official GitHub MCP remote endpoint via an explicit allowlist. Record actual endpoint fingerprint and protocol version from the service. Sync the target's `tools/list` through the trusted gateway; preserve actual full provider tool names, argument schemas and descriptions as hashes. The local code uses logical aliases `repo_metadata_read`, `repo_file_read`, `repo_tree_read`, `create_issue`: these are mappings, **not claims about current GitHub MCP tool names**. Before live use, independently approve and pin the mapped names and exact tool schemas. Refuse silent schema changes, redirects, alternate endpoints, unregistered tools, or duplicated tool names.

### Gate 04 — Read-only authorization

With a legitimately authorized original employee, execute a read-only metadata and repository-file request through the real Gateway. Compare the owner/repo, original Entra principal, connected GitHub user, granted repository scope, Cedar decision, schema revision, trace ID, and read-only original result. Attempt the same request with the wrong employee or repository and confirm no downstream provider call.

### Gate 05 — Narrow `create_issue` exception rehearsal

Only create a GitHub issue during a later separately **explicitly authorized** CAMCP-103 live demo, not while running this offline lab. CAMCP-101 verifies the *shape* of a one-use review: original employee and Security approvals must bind operation, invocation, repository, target, exact canonical-arguments SHA-256, Cedar revision and expiry. The live broker must atomically reserve and consume the approval at exact outbound dispatch; re-check authorization after any retry. No PR/merge/delete/admin grant or enlargement of CAMCP-61 /readonly agents.

### Gate 06 — Negative controls, revocation and recovery

Verify rejected app-only credentials, token passthrough, mismatched audience, wrong tenant, missing GitHub permission, changed tool catalog, revoked delegated consent, expired credentials, broker outage, Cedar deny/log-only, wrong repository, external redirect, and replayed write authorization. Force provider failures; check that the gateway does not fall back to a broader GitHub identity. Roll back by disabling the target/provider, revoking consent and quarantining ambiguous writes. Retain original audit evidence.

### Gate 07 — Original evidence and 100-point defense

Capture separate producer, reviewer and signer refs, original signed transport logs, immutable audit receipts, outbound token issuance and GitHub provider evidence, and a 100-point individual defense. Do not pass the live gate without independently verified original evidence. A self-asserted PASS is insufficient.

## Commands

From the extracted `camcp-10/` directory:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp101_oauth -v
python -m unittest discover -s tests -q
python -m scripts.camcp101_oauth simulate --out evidence/camcp101-offline.json
python -m scripts.camcp101_oauth review-live --ledger evidence/camcp101-live-ledger.json --out evidence/camcp101-readiness.json
```

The last command exits **2** even if all records are marked PASS: schema checking is not independent live evidence authentication.

## Live acceptance matrix (ALL NOT_RUN)

| Gate | Owner | Original evidence required |
|---|---|---|
| O01 | Identity | Authorized Entra principal mapped to real GitHub identity and consent |
| O02 | Identity | User-delegated OAuth grant, not app-only |
| O03 | Identity | Distinct real gateway and outbound bearer audiences |
| O04 | Cloud Platform | AgentCore Identity provider inventory |
| O05 | Cloud Platform | Official GitHub MCP remote target and authorized demo repo |
| O06 | Security | Strict target allowlist, no alternate redirect or bypass |
| O07 | Security | Authenticated target tools/list and full schema hashes |
| O08 | Security | Actual allowed read-only repository operations |
| O09 | Security | Missing consent denied without downstream invocation |
| O10 | Identity | Revocation and refresh fail closed |
| O11 | Security | Tool catalog/schema drift denied |
| O12 | Security | Direct enterprise GitHub MCP bypass prevented or risk documented |
| O13 | Security | No PR/delete/merge/write for read-only specialists |
| O14 | Security | Approved one-use issue exception, independently authorized and atomically consumed in later demo |
| O15 | Audit | Original principal, trace, policy and tool correlation without secrets |
| O16 | Cloud Platform | Independent reviewer signoff and rollback evidence |

## Student individual defense (100 points)

Identity/GitHub user grant 20; inbound/outbound audience isolation 15; AgentCore Identity provider configuration 15; MCP target/tool catalog verification 15; Cedar/original employee permission intersection 15; one-use issue exception and approval 10; incident recovery/audit 5; oral challenge 5. Critical automatic fail for unauthorized GitHub write, leaked tokens, accepting a client-credentials grant as original user delegation, unauthenticated schema, or disabling Cedar. A passing academic grade is not production approval.

## Troubleshooting and rollback

- **401 or audience mismatch:** Verify actual Entra token version and claims, AgentCore inbound auth, GitHub provider token audience, and distinct token purposes. Never solve by allowing all audiences.
- **403 from GitHub:** Determine real provider permission/installation/organization restrictions using redacted GitHub response evidence. Never elevate to broad app credentials.
- **Schema/tool missing:** Trigger controlled authenticated resync and a new signed catalog approval, not blind alias substitution.
- **Revoked consent still appears usable:** Disable provider/target and block dispatch; inspect refresh-token caches and actual GitHub side effects.
- **Duplicate creation after a timeout:** Quarantine and reconcile real GitHub issue IDs. Do not retry write unless durable one-use claim and provider-side idempotency plan are proven.
- **Tool or token exposure:** Disable provider, revoke user grant, rotate affected secrets, preserve original logs, notify Security and reassess egress.

Rollback sequence: freeze new dispatches; disable outbound target/provider; revoke grant; quarantine in-flight effect claims; preserve original evidence; inspect provider-side effects; restore protected policy; independently reauthorize only after the live acceptance gates pass.

## References

- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-outbound-auth.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-core-concepts.html
- https://github.com/github/github-mcp-server

**Release state: BLOCKED.** All CAMCP-101 O01–O16 live gates, CAMCP-12 F01–F20, CAMCP-11 A01–A32 and previous security release blockers remain outstanding.
