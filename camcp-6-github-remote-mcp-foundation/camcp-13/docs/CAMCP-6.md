# CAMCP-6 — GitHub Remote MCP Integration (foundation v1)

> **STATUS:** OFFLINE REFERENCE ONLY. This source does not deploy any target, connect OAuth, verify a repository's visibility, or grant read access. CAMCP-1–5 AWS acceptance remains outstanding.

## Learning outcomes

1. Explain why an authenticated Entra employee does not automatically have an approved GitHub OAuth delegation.
2. Verify the official GitHub-hosted remote MCP endpoint and select the **read-only** path explicitly.
3. Understand why `tools/list` discovery/synchronization is separate from per-user GitHub consent and invocation.
4. Demonstrate per-user credential isolation and independent GitHub repository authorization.
5. Show that a revoked user, expired consent, pending sync, or unexpected tool blocks the request.
6. Capture sanitized evidence and distinguish local simulated tests from real AWS/GitHub evidence.

## Official reference targets

- Hosted GitHub MCP: `https://api.githubcopilot.com/mcp/`
- Read-only default toolset: **`https://api.githubcopilot.com/mcp/readonly`**
- Source: https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md
- AWS MCP target/3LO guidance: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html

**GitHub's `readonly` path reduces offered write capabilities; it is NOT an enterprise repository allowlist.** User-specific GitHub repository permission must still be enforced by GitHub and verified in live negative tests. Tool schema signatures and available names must be verified from real `tools/list` output; local names are candidate allowlists, not a live sync result. No client may set `X-MCP-Readonly: false`, broaden toolsets, or request the `/mcp/x/all` endpoint.

## Seven gates

### Gate 01 — prerequisite evidence

Confirm CAMCP-27–34 Gateway controls, CAMCP-35–42 policy/egress, CAMCP-43/44 protected registry, CAMCP-45 GitHub OAuth provider receipt, CAMCP-47 exact binding, CAMCP-48 credential isolation, and CAMCP-49 live negative-test ledger. Missing live evidence is a blocker, not a silent PASS.

### Gate 02 — approve endpoint and tenant-scoped record

Register exact endpoint `https://api.githubcopilot.com/mcp/readonly`, grant `DELEGATED_OAUTH`, approved account/Region-specific AgentCore Identity provider ARN, permitted scopes and repo inventory. Record must be signed/approved through CAMCP-44 protected writer. Do not use the default `/mcp/` route when read-only mode is required. No access token or secret belongs in DynamoDB.

### Gate 03 — register provider and callback

Create/verify GitHub OAuth App and CAMCP-45 AgentCore Identity provider with approved GitHub OAuth scopes. Obtain the unique AgentCore Identity callback URL and register exactly that URL in GitHub; distinct application return URL is used for 3LO session binding. No shell-supplied client secrets or bearer-token passthrough.

### Gate 04 — approve GatewayTarget before attachment

Create a CAMCP-47 review-only GatewayTarget plan with one OAuth `AUTHORIZATION_CODE` provider, exact endpoint, approved target name, explicit `defaultReturnUrl`, and expected tool schema. **Do not create or synchronize a target from this lab automatically.** Use CDK diff/change-control review and a canary environment. AgentCore 3LO supports implicit sync (administrator must complete consent; target may enter `CREATE_PENDING_AUTH`) or an upfront MCP tool schema (static catalog cannot then be synchronized). GitHub tool discovery is not proof that any particular employee has repository access.

### Gate 05 — tool catalog and cross-user tests

Run the offline demo. In live integration later, use two *independent* GitHub identities with distinct repository permissions, verify each GitHub account and consent transaction, and prove employee B cannot reuse employee A's credential association. Tool schema drift/new tools must be reviewed before enabling. Do not use write tools for this introductory exercise.

### Gate 06 — end-to-end positive and negative evidence

Once authorized infrastructure exists, prove (1) permitted repo metadata can be read, (2) GitHub independently denies a private repo not accessible to that GitHub user, (3) no consent and revoked consent deny, (4) disabled registry target denies, (5) wrong tenant/user/provider/scopes/audience deny, (6) tool drift/pending auth/outage deny, (7) direct target, redirect, and queue replay bypasses deny. Capture only status codes, timestamps, sanitized request IDs, observed denial delay and reviewer references—not responses, authorization URLs, OAuth codes or tokens.

### Gate 07 — student architecture defense

Explain the trust boundaries, `LOG_ONLY` versus `ENFORCE`, why 3LO control-plane synchronization can involve an administrator identity, and how GitHub permissions differ from Entra roles. Explain why an approved GitHub MCP target still cannot invoke an unapproved tool. Have an independent reviewer sign live evidence.

## Run commands

```bash
python -m unittest discover -s tests -q
python -m scripts.camcp6_github_remote_demo --out evidence/camcp6-offline.json
```

## Threat model and unresolved work

- This reference has **no live IAM-isolated source adapter**: Pydantic's `TrustedGitHubSnapshot` is not an identity credential. CAMCP-51–58 must bind it to actual IAM-protected registry, Entra authorization, GitHub consent and token-vault association.
- The example tool names (`get_file_contents`, `search_repositories`) are not guaranteed to be exposed to this account's provider/toolset; actual tool name/signature must be captured from live sync. Tool arguments and actual request body MUST be bound to a strictly approved `owner/repo` before dispatch; a repository string in a metadata-only plan is NOT sufficient.
- The example scopes `read:user`/`user:email` do **not** confer private repository read access; GitHub OAuth App `repo` is broad and may confer write permissions. Prefer carefully reviewed GitHub App/repository-granular designs when necessary; do not silently add the `repo` scope for a demo.
- Credential vault 3LO session URI must be bound to initiating person; do not log or reuse the authorization URI.
- Dynamic tool synchronization and authorization-code bootstrap must follow current AgentCore version requirements; validate target status and API response against the real service.
- Never treat a valid provider token, repository metadata read, and an internally authorized MCP operation as interchangeable approvals.
- No live GitHub or AWS resources were modified by this lab.
