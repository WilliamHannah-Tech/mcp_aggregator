# CAMCP-45 — Delegated GitHub OAuth through AgentCore Identity

**Status:** source implementation / offline simulation only. **Live acceptance: NOT RUN.**

## Objective and architecture

Bind an authenticated Entra employee to an independently authorized GitHub OAuth App and AgentCore Identity credential provider. The inbound Entra JWT is *never* passed to GitHub; no service-level OAuth fallback is permitted. Use an isolated credential provider per approved tenant/trust boundary. Confirm the actual supported auth method for the final GitHub MCP endpoint before attaching any target.

**Authoritative separation:**

- Microsoft Entra + CAMCP-24/25: authenticated principal, current role, tenant and emergency revoke.
- CAMCP-44 DynamoDB registry: exact trusted target, allowed scopes, approved user list, credential provider ARN and current revision.
- GitHub OAuth App: user-delegated GitHub authorization and consent.
- AgentCore Identity: separate external OAuth provider and credential vault; unique provider callback.
- GatewayTarget: **not attached in CAMCP-45** (later CAMCP-47).

A valid Pydantic actor, receipt or provider spec alone is NOT security evidence. The host application must construct these only from authenticated, IAM-protected sources and re-read trust/revocation before each downstream execution. There is no production consent/vault adapter in this story.

## Gate 01 — Preparation and security reviews

1. Review the CAMCP-27..44 live gates. Treat all not-yet-deployed prerequisites as blockers to production.
2. Select approved AWS account/region, tenant, test GitHub user and `github_mcp` target. Verify the downstream MCP server supports OAuth authorization-code grants. **Do not assume github.com itself is an MCP endpoint.**
3. Default scopes are `read:user` for a minimal user-profile exercise. This **does not grant access to private repositories**. GitHub OAuth App `repo` scope is broad read/write and requires explicit security approval; for fine-grained repository access consider a separately designed GitHub App instead, after validating provider compatibility.
4. Do not store credentials in Git, Jira, screenshots, manifests or environment files.

## Gate 02 — Create GitHub OAuth App (human-admin step)

In GitHub, navigate to Settings → Developer settings → OAuth Apps → New OAuth App. Register the approved application. Generate a client secret and place it in an approved secret-handling workflow. AWS issues the *unique* callback only after provider creation, so return to GitHub later to set the exact callback. GitHub organization policies/SSO may require organization approval.

## Gate 03 — Create AgentCore Identity GitHub provider (optional admin operation)

Offline preview (no secret, no network):

```bash
python -m scripts.camcp45_provision_github --out evidence/camcp45-preview.json
```

Security administrator, in an isolated session, after confirming account, change ticket and scope:

```bash
python -m scripts.camcp45_provision_github \
  --provider-name camcpGithubDev \
  --client-id ACTUAL_GITHUB_OAUTH_CLIENT_ID \
  --tenant-id tenant_123 --target-id github_mcp \
  --account 123456789012 --region us-east-1 \
  --profile camcp-admin \
  --apply --confirm CAMCP-45-CREATE-GITHUB-PROVIDER \
  --out evidence/camcp45-admin-provider-receipt.json
```

The script authenticates AWS STS, verifies the exact account, then prompts without echo for the GitHub client secret. It uses the AWS SDK `create_oauth2_credential_provider` with `credentialProviderVendor=GithubOauth2` and `githubOauth2ProviderConfig`. No OAuth token is printed. **Apply creates a real AWS provider and may incur service costs; it is not required for offline exercises.** The receipt states `callback_registered=false` and `user_consent_completed=false`. Do not run against production without normal change control; it does not automatically roll back partial GitHub setup.

## Gate 04 — Register exact AWS callback at GitHub

Copy `callbackUrl` returned by AgentCore Identity (no guessing). Register that **exact HTTPS URL** in GitHub OAuth App callback settings. Disable wildcard callback matching. Verify the callback host, path and provider association. Do not put an authorization URL containing state/code in tickets or logs. The protected operator attests completion outside the test input. AWS provider callback is not the same as the optional app return URL after user authorization.

## Gate 05 — Protected registry approval

With CAMCP-44's independent IAM administrator, record the exact provider ARN under the correct tenant and target with `DELEGATED_OAUTH`, `ACTIVE`, reviewed scopes, approved subject(s), expiry and next revision. Require a transactionally appended audit record and conditional revision. Runtime `GetItem` must be strongly consistent. **Do not substitute legacy unversioned DynamoTrustReader** or accept a model-supplied trusted actor/receipt.

## Gate 06 — Delegated consent and negative tests

Follow AgentCore Identity's supported user-federation initiation for the selected MCP server. The GitHub user must approve the requested scopes. Validate session binding, correct return, consent expiry/revoke, and no cross-user token use. Test: missing consent; wrong tenant; disabled target; revoked Entra employee; changed provider ARN; wrong callback; scope escalation; Graph/Dynamo/Identity outage; redirect injection; no silent service credential fallback. Keep raw `code`, access token, refresh token, state and auth URL out of evidence. Do not claim that this source package performs the actual OAuth callback or token exchange.

## Gate 07 — Evidence and architecture defense

```bash
python -m unittest discover -s tests -q
python -m scripts.camcp45_github_oauth_demo --out evidence/camcp45-offline.json
```

Required live acceptance records: approved GitHub OAuth App registration; exact callback matched; AWS provider ARN/account/region; approved registry revision; separate employee authorization with minimal scopes; user isolation; revoked consent; no Entra bearer passthrough; IAM and egress verification; reviewer's signature. Redact client secret, access token, refresh token, auth code, consent URL and user identifiers. No live gate is passed by this offline script.

### Student architecture questions

1. Why can't the inbound Entra access token be reused at GitHub?
2. Which component stores downstream OAuth tokens?
3. How does a unique callback help prevent provider mix-ups?
4. What happens when the user revokes GitHub consent?
5. Why is GitHub OAuth App `repo` not a read-only scope?
6. Why must the registry revision and current Entra role be rechecked at execution time?
7. Can a client-supplied Pydantic `ProviderReceipt` count as trust evidence?
8. Why must one employee's GitHub token never be used for a different employee?

### Live blockers and handoffs

CAMCP-46 handles explicit service-to-service mode; CAMCP-47 attaches credential provider to an approved GatewayTarget; CAMCP-48 enforces principal/tenant/scope isolation; CAMCP-49 proves live negative security and outage behaviors; CAMCP-50 consolidates operator response. Ensure OAuth App scopes and selected MCP server compatibility are verified **before** attachment.

### Official references

- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/identity-idp-github.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-outbound-auth.html
- https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/registry-skill-sync-github.html
