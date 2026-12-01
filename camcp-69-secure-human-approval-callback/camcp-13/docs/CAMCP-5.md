# CAMCP-5 — MCP-to-MCP Authentication and Trust: foundation lab

**Scope:** source foundation and Jira decomposition only. All real OAuth, AWS AgentCore Identity, GatewayTarget, IAM and security gates are **NOT RUN**. See child stories CAMCP-43 through CAMCP-50.

## 1. Why two authentication boundaries?

1. Inbound Microsoft Entra JWT (CAMCP-24/25/29/30) identifies the *user of the Central MCP Gateway*.
2. Outbound authentication grants a *separate credential intended for exactly one downstream resource*. Inbound tokens must **never** be passed through as outbound credentials.
3. Agent II must authorize the requested downstream operation, including current roles, classification, tool, tenant and obligations; a trust-registry ALLOW only validates metadata, it does **not** execute or authorize arbitrary tools.
4. No fallback from `AUTHORIZATION_CODE` to `CLIENT_CREDENTIALS`. A missing user consent blocks the delegated request.

## 2. Trust registry and ownership

Existing CAMCP-15 `camcp-dev-trust` table; key `pk=TENANT#<tenant_id>`, `sk=SERVER#<target_id>`. Strongly consistent, exact-key `GetItem` on the base table. **No Scan and no token/secret/refresh-token data.**

Each record holds approved HTTPS endpoint, explicit `grant` (DELEGATED_OAUTH, SERVICE_OAUTH, IAM_SIGV4), approval authority, issuer record revision, approval expiry, approved scopes, optional approved user bindings, OAuth credential **provider ARN reference** or SigV4 service. Required ACTIVE state and exact host allowlist. Fail closed if absent/malformed/expired/disabled/stale/cross tenant.

**Security limitations:** Pydantic does not establish record authenticity. Deploy protected IAM-scoped readers; restrict `dynamodb:LeadingKeys` to the verified tenant; administrative writer in separate role with conditional-revision writes, security approval and audit. Include pending revocation and conditional data versioning. A successful read can race an admin disable; re-check immediately before outbound invocation and require revision match, with idempotency controls. Trust registry must never be writable by agents.

## 3. Grant choices

| Mode | Outbound provider | Subject | Allowed when |
| --- | --- | --- | --- |
| DELEGATED_OAUTH | AgentCore Identity OAuth `AUTHORIZATION_CODE` | Explicit end user | Active user, user-scoped consent, approved exact scopes and target |
| SERVICE_OAUTH | AgentCore Identity OAuth `CLIENT_CREDENTIALS` | Application/service | Explicitly service-authorized request; no delegated grant fallback |
| IAM_SIGV4 | Gateway IAM role to approved AWS MCP target | Gateway role | Exact AWS service, target and tightly scoped IAM |

AWS docs for [outbound auth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-outbound-auth.html), [gateway target credential providers](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building-adding-targets-authorization.html), and [AgentCore Identity](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/resource-providers.html). Real GitHub OAuth scopes must be checked against GitHub's **actual supported scopes and app configuration**, not the synthetic `demo.read` or `repo:read` test values. Avoid GitHub classic broad scopes unless explicitly reviewed. GitHub OAuth registration, consent UX, refresh/revoke behavior and provider IAM remain CAMCP-45.

## 4. Seven student gates

**Gate 01 — Architecture and current authorization:** diagram Entra identity -> Gateway interceptor -> Agent II -> trusted target lookup -> AgentCore outbound token vault -> downstream MCP server. Verify previous live gates and deny bypass.

**Gate 02 — Catalog contract:** inspect `src/mcp_trust/registry.py`, explain `pk`, `sk`, and why the DynamoDB record never contains a bearer token or client secret. Reject private IPs, credentials in endpoint URLs and arbitrary hosts. DNS resolution and redirect blocking still need real network safeguards.

**Gate 03 — Trust intersection:** require exact tenant+target key, active revision, unexpired approval, approved authority and host, currently-authorized unrevoked user, explicit grant and scope subset. Missing data => deny.

**Gate 04 — Grant isolation:** inspect `src/mcp_trust/identity_plan.py`. Distinguish AUTHORIZATION_CODE from CLIENT_CREDENTIALS and SigV4. Prove delegated request cannot silently become service authorization. Never issue or log tokens in the offline lab.

**Gate 05 — Negative tests:** run full unit suite and `scripts/camcp5_trust_demo.py`; verify wrong tenant, revoked user, disabled target, wrong host, scope escalation, missing consent and registry outage are denied.

**Gate 06 — AWS staging plan:** prepare reviewed DynamoDB IAM policy; separately configure AgentCore Identity provider with encrypted secret handling and approved scope; attach only an approved MCP server target after CAMCP-27..42 live acceptance, peer review and authorization. Test grant/provider combinations against current regional API schemas; do not deploy demo test records as production configuration.

**Gate 07 — Live acceptance and defense:** obtain real delegated GitHub consent for isolated dev identity, demonstrate a read-only authorized operation and an unapproved operation; revoke consent and repeat; test cross-tenant target and credential isolation, OAuth outage, credential rotation, targeted IAM denial, request/response redaction and rollback. Document signed evidence and reviewer. Remain To Do until validated.

## 5. Run offline

```bash
python -m unittest discover -s tests -q
python -m scripts.camcp5_trust_demo --out evidence/camcp5-offline.json
```

## 6. Production integration blockers

- `TrustedActor` is a typed **test contract**, not a cryptographic attestation. Only an isolated handler can construct it from CAMCP-24/25/30 fresh principal/entitlement, emergency deny and Agent II runtime authorization.
- The catalog adapter uses boto3 Table exact GetItem but does **not** implement a secure admin writer, short-lived version lease, DynamoDB streams, or a second read at dispatch; CAMCP-44/47 handle that.
- Endpoint validation is defense-in-depth, not SSRF protection. Real egress enforcement must pin approved origins, disable redirects, defend DNS rebinding, and limit network routes and provider credentials.
- `credential_provider_configuration` returns configuration metadata only. It does not create AgentCore Identity providers, acquire tokens, initiate user consent or attach GatewayTargets.
- AgentCore Identity token isolation, delegated consent and user-binding semantics need tested provider configuration and real validation; a `user_binding` field on a metadata plan does not enforce a token-vault isolation boundary.
- CAMCP-40 queue operations must independently reauthorize on execution, not inherit enqueue-time credentials. Direct Lambda and SQS access must be independently restricted.
- Do not use `TOKEN_PASSTHROUGH` or `NONE` for authenticated downstream targets. Any service credential must be separately approved as a service-grant target.

## 7. Individual architecture defense

Explain: (1) inbound vs outbound token audiences; (2) user consent vs app-only authorization; (3) DynamoDB base-table consistent read; (4) disable/revision races; (5) cross-tenant isolation; (6) what prevents IAM direct bypass; (7) why DNS and redirect controls are needed; (8) why a metadata policy plan is not credential delivery or invocation permission.
