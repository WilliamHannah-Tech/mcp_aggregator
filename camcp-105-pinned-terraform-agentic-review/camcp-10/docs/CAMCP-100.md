# CAMCP-100 — Entra Login and AgentCore Gateway Inbound Authentication

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-100  
**Parent:** CAMCP-12 (Final GitHub MCP Demonstration)  
**Delivery state:** local cryptographic source contracts validated; **real Entra and actual AWS Gateway invocation NOT RUN**.

## Operational scope and hard safety boundary

The intended end-to-end path is **Microsoft Entra ID (browser PKCE login) → Bedrock AgentCore Gateway CUSTOM_JWT inbound authorization → Agent II / Cedar**, *not* directly to GitHub MCP. CAMCP-100 validates the first authentication boundary only. No deployment, cloud calls, user OAuth exchange, MCP tool invocation, GitHub issue creation or permission widening is performed by this package. Prior CAMCP-61 `/readonly` restrictions apply. A future write approval for CAMCP-102/103 is a distinct operator-approved operation, not authorization granted by this gate.

`src/inbound_gateway.py` binds a protected gateway inventory to the CAMCP-92 **real RSA-verified local JWT** contract. The inventory includes issuer and pinned discovery URL, resource audience, client, delegated scope, tenant/user, AWS account/region reference, target reference, policy revision, freshness, and protected current authorization. It rejects `create_issue` and any real MCP dispatch. The code never treats a checked local RSA signature as an authentic Microsoft Entra token. No Azure or AWS credentials are required for the exercises below.

### Real Gateway configuration mapping (review-only)

Amazon Bedrock AgentCore Gateway supports `CUSTOM_JWT` authorizer configuration with `customJWTAuthorizer` fields: `discoveryUrl`, `allowedAudience`, `allowedClients`, `allowedScopes`. See official AWS documentation: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-create-api.html and https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html . **Do not paste demo issuer, synthetic account, or local RSA key into production.** Validate the actual Entra `iss`, `aud`, tenant, and `azp`/`appid`/`client_id` claim mapping against the authorizer and the real token version. AWS's `allowedClients` check may use `client_id`; CAMCP-92's synthetic local test uses `azp`, so live claim compatibility must be proven, not assumed. Confirm issuer discovery URL in the actual tenant. The demo config is never deployed.

## Gate 01 — Preflight and independent authorization

1. Obtain approved DEV/STAGING AWS account/region, Entra tenant, application registrations, authorized and denied test accounts, and a dedicated *read-only* target.
2. Inventory Gateway and Agent II deployment dependencies from CAMCP-23/27 and CAMCP-92/99. Separate resource API audience from GitHub's outbound OAuth audience; never relay the Gateway bearer token to the outbound MCP target.
3. Capture configuration fingerprints rather than secrets. Define a trace ID and independently approved evidence owners.
4. Freeze a tested commit SHA and dependency versions; attach rollback deployment version.
5. Verify the live environment uses approved network policy and trace/log redaction. Never use E8/E9 data on AWS/cloud Gateway.

**Pass gate:** Environment, identities, key provenance and rollback plan independently approved. The current offline package cannot satisfy this live pass gate.

## Gate 02 — Test real RSA signature and negative JWT behavior locally

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp100_gateway -v
python -m unittest discover -s tests -q
python -m scripts.camcp100_gateway simulate --out evidence/camcp100-offline.json
```

Tests use ephemeral locally generated 2048-bit RSA keys from CAMCP-92's fixtures. Verify correct signature, algorithm pinning, rejected unknown key ID, wrong `iss`, wrong `aud`, expired/not-before, wrong tenant `tid`, employee `oid`, client `azp`, missing required scope `scp`. Reject `roles` in place of delegated scope, multiple audiences, and header-supplied JWKS references. Signature validation alone is *not* user authorization; Cedar and current consent are additional checks.

**Pass gate:** All local tests green, evidence explicitly labeled `OFFLINE_LOCAL_RSA_ONLY`.

## Gate 03 — Review CUSTOM_JWT gateway contract

Inspect `gateway_config_preview()`, `GatewayInventory`, `ProtectedAuth` and the actual AgentCore Gateway control plane. In DEV/STAGING configure only approved issuer discovery, gateway audience, client, scope, target, account and region. Confirm outbound Gateway target access is separate from inbound JWT acceptance. Gateway authorization does not inherently authorize a GitHub write. Validate unsupported claims, unauthorized clients, issuer rotation, OIDC metadata and JWKS failure behavior.

**Pass gate:** Real Gateway configuration obtained from original AWS API/CLI evidence; no unapproved audience or client.

## Gate 04 — Authorized real Gateway authentication

Use an actual approved Microsoft Entra PKCE/OAuth flow to obtain a short-lived access token for **the Gateway's resource API**, without printing, pasting, or committing the token. Invoke the *approved, read-only* Gateway test operation through the authenticated path and capture original AWS request/trace identifiers, bounded response, trusted policy version, and session/user pseudonym. Verify `Gateway` itself rejects invalid JWTs *before* any downstream MCP target invocation. For every positive, correlate source app identity, `iss`, `aud`, tenant, client, registered target, trace, and current consent. Store only hashes and original service log references, not bearer values.

**Pass gate:** Independently verified original Entra and AWS gateway logs; permitted read-only request, no GitHub write.

## Gate 05 — Unauthorized, revoked and fault injection

In an **approved** DEV/STAGING test tenant, attempt deliberately malformed, expired, wrong-audience, wrong-issuer, wrong-tenant, wrong-client, unconsented, revoked and tampered JWTs. Test rejected JWKS rotation and IdP outages. Review gateway and target logs for **zero downstream effects**, including no GitHub MCP access. Confirm direct-Gateway bypass, direct-MCP bypass and direct-Lambda invocation are controlled at enterprise boundaries, or formally register unresolved residual risks.

**Pass gate:** Original independent logs demonstrate every negative denied. Local fixture flags are insufficient evidence.

## Gate 06 — Monitoring, rollback and live gate ledger

Check CloudTrail, CloudWatch, API access logs, app audit and gateway authorizer evidence without raw token or PII disclosure. Beware AWS documentation warning that some JWT claims, including subject, may appear in CloudTrail—use non-PII pairwise subject identifiers and approved log retention. Validate alarms for JWKS/OIDC failures, unauthorized users and unexpected calls. Rollback steps: stop target dispatch; revoke approved test session; disable target binding or revert gateway version; restore prior JWT authorizer configuration; verify denied access; preserve incident evidence. Never delete retained signed evidence.

The 16 live gate records start `NOT_RUN`:

```bash
python -m scripts.camcp100_gateway review-live \
  --ledger evidence/camcp100-live-ledger.json \
  --out evidence/camcp100-readiness.json
# Expected exit status 2: independent live acceptance NOT established
```

The review CLI checks *structure only*, never validates real service logs/signatures or grants release, even if a user fills PASS fields. Genuine assessment requires an independently trusted audit/reviewer pipeline. Live acceptance owners: Identity, Security, Cloud Platform, Resilience, Data Governance, Audit.

## Gate 07 — 100-point individual architecture defense

| Evaluation | Points |
|---|---:|
| Entra OAuth2/PKCE, JWT validation, original principal | 20 |
| Gateway CUSTOM_JWT issuer/audience/client/scope mapping | 20 |
| Tenant and policy/Cedar/consent enforcement | 15 |
| Negative tests and zero-downstream invocation evidence | 15 |
| Logs, trace correlation and secret redaction | 10 |
| Outage rollback, JWKS rotation and recovery | 10 |
| Independent oral defense and live evidence explanation | 10 |
| **Total** | **100** |

Require >=80 for academic passing, plus **no critical failure**. Critical fails: valid-looking unauthorized Gateway grant, cross-tenant access, forbidden GitHub write, token/PII leak, E8/E9 cloud exposure, fabricated evidence, Cedar bypass, or false claim of live integration. Student must individually explain inbound vs outbound audience, JWT validity vs authorization, trusted OIDC discovery, source-to-target and user-to-broker binding, and why passing local code tests cannot satisfy DEV/STAGING acceptance.

## Remaining release blockers and next integration

The current module cannot authenticate an *actual* Entra issuer/JWKS; does not run a live PKCE browser flow, AgentCore Gateway, Cedar service, OAuth broker or GitHub MCP; does not verify enterprise direct-MCP bypass protections or live CloudTrail. A signed local fixture and source rereads do not create an authorization grant. CAMCP-12 F01–F20 and CAMCP-11 A01–A32 live gates remain NOT_RUN. The next story CAMCP-101 establishes approved user-bound GitHub OAuth and target discovery, without changing prior specialist read-only grants.
