# CAMCP-55 — Per-user GitHub OAuth consent and identity mapping

**Status: OFFLINE SOURCE ONLY.** This laboratory runs no GitHub login, AgentCore Identity vault, Gateway or Entra API calls. `REVIEW_ONLY` means the metadata passed checks; it is **not** an authorization to retrieve a token or invoke GitHub MCP. No real OAuth consent has been verified.

## Architecture

```
 Entra JWT (issuer + subject verified by IAM-isolated runtime)
                  |
       fresh current entitlement + revocation
                  |
 CAMCP-44 trust registry / CAMCP-47 GatewayTarget
                  |
   AgentCore Identity user+workload token association
            /                   \
   User A: GitHub A       User B: GitHub B
       grant A                grant B
       no swap, no provider/service fallback
```

The reference `src/mcp_trust/github_user_consent.py` uses a narrow `UserReadIntent` (target, operation ref, scopes) and a `ProtectedConsentSource` that must be independently supplied by a trusted runtime. The intended source authenticates the Entra JWT and issuer+subject, reads current entitlement/emergency deny, reads the approved target and retrieves **metadata-only** association state from AgentCore Identity. A caller cannot set tenant, principal, grant, consent, provider, or token values. All three trust sources are re-fetched for each call and retry. An offline snapshot is never evidence of actual OAuth consent.

### Security-sensitive AgentCore detail

AWS favors JWT-based workload access tokens in production, because the IdP's issuer, JWT signature and expiry establish the user. The user-ID-only AgentCore API/header treats the ID as an opaque caller assertion; it is **not** cryptographic proof of the end user. This lab requires `VERIFIED_JWT` in its source contract and prohibits caller-asserted user IDs. Tenant-ID notation in this synthetic lab is illustrative; live Entra `tid`, issuer URI and `sub` mapping must use validated Entra issuer+subject identities and must not mix tenants or IdPs. See:

- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/get-workload-access-token.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-oauth.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/obtain-credentials.html

## Seven student gates

### Gate 01 — Reconstruct the trust chain

Read `docs/CAMCP-45.md`, `docs/CAMCP-48.md`, `docs/CAMCP-52.md`, and `docs/CAMCP-54.md`. Diagram the identity issuer, tenant-scoped registry, official GitHub `/mcp/readonly` target, one approved provider and its user-specific vault associations. List which elements are trusted only after independent IAM and JWT checks.

### Gate 02 — Inspect the minimum caller intent

Inspect `UserReadIntent`. Try to include `principal_id`, `tenant_id`, `consent_state`, `authorization`, `client_secret`, `oauth_token`, or `credential_provider_arn` in its Pydantic constructor. All are forbidden. Note that even a typed copy can be forged with `model_copy(update=...)`; the boundary rechecks exact fields.

### Gate 03 — Two-user authorization separation

Run the synthetic script below. The approved User A example returns a non-executable metadata review. A request for User B while presenting User A's association is denied. Then design a real test using two ordinary GitHub accounts with *different* repository memberships. Consent under A must not grant B GitHub access through the same Gateway. No student should possess or share either user's OAuth token.

### Gate 04 — Consent lifecycle and replay

Test no consent, pending consent, revoked consent, expired consent, and a valid grant revoked before request retry. A retry must re-read current principal, target and association. Distinguish GitHub OAuth consent from admin 3LO required for AWS target synchronization, and from Entra sign-in.

### Gate 05 — Scopes and service identities

Test mismatched target, audience, provider, workload, registry revision and requested scopes. A GitHub OAuth App with `read:user` can read a user profile but **cannot** read private repositories on that scope alone. `repo` is broader than read-only; enabling it requires explicit security approval. Neither a token acquisition failure nor revoked user consent may trigger `CLIENT_CREDENTIALS` or SigV4 fallback.

### Gate 06 — Live two-user acceptance (NOT_RUN)

Requires approved dev AWS account, live AgentCore provider + GitHub OAuth App callback, a real ready GatewayTarget, current Entra JWT verification, protected Graph/emergency revocation, scoped IAM token-vault permissions, two separately consenting users and two segregated GitHub repositories. An administrator must record **sanitized** before/after result, timestamps, IAM identity, independent reviewer and evidence IDs. Test:

1. A consents; A can read only repositories GitHub authorizes A to read.
2. B lacks consent; B is denied even though A has consent.
3. B consents using B's GitHub account; only B's actual GitHub permissions apply.
4. Swap/misroute B's source to A's association; deny before credential exchange.
5. Revoke A's consent or current Entra entitlement; A's next request and any replay/queue retry must fail without fallback.
6. Expire grant; fail, initiate fresh consent through managed flow, and never log OAuth codes/URLs/session URIs.
7. Misconfigure provider, audience, scopes, target or AWS role; deny and verify no direct-target escape.
8. Broker outage, target pending auth and tool catalog drift; deny. Measure revocation delay rather than claiming immediate propagation.

All these tests are **NOT_RUN** in the shipped archive. The offline `GRANTED` fixture is not an actual GitHub grant or vault receipt.

### Gate 07 — Operator defense and rollback

Describe secret redaction, GitHub OAuth callback handling, Token Vault user association, Entra issuer/subject, provider scopes, blast radius of shared Gateway IAM role, and incident response. Use CAMCP-49/50 live-evidence ledgers and obtain independent IAM/security review. Roll back to a disabled target or revoked trust entry, preserve sanitized evidence, and do not put bearer tokens, authorization URLs, consent codes or PII in student submissions.

## Local commands

```bash
python -m unittest tests.test_camcp55_consent -v
python -m unittest discover -s tests -q
python -m scripts.camcp55_consent_demo --out evidence/camcp55-offline.json
```

## Security invariants and limits

- Model instances and `operation_sha256` **are not** IAM/JWT proofs, bearer tokens or security signatures.
- `ConsentPreflight` never includes tenant ID, principal ID, provider ARN, access token, consent URL, or raw `association_ref`.
- JWT `iss` + `sub` must be established by an actual cryptographic verification layer with approved issuer and audience; validation of literal strings here is not cryptographic verification.
- Current entitlement and emergency revocation require real protected Graph/registry data; metadata timestamps do not establish Microsoft propagation guarantees.
- AgentCore Identity must enforce per-user-per-workload retrieval. Never allow the MCP caller to specify an unverified user ID or `X-Amzn-Bedrock-AgentCore-Runtime-User-Id` on its own.
- The remote GitHub `/readonly` endpoint, tool annotations and permitted scopes are not enough to prove repository-level authorization. The GitHub server must enforce repository membership on the **actual** GitHub user token and the Gateway must enforce its additional approved repository policy.
- Do not allow delegated-to-service fallback; do not forward the Entra bearer as a GitHub token.

Next: CAMCP-56 implements explicit repository metadata policy and argument-binding against approved repositories.
