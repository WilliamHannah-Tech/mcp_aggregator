# CAMCP-92 — JWT Signature, Audience, Tenant and Delegated-Consent Enforcement

Jira: CAMCP-92 | Parent: CAMCP-11 | Stage: 11/12 | Current state: **OFFLINE LOCAL CRYPTOGRAPHIC TESTS ONLY**.

## Objectives

Use **actual cryptographic RSA signatures** with local, disposable test keys to teach issuer, JWKS pinning, audience isolation, expiry, not-before, issued-at, tenant, principal, approved client, `scp` delegated scopes and current consent. Never confuse the local RSA cryptographic check with a verified Microsoft Entra issuer, signed discovery document, Azure cloud identity or Cedar decision. The module does not fetch JWKS, exchange credentials or dispatch to MCP. The standalone handler always denies.

The service-boundary design uses **two distinct audience-scoped tokens**: a gateway token with `aud = api://agent-ii-gateway`, and a separately issued MCP token with `aud = api://github-readonly-mcp`. Never pass the gateway bearer token through to MCP. Both records bind `tid`, `oid`, `azp`, current required delegated scope, current principal, trust policy revision and current consent. No model can supply the pinned signing key, tenant authorization or Cedar permit.

`src/jwt_boundary.py` accepts only `RS256`, locally pinned minimum-2048-bit RSA public keys, and explicit safe header keys. Rejects untrusted `jku`, `jwk`, `x5u`, `crit`, algorithm confusion, unknown or stale `kid`, changed key snapshots, and forged model fields. Claims are validated using the injected test clock. `roles` does **not** substitute for the required user-delegated `scp` claim. Some real Entra versions use `appid` instead of `azp`; pin the exact issuer/version and application profile during live integration rather than automatically accepting both.

## Seven student gates

### Gate 01 — Inventory and trust roots

Review CAMCP-91's protected case manifest and CAMCP-11 trust boundaries. Check repository files. No real employee JWTs, keys or secrets may appear in student screenshots or JSON evidence. Approved local cryptographic test key is **ephemeral** and generated only in process.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp92_jwt -v
```

**Evidence**: key-pinning and identity-audience diagram without any private key values.

### Gate 02 — Verify signed access token bytes

Inspect `verify_stage`: signed JWT must use RS256, have `kid` in the protected local trust registry and valid signature, issuer, `aud`, timestamps and the expected principal and delegated scope. The source does not follow header-supplied URL or key hints, and does not accept a model-supplied signing key. Test signature tampering, mismatched issuer and algorithm `none`.

**Evidence**: sanitized negative-test output.

### Gate 03 — Validate expiration, audience and tenant

Run expired token, premature nbf, future iat, overly old iat, wrong tenant, wrong `oid`, wrong application `azp`, wrong single `aud` and list/multi-audience inputs. Both cryptography and current context must pass. A string substring is insufficient to grant an exact delegated scope.

**Evidence**: matrix of expected denial vs observed denial.

### Gate 04 — Validate current consent and Cedar at BOTH boundaries

Test `review_token_pair`: gateway and MCP must have **different** audiences, **different token bytes**, matching principal and tenant, matching policy revision, current delegated consent, current Cedar ENFORCE+permit, a bound broker, read-only target and enterprise direct-MCP bypass block. Re-check protected sources after local signature review. No read authorization can be inferred simply because a token is cryptographically valid.

**Evidence**: revoked outbound consent, wrong policy revision and bypass-denial screenshots.

### Gate 05 — Fault injection and safe receipts

Simulate unavailable trusted key source, revoked broker, stale policy and key rotation during review. Fail closed without logging raw tokens, secrets or user IDs; a SHA-256 fingerprint is not an anonymity or privacy guarantee if underlying IDs are guessable. Real deployment needs independent JWKS provenance, key rollover, cache invalidation and token revocation design.

**Evidence**: negative tests and receipt JSON redaction review.

### Gate 06 — DEV/STAGING independent acceptance (**NOT_RUN**)

These 16 live gates are the entry criteria for security signoff. Do **not** mark them PASS using local RSA test keys:

| Gate | Live check | Current |
|---|---|---|
| J01 | Entra discovery / issuer metadata authenticated and pinned | NOT_RUN |
| J02 | Azure JWKS origin and `kid` validated; safe rollover | NOT_RUN |
| J03 | Valid user delegated gateway access token verified | NOT_RUN |
| J04 | Wrong issuer, audience and alg denied at gateway | NOT_RUN |
| J05 | Expired/nbf/iat negative cases at gateway | NOT_RUN |
| J06 | Tenant/user/application mismatch denied | NOT_RUN |
| J07 | App-only roles cannot impersonate delegated user scp | NOT_RUN |
| J08 | Current user consent checked independently of JWT | NOT_RUN |
| J09 | Cedar ENFORCE and real policy decision bound to action | NOT_RUN |
| J10 | Revocation after authentication aborts outbound dispatch | NOT_RUN |
| J11 | Audience-specific token exchange occurs in broker only | NOT_RUN |
| J12 | Gateway bearer token rejected at MCP resource | NOT_RUN |
| J13 | Wrong MCP audience/target/readonly scope denied | NOT_RUN |
| J14 | Direct GitHub MCP bypass enterprise-blocked or documented limitation | NOT_RUN |
| J15 | Real token and auth failures safely audited without leaks | NOT_RUN |
| J16 | Security + Identity signoff on original authenticated evidence | NOT_RUN |

**Evidence**: original immutable log identifiers (sanitized), key/source provenance, actor/tenant, policy revision, checked network deny, reviewer identity and signed external evidence. Actual enterprise bypass prevention must be tested independently of Agent II.

### Gate 07 — Individual defense (100 points)

Identity JWT signature/issuer 20; audience and delegated scope 20; tenant/client/user binding 15; Cedar+revocation 15; MCP token exchange and bypass 15; failure-mode/logging 10; oral demonstration 5. Automatic failure for token relay, acceptance of unsigned tokens, disabling Cedar, fabricated live evidence, cross-user permission grant or unauthorized writes.

Questions: Why does a valid signature not authorize a GitHub tool? What distinguishes `aud` from `azp`? Why is a `roles` claim not a delegated `scp`? Why must brokered outbound calls use a new audience-scoped token? What is wrong with pulling `jku` from an untrusted token header? What happens when a token is valid but the employee has just been revoked? How would you pin and rotate signed Entra JWKS? Why is a local RSA test NOT an Entra acceptance test?

## Commands

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp92_jwt -v
python -m unittest discover -s tests -q
python -m scripts.camcp92_demo --out evidence/camcp92-offline.json
python -m compileall -q src scripts tests
```

## Release limitations / rollout / rollback

Current `ProtectedAuth` and `ProtectedJWKS` are **fixture source shapes**, not authenticated Entra JWKS or Cedar evidence. This exercise does not test actual Microsoft Entra ID, external OAuth provider metadata, x5c chains, key publication, a consent broker, live Cedar, actual GitHub MCP, JWT data-protection controls, real network isolation or actual credential exchange. `review_token_pair` re-reads policy but leaves TOCTOU gaps: authorize again at outbound dispatch and after retries. Access tokens may have resource-specific claims in actual Entra deployments; pin token version and profiles in the approved deployment plan.

When a live negative test fails to deny: immediately disable further MCP outbound calls, revoke test grants, isolate broker, preserve original signed logs, roll back trusted config to the previous pinned revision, and require Identity/Security release approval before retry. Do not rotate or publish a private key in a student artifact.

Sources: [Microsoft Entra access token claims](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference), [JWT RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [OAuth 2.0 Security BCP RFC 9700](https://www.rfc-editor.org/rfc/rfc9700).
