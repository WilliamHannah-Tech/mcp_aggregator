# CAMCP-24 — Verified Entra Identity Contract & Client Allowlisting

## Goal
Only a **cryptographically verified Entra v2 access JWT** may become an internal user authorization principal. Never call `from_verified_claims` (the CAMCP-2 educational contract) on decoded JSON from a client or on unsigned forwarded headers. The production entrypoint for this stage is `EntraTokenVerifier.authenticate(raw_jwt)` in `src/identity/verified_principal.py`.

## Security architecture

1. CAMCP-23 AgentCore CUSTOM_JWT must validate the inbound bearer token at the managed Gateway ingress.
2. A **trusted authorization interceptor or tightly scoped execution adapter** must perform the CAMCP-24 role/client check *before* any MCP target is invoked. This stage supplies the library **but does not yet wire an AgentCore interceptor or Gateway target**. Its successful unit tests do not make the existing Gateway enforce role checks.
3. Independently validate JWT signature against Microsoft's tenant-specific public JWKS; pin `RS256`; validate exact tenant-specific `iss`, GUID API `aud`, `exp`/`nbf`/`iat`, `ver=2.0`, `tid`, approved Entra v2 `azp`, `scp=MCP.Access`, allowed application `roles`, end-user `oid` and `sub`.
4. Refuse `idtyp=app` in delegated-user flow; app-only machine identities need a distinct explicit service-auth policy in a future stage. Reject all malformed or missing claims and do not downgrade privilege.
5. Create an immutable `VerifiedPrincipal` containing only the fields needed for an authorization decision. It is **not a signed capability** and must not be accepted from an untrusted JSON/header. For cross-service hops, use a new audience-bound signed/verified assertion or trusted identity-chain mechanism; do not serialize user-supplied principals into EventBridge/SQS and blindly trust them.
6. Apply Agent II / Cedar authorization to each requested operation, including repository/resource, classification and side-effect constraints. Entra app roles are only one input.
7. Do not forward Entra bearer tokens to GitHub MCP. Use AgentCore Identity for separate downstream OAuth user delegation.

## Example trusted application entrypoint

```python
from src.identity.verified_principal import EntraTokenVerifier, sanitized_principal

verifier = EntraTokenVerifier(
    tenant_id='YOUR_TENANT_GUID',
    api_app_id='CAMCP_GATEWAY_API_GUID',
    allowed_client_ids={'CAMCP_PKCE_CLIENT_GUID'},
)

# Called only inside trusted ingress adapter, never from an untrusted claims body.
principal = verifier.authenticate(access_token)
policy_identity = sanitized_principal(principal)
# NEXT: call policy evaluation before invoking any MCP tool (future CAMCP-7).
```

The PyJWT JWKS resolver fetches public keys from a **fixed tenant GUID Microsoft discovery endpoint**. It must not accept JWKS URL, arbitrary signing key, or token-provided `jku` from the calling client. Guard outbound access to the Microsoft metadata host and review JWKS availability/caching. No token content should be written to logs.

## Live acceptance matrix (not yet executed)

| Scenario | Expected |
|---|---|
| Entra v2 signed token for permitted tenant/API/client, MCP.Access and Reader role | Authorized to *reach* an appropriate read-only tool only after policy evaluates ALLOW |
| Missing/expired JWT; bad signature; wrong issuer/tenant/audience; future nbf | Denied at gateway and/or trusted auth adapter |
| Correct signed JWT with wrong `azp` | Denied before target invocation |
| Correct signed JWT with missing `roles` or `MCP.Access` | Denied before target invocation |
| `idtyp=app` (app-only credentials) | Denied in delegated-user path |
| Forged `X-User-Roles`, `X-CAMCP-Principal`, or MCP tool input | Ignored; no caller-supplied identity becomes trusted |
| Role removed while token still live | Document token-expiry window; define revocation/staleness behavior in CAMCP-25 |
| Worker receives EventBridge/SQS message naming an employee | Event payload is not authenticated identity; require trusted authorization state / fresh policy evaluation |
| Authorized user tries an unauthorized GitHub repo write | Denied by future tool-level policy and GitHub credential scope |

## Operational gates

- Live Entra registrations (CAMCP-20, 21, 22) and Gateway (CAMCP-23) must exist.
- Deploy a trusted identity interceptor/adapter **before attaching any real MCP target**. Test its invocation order, failure behavior, verified claims availability, IAM identity, and inability to bypass Gateway through direct target invocation.
- Use only approved client app GUIDs from enterprise configuration, not self-reported request parameters.
- Enforce fail-closed on JWKS network failures, unknown `kid`, missing claims and any authorization-service errors.
- Log decision code and correlation ID; do not log access tokens, raw claims, user OIDs, subject IDs, or secrets.
- Integrate Cedar/Agent II and later downstream user-bound OAuth before GitHub writes.

## Build and test

`python -m unittest discover -s tests -v`

`python -m compileall -q src scripts tests`

All local fixtures use temporary RSA keys; no valid Entra token or tenant-specific data is included.

## Rollback

This story only delivers source code and does not change Entra or AWS resources. Rollback is reverting the IAM-protected identity adapter release if and when deployed; keep Gateway targets disabled during that operation.
