# CAMCP-2 negative-authentication matrix

| Scenario | Expected failure layer | Outcome |
|---|---|---|
| Missing Authorization header | Gateway inbound | 401 |
| Wrong signature or expired JWT | Gateway inbound | 401 |
| Wrong tenant OIDC issuer | Gateway inbound | 401 |
| Token for Microsoft Graph | Gateway inbound audience | 401 |
| Unapproved v2 azp client | Trusted policy gate | Deny |
| App-only token in user delegated tool | Trusted application policy | Deny |
| Missing MCP.Access scope | Gateway inbound or policy | Deny |
| No MCP role | App policy/Cedar | Deny |
| User deleted / assignment revoked | Identity / entitlement TTL | Deny after documented effective window |
| GitHub PAT supplied instead of Entra JWT | Gateway inbound | 401 |

Capture only status code, request correlation ID, test identity alias, policy reason and timestamp. No bearer token logging.
