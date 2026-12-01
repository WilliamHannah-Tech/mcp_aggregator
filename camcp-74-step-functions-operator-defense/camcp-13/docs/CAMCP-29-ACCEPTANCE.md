# CAMCP-29 live acceptance sheet

Status: **NOT EXECUTED** — use this sheet to record operator evidence.

| Gate | Evidence | Result |
|---|---|---|
| JWT01 approved client with valid delegated role obtains MCP discovery | status + correlation marker only | PENDING |
| JWT02 valid client with wrong Entra role denied | generic deny, zero tools | PENDING |
| JWT03 valid JWT from unapproved azp denied | generic deny, zero tools | PENDING |
| JWT04 revoked/missing/expired/forged token rejected | 401/403 category only | PENDING |
| JWT05 app-only token denied | generic deny, zero tools | PENDING |
| INT01 Gateway get_gateway shows exactly one REQUEST interceptor | sanitized config | PENDING |
| INT02 interceptor has passRequestHeaders true | sanitized config | PENDING |
| INT03 no Gateway targets attached | ListGatewayTargets=0 | PENDING |
| INT04 valid token + tools/call denied | 403 and no Lambda invocation | PENDING |
| INT05 no JWT/headers in CloudWatch | reviewer observation | PENDING |
| INT06 JWKS/interceptor outage fails closed | denied/no target calls | PENDING |
| IAM01 only specified interceptor Lambda invoke allowed from Gateway role | IAM review | PENDING |
| IAM02 direct demo Lambda invocation rejected for unprivileged principal | AccessDenied | PENDING |

## Student defense
Explain the difference between authentication, role authorization, entitlement freshness,
per-tool authorization and native downstream SaaS authorization. Demonstrate negative tests
without storing sensitive JWTs or user information.
