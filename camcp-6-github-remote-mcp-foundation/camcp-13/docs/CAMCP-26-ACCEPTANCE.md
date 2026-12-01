# CAMCP-26 Identity Acceptance Checklist

| Gate | Offline | Live |
|---|---|---|
| Cryptographic JWT signature / time / issuer / audience / tenant | Covered by synthetic tests | PENDING |
| Approved client `azp`, delegated `MCP.Access`, app roles | Covered by synthetic tests | PENDING |
| Correct current Entra role, cache expiry and privilege intersection | Covered by synthetic tests | PENDING |
| Shared emergency deny marker on every actual tool call | Interface tested with fake reader | PENDING |
| AgentCore Gateway front-door JWT rejection | Not simulated by local harness | PENDING |
| Verifier connected as trusted mandatory control | Not installed by local harness | PENDING |
| SQS / EventBridge replay prevention / reauthorization | Design check only | PENDING |
| Direct invocation bypass prevention | Design check only | PENDING |
| SaaS downstream permission boundaries | Design check only | PENDING |
| Sensitive-log redaction on live infrastructure | Synthetic report does not emit tokens | PENDING |

**Verdict:** All offline PASS does not complete this story; live integration and security reviewer sign-off required. See `CAMCP-26.md` for 18 live cases and ownership.
