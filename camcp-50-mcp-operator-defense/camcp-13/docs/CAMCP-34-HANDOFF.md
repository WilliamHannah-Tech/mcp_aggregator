# CAMCP-34 — Cross-Epic Handoff

| Epic | Receives from CAMCP-3 | What must be added |
| --- | --- | --- |
| CAMCP-4 Agent II | Verified principal, effective roles, exact tool identity, audit event | Classification, policy enums, routing constraints, capabilities, fail-closed engine |
| CAMCP-5 MCP-to-MCP auth | Inbound validated Entra user principal, no forwarded bearer | Downstream user/app delegation and auditable credential exchange, trust boundaries |
| CAMCP-6 GitHub MCP | Gateway target controls and client identity | GitHub OAuth, repo-specific policy, native GitHub permission checks |
| CAMCP-7 Cedar | Exact allowlist plus audit contract | Gateway policy enforcement, Cedar policy tests and deny overrides |
| CAMCP-8/9/10 | Correlation ID and explicitly permitted tool | Fresh authorization before each retry/side effect; queue data is untrusted |
| CAMCP-11 | Sanitized ALLOW/DENY metadata and operational logs | Durable tamper-resistant audit where required, alerting and incident handling |

**Blocking issue:** CAMCP-17's asynchronous worker does not reauthorize the current user. Do not let future agent workers execute privileged queued requests solely on serialized role claims. Direct AWS IAM invoke privileges may bypass Gateway authorization; review organization boundaries.

**Versioned deployment contract:** Always preserve Gateway interceptor, custom JWT, freshness, policy switches and target confirmations in CDK context. AWS change window must include negative tests and rollback that removes the target before the authorization boundary.

**Release status on creation:** local source complete; AWS and Entra deployment unverified; CAMCP-33 live L01–L18 not completed; security approval absent; no production rollout authorized.
