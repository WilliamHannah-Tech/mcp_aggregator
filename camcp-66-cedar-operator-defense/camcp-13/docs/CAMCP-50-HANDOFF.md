# CAMCP-50 — Security handoff and acceptance blockers

**Epics CAMCP-1–5 are not production-certified.** Their source foundations may be implemented, but AWS acceptance evidence remains outstanding. Do not treat package creation or local unit tests as go-live authority.

## Mandatory evidence before activating real downstream MCP tools

- CAMCP-33/34 AgentCore inbound JWT, signed identity, mandatory interceptor, Graph entitlement and strongly consistent emergency deny live PASS.
- CAMCP-41/42 reviewed Cedar ENFORCE policies and actual external egress denial proof; no silent `LOG_ONLY` bypass.
- CAMCP-43/44 exact IAM-scoped registry reader and MFA-protected admin writer, conditional transaction and independent durable audit.
- CAMCP-45 actual GitHub OAuth App and unique provider callback, separate consent, token vault user isolation and least scopes.
- CAMCP-46 service workload identity reviewed, exact OAuth issuer/audience enforcement and SigV4 signer/role policy; no delegated fallback.
- CAMCP-47 actual GatewayTarget binding, approved provider and expected permissions, no unregistered targets.
- CAMCP-48 current authorization and consent binding per user/tenant/target/revision, including retries.
- CAMCP-49 L01–L18 live evidence and reviewer signature validation, including direct bypass and queue replay. Mark L15 BLOCKED if worker-side IAM and durable idempotency are absent.
- CAMCP-50 operator controls, working alerts/cost visibility, owner, documented rollback, reviewed incident runbook and individual student defense.

## Evidence provenance and release gating

The `camcp50_handoff` checker intentionally cannot validate a true AWS account, network path, GitHub OAuth token, signature or a user's consent. A complete ledger is **only a structurally complete checklist**. The separately authorized security reviewer must inspect signed primary evidence (AWS account/Region, CloudTrail/CloudWatch refs, IaC diff, credential provider ARN, change ticket, test identities, request correlation IDs and timestamp), verify cryptographic signatures and make a recorded decision. No unreviewed production promotion.

## Subsequent epic

CAMCP-6 inherits the invariant that no agent, worker, MCP server or service account may acquire permissions that were not granted to the verified current principal and approved target. Preserve tenant isolation and separate workload grants. Reauthorize current job and target policy on every dispatch. Use auditable, restricted model egress and no E8/E9 external route.
