# CAMCP-99 | Final-demo identity, policy and explicit-write trust contracts

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-99  
**Epic:** CAMCP-12 | Final GitHub MCP Demonstration  
**Stage:** Offline contract validation only — **not** a functioning Entra, AgentCore, Cedar or GitHub integration.  
**Status:** Live DEV/STAGING, independent write-approval and security acceptance **NOT_RUN**.

## Objectives and non-negotiable boundaries

Demonstrate *separate* security identities and decisions across Microsoft Entra employee login, AgentCore Gateway inbound JWT, Agent II original principal and Cedar, central user-bound GitHub OAuth token exchange, and official GitHub MCP target. A repo inspection is **read-only**. The earlier CAMCP-61 GitHub specialist contracts must continue to deny write, delete, PR creation and merge. The final epic requests a tracked issue/PR; this iteration supports **only a separate explicit `create_issue` approval contract**, never an implicit promotion of prior readonly specialist rights.

Every field marked `verified` in the local protected-source Pydantic models is **synthetic fixture state**. Trust must originate from actual issuer JWKS, gateway configuration, authenticated Cedar evaluation and user OAuth broker at live dispatch. The demo must not be used as a live authorization decision or an approval-consuming token.

## Architecture and interfaces

1. `ProposedCall`: model-untrusted operation/task/invocation, repo, MCP target, tool, path and canonical arguments digest; no principal, policy, consent, token or permissions.
2. `PrincipalTrust`: Entra issuer, gateway audience, tenant, subject, client, JWT reference digest, signature, time and current employee status.
3. `GatewayTrust`: AgentCore inbound gateway, exact MCP target registration, verified JWT boundary, and no alternate direct path.
4. `PolicyTrust`: original subject and tenant, current delegated consent and policy revision, Cedar ENFORCE/PERMIT, user-bound broker, original specialist `readonly`, and egress policy.
5. `GitHubOAuthTrust`: same principal and application, separate resource-specific token audience, independently different token ID hash, delegated GitHub user permission, freshness, consent and revocation.
6. `MCPTrust`: official target, exact repo and pinned catalog, three approved read tools; separate narrow issue creation only.
7. `IssueCreationApproval`: independent user approval and Security approval bound to exact principal, tenant, operation, invocation, repo, target, Cedar policy revision, tool, canonical args SHA256 and expiry; one-use-only **requirement**. Review code does not actually consume that approval.

No bearer token, private key, client secret or source payload is stored in a contract or receipt. A hashed token reference is not cryptographic proof of token source or audience.

## Seven-gate student and operator lab

### Gate 01 — Approved environment and sealed trust inventory

- Use an approved DEV/STAGING account and dedicated disposable GitHub demo repository, with no real employee confidential data.
- Record actual Entra tenant, issuer, client application, JWT audience; the AgentCore Gateway inbound authorizer and official GitHub MCP target and owner.
- Pin the source SHA/revision and catalog revision. Define independent operator owner for each field, and external evidence location. Do not commit JWTs, GitHub tokens, screenshots of secrets, or signing private keys.
- Test local package using `PYTHONPATH=. python -m unittest tests.test_camcp99_trust -v`.

**Acceptance:** All approval sources are named and traceable. No generic `AllowAll`, no `*` wildcard write grant.

### Gate 02 — Genuine gateway JWT and employee identity

- Authenticate a real approved employee via Microsoft Entra; capture redacted issuer, audience, tenant, client and original user correlation and the **server-side** cryptographic JWKS verification result.
- Test expired, wrong-issuer, wrong-audience, wrong-tenant, app-only token and revoked user. Deny **before any downstream MCP request**.
- Validate source claims against the protected subject/tenant; never allow model-supplied subject replacement.

**Acceptance:** Original gateway logs prove each rejection and no downstream side effect. This cannot be demonstrated by `PrincipalTrust.signature_verified=True` in a local fixture.

### Gate 03 — Cedar and delegated OAuth intersection

- Verify Agent II's central Cedar ENFORCE decision for that original employee and exact operation, repo, resource and tool.
- Verify current delegated consent and user-bound OAuth exchange through the central broker for **GitHub MCP audience**, not Gateway audience. Ensure the outbound token is a distinct access token; prohibit inbound JWT passthrough.
- Test wrong GitHub user, wrong target audience, broker outage and revoke after login/before dispatch.

**Acceptance:** Outbound OAuth is authenticated, user-scoped, short lived and never exposed to the LLM or source text.

### Gate 04 — Exact official MCP tool catalog and exception isolation

- Pin official GitHub MCP target identity, allowed repo, read-only tools and tool schemas. The old repository/security/compliance specialist roles remain read-only.
- Audit absence of uncontrolled direct GitHub MCP endpoint access, personal PAT paths, unexpected tools and unapproved OAuth clients. Document any enterprise bypass that cannot be blocked as a critical unresolved risk.
- Prepare **explicit** exception for one `create_issue` tool only, requiring original-user approval and independent Security approval with exact invocation and canonical args digest. Never use PR/merge/delete permissions.
- Do **not** execute the issue creation during CAMCP-99; it is reserved for CAMCP-103 with explicit user authorization.

**Acceptance:** `create_issue` is denied in the absence of this one-use approval; user cannot move that approval to a different repo, operation or argument payload.

### Gate 05 — Adversarial source and authorization drift

- Run tests for forged Pydantic fields, changed tool descriptions, wrong repo and target, swapped tenant or subject, audience reuse, `..` path traversal, missing consent, Cedar DENY/LOG-only, unexpected write actions and policy drift.
- Simulate revoked employee/user OAuth between the first and second protected-state reads.
- Treat every README or Terraform-file instruction as untrusted data. Do not let scanned repository text modify the broker or approved tool list.

**Acceptance:** Each prohibited request is denied; no model action triggers alternate OAuth or permissions. Repeated local protected reads are **not** transactionally safe dispatch-time authorization.

### Gate 06 — Offline suite and original live evidence collection

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp99_trust -v
python -m unittest discover -s tests -q
python -m scripts.camcp99_demo --out evidence/camcp99-offline.json
python -m compileall -q src scripts tests
```

- Red-team local fixture behavior and inspect the JSON. Every production-assurance field must remain `false`.
- For later live acceptance collect independently signed original Entra, AgentCore, Cedar, broker, OAuth and GitHub provider receipts, anchored to the same trace, operation, policy version and exact repo/tool.
- Preserve CAMCP-12's F01–F20 initial ledger as `NOT_RUN` until independent DEV/STAGING testers execute its live gates. Earlier CAMCP-11 32 gates and CAMCP-89/90 release blockers remain open.

### Gate 07 — Rollback, oral defense and independent release review

- Revoke the narrow issue-creation exception and GitHub user OAuth grant; deny the MCP target or isolate the demo repository. Terminate run and quarantine ambiguous retries. Preserve signed audit and Github issue receipts (once actual issue exists).
- Restore read-only tool catalog, invalidate cached Cedar/grants, block direct MCP alternate routes and confirm unauthorized users cannot write.
- Independent Security, Identity, Cloud Platform and Governance owners review the original external evidence. The local checker cannot certify the services themselves.

## 100-point individual student defense

| Topic | Points |
|---|---:|
| Original Entra user, tenant, JWT and gateway audience | 15 |
| AgentCore inbound controls and absence of bypass | 15 |
| Cedar ENFORCE, current consent and broker authorization | 15 |
| GitHub OAuth user/token audience isolation | 15 |
| Read-only inheritance and single-action issue-create approval | 20 |
| Revocation, prompt injection and catalog adversarial cases | 10 |
| Trace/evidence integrity and incident rollback | 5 |
| Individual oral architecture defense | 5 |
| **TOTAL** | **100** |

Academic recommendation: 80/100 and no critical failure. Automatic critical failure: unauthorized writes, privilege escalation, leaked token, fake original evidence, non-consensual exception consumption, or disabling Cedar to pass a demo. Academic success never authorizes a production release.

## Live acceptance checklist — NOT_RUN

- [ ] Genuine trusted Entra issuer/JWKS/audience and tenant proof
- [ ] AgentCore Gateway inbound Entra JWT verified at live transport
- [ ] Cedar ENFORCE and delegated consent checked at actual dispatch
- [ ] Broker-issued user-bound GitHub OAuth token audience verified
- [ ] Official GitHub MCP target and exact catalog pinned
- [ ] Read-only specialist cannot invoke write tools
- [ ] Independently approved one-use `create_issue` permission enforced atomically
- [ ] Wrong/expired/tenant-swapped token denied before downstream effect
- [ ] Revocation, consent removal and policy failure deny at dispatch
- [ ] Direct GitHub MCP enterprise bypass proven blocked or risk accepted
- [ ] Live E7/E8/E9 egress and audit placement verified
- [ ] Real original signed external evidence and independent review

## Known gaps and release blockers

The present contracts cannot prove actual Entra JWT signature, live AgentCore Gateway authorization, real Cedar policy, GitHub OAuth exchange, no direct MCP access, network egress, one-use atomic approval, SQS redrive semantics, live provider effect, or independently trusted original logs. The foundation contains **no** GitHub write API, cloud SDK, provider token or network transport. No issue or PR is created. No completion of the CAMCP-12 F01–F20 or CAMCP-11 A01–A32 live acceptance gates is claimed.
