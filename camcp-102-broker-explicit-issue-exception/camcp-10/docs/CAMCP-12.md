# CAMCP-12 — Final GitHub MCP Demonstration — seven-gate lab

**Epic:** [CAMCP-12](https://theowaf.atlassian.net/browse/CAMCP-12). **Status:** initial source-only foundation, not deployed. **Child stories:** CAMCP-99–106. **Safety:** no live GitHub issue or PR is created by this lab. No AWS, Entra, Cedar, GitHub or MCP calls occur. All live security gates are **NOT_RUN**.

## Architecture and essential authorization distinction

Proposed production path: **Entra user authentication → AgentCore Gateway inbound JWT authorizer → Agent II Cedar ENFORCE on original principal → central user-bound OAuth broker → approved official GitHub MCP target**. Actual outbound target user OAuth consent/association and official MCP tool capabilities must be verified for the chosen endpoint/tenant. Never pass an Agent II audience access token unchanged to GitHub MCP.

Prior CAMCP-61 and CAMCP-83–95 tasks restrict GitHub to `/readonly`. The final epic explicitly requires an authorized **tracked issue or PR creation**, which is a new **write capability**. We do **not** alter or weaken the original read-only policy. We use a dedicated demo repository, a separate user-consented token with least privileges, a specifically approved `create_issue` exception and human confirmation bound to exactly one invocation and repository. The initial implementation **does not allow PR creation**, merge, issue edit, delete, admin or broad repository mutation. Existing specialists stay read-only. Each live issue creation must be idempotent or independently reconciled and fully audited.

## Gate 1 — Approved sandbox and reproducible source

Prepare a dedicated dummy repo with **no sensitive real data**, pinned code commit, tenant, test identities, consent constraints, IAM roles, gateway target and policy version. Check external code and tool schemas before any live action. Do not use a real employee's personal token. Keep the issue title/body fixed in the demo and obtain explicit approval prior to a remote write. Decide approved retention/cleanup—do not auto-delete audit-relevant demo issues.

## Gate 2 — Entra and AgentCore inbound authentication

Test authentic signed Entra access tokens, issuer discovery, audience, tenant, azp/client binding, expiration, scope and token revocation. Deny malformed, expired, wrong audience, wrong tenant and unapproved application **before any downstream invocation**. Record independent gateway access logs. Inbound JWT authentication is not proof of Cedar authorization or user-bound GitHub consent.

## Gate 3 — Cedar and user-bound GitHub OAuth

Check fresh employee permission and consent, scope intersection, Cedar `ENFORCE`/PERMIT, exact repo and tool, broker outbound audience, and target trust. Configure user OAuth on the actual MCP target rather than relying on static credential-sharing. The read-only path remains read-only. A `create_issue` test requires an explicitly separate, short-lived, one-use approval tied to original user, tenant, repo, policy revision, invocation, exact tool and proposed content digests. Broker dispatch must atomically reserve and consume approval; the local `review_demo` does **not** implement atomic consumption.

## Gate 4 — Authorized tracked issue

After the authorized user separately approves, submit the fixed harmless demo issue through **the actual central MCP path**. Capture the original provider URL, issue number, returned target action, trace ID and immutable/auditable source receipt. Independently verify the issue exists, and verify the original user context, not a shared service identity, provided the permitted scope. No execution is performed by this source lab.

## Gate 5 — Negative cases and restricted Terraform review

Show wrong user/issuer/audience, revoked consent, Cedar DENY, broker failure, catalog drift, direct GitHub MCP bypass, unapproved `create_pull_request`/delete/merge and poisoned README prompts all produce no unauthorized downstream write. Run the existing CAMCP-84–86 repo→security→compliance evidence flow against a pinned **synthetic Terraform repo**, but require separate actual-source provenance before asserting live findings. Any optional tracked issue created from a finding requires fresh human approval and exact source citations. Preserve E7 company-cloud/on-prem and E8/E9 on-prem-only policy.

## Gate 6 — Replay, audit and rollback

Inject failures after potential GitHub success; correlate with provider issue URL before deciding whether to retry. Use durable transactional claim and target idempotency/reconciliation (not Python RLock) across Lambda workers. Audit trace, user/tenant fingerprint, agent, policy, tool, repo, revision, issue URL and current consent. Verify inability to bypass gateway with direct OAuth or personal tokens, or document enterprise residual risk. Pause the gateway, revoke consent and credentials, deny new tasks, quarantine ambiguous effects, preserve original audit evidence and perform verified recovery after incident review.

## Gate 7 — Independent DEV/STAGING acceptance and 100-point defense

Use all 20 pinned `F01`–`F20` gates in `evidence/camcp12-live-ledger.json`. Independently review original Entra, Gateway, Cedar, credential broker, GitHub MCP/GitHub issue, network/audit and resilience logs. Maintain CAMCP-11's earlier 32 live gates **NOT_RUN until separately passed and authenticated**; completing CAMCP-12 demos alone cannot erase those blockers. Reviewers must be distinct from evidence producers. The Python ledger validates only record shape; it cannot authenticate evidence or sign off releases.

### 100-point individual defense

| Topic | Points |
|---|---:|
| Real Entra JWT / Gateway inbound authorization | 15 |
| Original principal / Cedar ENFORCE | 15 |
| User GitHub OAuth consent and token audience | 15 |
| Read-only vs isolated write exception | 20 |
| Negative user / revocation / direct bypass | 15 |
| Source-anchored Terraform review | 5 |
| Replay / audit / incident rollback | 10 |
| Oral live incident analysis | 5 |
| **Total** | **100** |

Score >=80 is an academic pass only. **Automatic security fail:** unauthorized issue, shared/personal token leakage, bypass, E8/E9 egress, fabricated issue evidence, unsafe replay, or false production signoff.

## Local usage

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp12_foundation -v
python -m unittest discover -s tests -q
python -m scripts.camcp12_demo simulate --out evidence/camcp12-offline.json
python -m scripts.camcp12_demo review-live --ledger evidence/camcp12-live-ledger.json --out evidence/camcp12-readiness.json
```

Live review intentionally exits **2** (release blocked). `init-live --out <new path>` refuses to overwrite any existing evidence.

## Release blockers

1. Actual Entra/OAuth and Gateway configuration, and secure on-behalf-of association.
2. Real Cedar ENFORCE and independently locked-down direct target access.
3. Narrow user-consented issue-creation scope and one-use transactional approval.
4. Authentic issue URL and original GitHub event with user/trace correlation.
5. Durable retry/unknown-outcome reconciliation, FinOps and E7–E9 egress evidence.
6. All 20 final live gates, outstanding CAMCP-11 gates, independent source evidence, signoffs and production change approval.

**Official documentation**: [AgentCore Gateway construction](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-building.html), [MCP server targets and OAuth](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html), [Gateway inbound authorization](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html), [Gateway outbound authorization](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-outbound-auth.html).
