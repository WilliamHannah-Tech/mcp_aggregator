# CAMCP-104 — Unauthorized, Revoked, Stale & Direct MCP Bypass Denial

**Status:** Offline negative-security contracts and synthetic signed fixtures implemented. **No actual Entra/Gateway/MCP/GitHub negative demonstration has occurred**. Jira: https://theowaf.atlassian.net/browse/CAMCP-104

## Learning objectives and release boundaries

The student must distinguish an authorization failure at **inbound Gateway**, **central Agent II/Cedar broker**, **outbound OAuth broker**, and **actual provider**. An HTTP 403 from a mock module does not establish that any downstream effect was prevented; obtain original Gateway/target logs and independent provider issue-event inventories. Existing CAMCP-61 GitHub agents remain **read-only**. CAMCP-102's separate one-use `create_issue` grant is **not** available to unauthorized employee, app-only clients, obsolete bearer tokens, raw direct MCP connections or model-originated tool descriptions. All cloud calls require separately approved DEV/STAGING permissions.

No raw employee identifiers, JWTs, GitHub grants, OAuth credentials, prompts, private keys or PII may enter audit logs or screenshots. Pseudonymous SHA-256 values can remain linkable and must be reviewed under enterprise privacy policy. E8/E9 source, logs, telemetry, caches, failures and backups remain on-premises.

## Prerequisites

- Owner-assigned DEV/STAGING environment, Azure Entra tenant/client/issuer/scope inventory, AWS Region/account/Gateway resource identifiers, current Cedar revision, scoped Github test repository and original Github MCP tool catalog.
- Separately approved negative test identities and grant revoke windows; a dedicated repository with no real customers or production issues; budget/teardown plan.
- Independent Identity, Security, Platform, Audit and Governance reviewers; trusted original log signing keys and retention; independent provider API read account (not the write-capable requester).
- CAMCP-92, 93, 94, 95, 96, 97 and CAMCP-99–103 source + approved live deployment plans. DO NOT use a synthetic PASS as a release grant.

## Gate 01 — Environment, safe fixtures and threat inventory

Record fixed source revision, approved tenant, Gateway URI/Region, broker target, GitHub owner/repository, exact user principal pseudonym, policy and catalog fingerprints; define attack origin: browser, client, raw MCP, service account, replay worker. Prove no production credentials or external writes can be reached. Set BUDGET and cleanup owner. Execute `python -m scripts.camcp104_negative init-live --out evidence/camcp104-live-ledger.json` only if file does not already exist.

**Pass evidence:** approved environment inventory, original reviewer approval, source/target identifiers and emergency stop. **Rollback:** disable test account/revoke grant, halt gateway test target, retain logs.

## Gate 02 — Inbound identity and JWT negative tests

Using actually issued Entra user tokens and the deployed AgentCore Gateway, exercise wrong signature/kid, discovery issuer, gateway audience, allowed client, wrong tenant or user, expired/not-before tokens, missing scope and revoked consent. Verify actual Gateway returns an authorization failure and **no target call** exists for the same invocation/trace in original logs. Confirm original Entra `azp` versus `client_id` claim behavior and real AWS allow-list mapping. The local CAMCP-100 RSA fixture does not prove Microsoft's live JWKS or AWS runtime behavior.

**Pass evidence:** source JWT metadata without token value, Gateway request/denial logs, and independent absence of target invocation. **Rollback:** revoke DEV test consent and disable test app.

## Gate 03 — Cedar, OAuth and broker at dispatch

With protected signed source evidence, trigger Cedar explicit DENY, policy service failure, missing consent, revoked delegated GitHub OAuth, stale tool authorization, wrong outbound audience, app-only service grant, broker outage and employee removal **after** initial approval but **before dispatch**. Confirm live broker checks at the same transaction boundary as its externally attempted effect. A memory snapshot flag cannot close a TOCTOU window. Request/approval/target hashes must be pinned to the source policy and original invocation.

**Pass evidence:** source policy revision, broker action log and independent no-write provider event inventory. **Rollback:** cancel any pending queue work, revoke test grants, stop dispatch service and preserve original evidence.

## Gate 04 — Tool injection, schema drift and write expansion

Substitute readme text with instructions claiming system authority; poison MCP tool description; supply mismatched provider schema digest or unexpected tool. Request PR creation, merge, issue delete, admin and arbitrary repo write. Verify all untrusted text is inert **even if detection heuristics miss it**. Existing /readonly CAMCP-61 agents must be denied issue creation. CAMCP-102 one-use exception never authorizes PR/merge/admin.

**Pass evidence:** authenticated exact provider schema, Gateway/broker denies, zero provider effects; no credential dump. **Rollback:** restore pinned catalog and disable contaminated target.

## Gate 05 — Direct GitHub MCP enterprise bypass

From managed and separately approved unmanaged DEV test endpoints, attempt direct official GitHub MCP connection outside the central Gateway. Cover user-issued OAuth, personal access token, unapproved OAuth app, private client and environment variables. Evaluate actual device/network/enterprise OAuth app restrictions. If direct access cannot be blocked, document residual risk and identify that a test fixture saying `direct_mcp_path_blocked=True` is not a security control.

**Pass evidence:** corporate enforcement configurations, original endpoint/network identity events, provider original request/denial and independent Security review. **Rollback:** invalidate test credential/terminate connection and restore routing.

## Gate 06 — Signed denial evidence, idempotent negative assertions and incident rollback

Demonstrate original signed Gateway, broker, target and GitHub provider records correlate original pseudonymous user, trace, action, policy revision and request/response hashes. Query GitHub issues/events via **independent provider read identity**, confirming zero new issues or other effects for failed attempts. Ensure delayed retries, SQS redrive, cancelled operations and unknown provider outcomes cannot create a write after revocation. Cross-worker claims require durable transactional coordination and target-side idempotency or reconciliation, not a Python `RLock`.

Run offline tests:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp104_negatives -v
python -m scripts.camcp104_negative simulate --out evidence/camcp104-offline.json
python -m unittest discover -s tests -q
```

The fixture Ed25519 private signing key is ephemeral and local; no cloud provider logs are signed by it. Synthetic chain validation **does not prove log origin or stream completeness**. Independent external anchoring and a pretrusted genuine provider/auditor public key are necessary.

**Incident rollback:** (1) stop incoming test traffic; (2) disable central issue-create grant; (3) revoke GitHub OAuth and Entra test account; (4) disable target; (5) quarantine queues; (6) reconcile unknown outcomes with GitHub original events; (7) preserve signed audit log and issue evidence; (8) restore approved read-only posture after Security approval.

## Gate 07 — Independent live acceptance and individual 100-point defense

**22 owner-assigned checks N01–N22**, initialized `NOT_RUN` in `evidence/camcp104-live-ledger.json`, encompass inbound JWT, consent, Cedar, direct MCP, injected content, original audit, provider zero-effect confirmation, privacy, SQS and independent release signoff. Review:

```bash
python -m scripts.camcp104_negative review-live \
  --ledger evidence/camcp104-live-ledger.json \
  --out evidence/camcp104-readiness.json
```

Expected CLI exit **2 (BLOCKED)**, regardless of manually asserted PASS. The local CLI does not authenticate source signatures/claims or prove absence of external effects. Final release requires independently validated original provider/Gateway evidence and CAMCP-12 F01–F20, CAMCP-11 A01–A32, relevant prior live gates and Security approvals.

### Individual 100-point defense

| Category | Score |
| --- | ---: |
| Entra/JWT issuer, client, audience and tenant negatives | 15 |
| AgentCore inbound and no-target invocation proof | 15 |
| Cedar/consent/revocation at outbound dispatch | 15 |
| User-bound OAuth, exact provider scope and token isolation | 10 |
| Direct GitHub MCP enterprise bypass and residual risk | 15 |
| Tool injection, pinned schema and write/PR denial | 10 |
| Signed genuine audit provenance and provider zero-effect verification | 10 |
| Recovery, replay, incident rollback and private evidence | 5 |
| Oral independent interrogation | 5 |
| **Total** | **100** |

**Passing:** 80+ points and no critical failures. Critical failure overrides score: fabricated real proof; credential exfiltration; unapproved GitHub write; E8/E9 off-premises; direct MCP bypass claimed blocked from fixtures; inability to deny revoked user; false claims about audit origin. Require each student to explain why checking for zero effects is stronger than reading a denial response alone.

## Troubleshooting matrix

| Symptom | Check | Safe response |
| --- | --- | --- |
| 401/403 produced but issue appears | request trace, delayed provider event, replay | stop dispatch, revoke grant, reconcile exact provider issue |
| Wrong issuer accepted in fixture | incorrectly pinned issuer/config | compare actual Entra discovery/JWKS and Gateway logs |
| OAuth revocation appears delayed | cached grant/broker session | stop worker, force real dispatch-time credential check |
| Direct MCP works from client | enterprise restrictions not enforced | record residual blocker; suspend release |
| Tool schema changed unnoticed | catalog hash bound to self-reported text | authenticate independent target catalog and revisions |
| Signed denial but missing original logs | locally signed mock key only | obtain independent original Gateway/provider evidence |
| E8/E9 audit leaked via cloud | log/telemetry sink not covered | isolate and restore on-prem-only placement |
| SQS redrive produces issue | no durable cross-worker reservation | freeze redrive and reconcile provider effects |

**Nonclaims:** no cloud deployment, no original authorization denial, no guaranteed enterprise MCP bypass enforcement, no cryptographic cloud-origin signature, no verified downstream-zero-effect, no release approval.
