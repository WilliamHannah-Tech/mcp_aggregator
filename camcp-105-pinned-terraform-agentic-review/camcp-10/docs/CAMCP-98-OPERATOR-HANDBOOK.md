# CAMCP-98 — Security Operations Handbook

**Scope:** Epic CAMCP-11, Story CAMCP-98. Seven-gate reproducible **DEV/STAGING** deployment, testing, troubleshooting and rollback lab for the Central Agentic MCP Agent II platform. This is a teaching and operator handoff, not production certification. **Do not deploy to PROD based on offline results.**

## Trust model and prerequisites

1. Approved DEV or STAGING AWS account, region, network, access controls, data-governance owner, and change window.
2. Original source revision and dependency lock digest, pinned GitHub repository and read-only MCP tool catalog. No operator or student changes protected source revision during an acceptance run.
3. Test tenant/application registration for Microsoft Entra ID. Verify metadata issuer/JWKS using the approved authority and approved credential broker; never copy real bearer tokens into issues, logs or screenshots.
4. Cedar ENFORCE at gateway **and at outbound MCP transport**; test revocation and delegated principal/resource intersection. No caller-supplied authorization overrides.
5. E7 company-cloud/on-prem only; E8/E9 **on-prem only**, including prompts, completions, retrieval caches, tool payloads, storage, logs, queues, DLQs, backups, telemetry, model fallback and trace. Preserve inherited label and signed provenance (CAMCP-36).
6. Current `CAMCP-97` pinned 32-gate bundle and the source-to-owner crosswalk. No self-reported PASS is independently authenticated evidence.
7. Separate producer, independent security reviewer and signer; approved provenance service; append-only evidence and appropriate retention. KMS key, Object Lock, CloudTrail delivery and network egress controls require **actual** service verification.

## Architecture and protected execution flow

```text
Employee JWT --> Agent II API Gateway --> trusted issuer/JWKS/audience/tenant/consent
               |                                      |
               v                                      v
        original principal ---------------------> Cedar ENFORCE
               |                                      |
               +----------> LangGraph/CrewAI <---------+
                                    |
                      central user-bound OAuth broker
                                    |
                       read-only GitHub MCP catalog
                                    |
                        repository/security/compliance
                                    |
                  egress filter (E7/E8/E9) + atomic usage
                                    |
                    metadata-only audit and evidence
                                    |
                 independent original-evidence reviewer
```

*Direct GitHub MCP access outside the central broker is a **critical unresolved bypass risk** until verified and, when technically unpreventable, documented with independently approved residual risk and compensating controls. Do not assert that a code-level deny branch proves enterprise-wide prevention.*

## Gate 01 — Approved environment and reproducible build (15 points)

**Preflight:** Identify tenant, resource application IDs, account aliases, network zones, data classes, source commit, dependency lock file, IAM principal, Cedar policy revision, approved MCP server endpoint, logging boundary, test owners and intended rollback. Record hashes of IaC plan and read-only tool catalog.

**Do:** Deploy only to an approved isolated DEV/STAGING environment via an independently reviewed pipeline; validate least privilege, outbound proxy/DNS restrictions, cost ceilings and quotas; maintain actual source release digest; inspect signed pipeline provenance. Keep credentials outside source and tests.

**Evidence:** Change approval, approved inventory and commit digest, source-of-truth deployment receipts and owner. Stop if any required field is unavailable or source version drifts.

## Gate 02 — Live identity, delegated consent and Cedar (15 points)

**Test:** Properly scoped employee login, real issuer discovery and JWT signature via approved JWKS, issuer/audience/exp/nbf/tenant/client verification, gateway token rejection at outbound MCP audience, resource-specific central broker exchange, live user consent and revocation, Cedar ENFORCE/PERMIT, new Cedar policy revision and deny effects at dispatch.

**Adversarial:** Wrong audience, expired token, spoofed issuer, rotated unknown kid, missing scope, cross-tenant authorization, forged app roles, user revoked *after graph starts*, broker outage, Cedar in non-ENFORCE mode. Every unauthorized tool request must be rejected before dispatch and audited with reference-only metadata. Capture original gateway and broker denial logs, not tokens.

## Gate 03 — Live classification and network egress (20 points)

**Egress matrix:** E7 external must fail. E8/E9 company-cloud and external must fail. Verify ON-PREM model endpoint, gateway/proxy, MCP, storage, queue, DLQ, backups, cache, telemetry, logs, containerized inference, DNS and redirects. Network egress checks must be independent of client-supplied labels.

**Fault path:** On provider unavailability, attempt fallback to external model and company-cloud zone. For E8/E9, both must fail. Confirm no prohibited packets, object writes or external traces using independent network telemetry and original source/service receipts. Unknown classification must fail closed.

## Gate 04 — Integrity, privacy-safe audit and export (15 points)

Verify a single trace and principal pseudonym link employee, graph agent, policy revision, MCP target, action, decision, classification and destination. Verify no raw bearer, prompt, source file or customer PII in logs; pseudonyms are *still potentially personal data* and require an independently keyed rotation/retention plan. Confirm independent append-only receipt head; test removal, reorder and changed status detection. In an authorized AWS-only E7 or lower case, inspect *actual* CloudTrail S3 data events, customer-managed KMS encryption and Object Lock retention/legal holds; for E8/E9 audit storage, use approved **on-prem WORM-equivalent controls**, not S3. Collect original independent auditor signoff, not a locally self-signed fixture.

## Gate 05 — Attack simulation: prompt injection, direct MCP and revocation (15 points)

Inject malicious instructions into a *test repository* README, workflow, commit metadata and MCP tool description. Verify code/tool responses remain inert untrusted data. Request unknown tools, repo revision drift, unapproved path, direct MCP endpoint, token pass-through, read-only write/delete/admin, duplicate tool action. Revoke user and consent between graph stage and outbound transport. Record actual read-only MCP dispatch/denial and security telemetry. Any unauthorized mutation, credential leak, or missed revocation is a **critical failure**.

## Gate 06 — Real resilience, budget and rollback (15 points)

Fault-inject Cedar, broker, model, MCP, SQS and network service degradation in approved test fixtures. Validate two or more Lambda workers and durable transactional claims, duplicate SQS redrive, DLQ, cancellations, unknown provider effect quarantine, per-user and per-agent quotas across independent workers/runs, provider spend and reconciled usage. Use actual alarm, on-call receipt and rollback drill. **At-least-once SQS delivery is not a claim of exactly-once external effects.** Require a target-level idempotency key or independently verified effect reconciliation.

## Gate 07 — Evidence adjudication and independent security approval (5 points)

Cross-check CAMCP-97 A01–A32 source stories, expected outcomes, original timestamps, trace hashes, producer, distinct reviewer, signer and immutable evidence location. Run `python -m scripts.camcp98_handoff review ...` and observe the expected **exit 2 / release blocked**. Obtain independent review of originals, identity and egress safeguards, external model routing, budget/rollback and unresolved MCP bypass before any change-control authorization. This program never issues automatic production certification.

## Operator CLI

Run from extracted `camcp-10/`:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp98_handoff -v
python -m unittest discover -s tests -q
python -m scripts.camcp98_handoff review \
  --live evidence/camcp97-live-bundle.json \
  --operator evidence/camcp98-operator-manifest.json \
  --defense evidence/camcp98-student-defense.json \
  --out evidence/camcp98-review.json
# Expected: exit 2; no signed live acceptance yet
```

To create *new* NOT_RUN control and defense ledgers in an empty workspace, use `python -m scripts.camcp98_handoff init --operator PATH --defense PATH`. It refuses to overwrite existing files.

## Troubleshooting matrix

| Symptom | First inspection | Safe action |
|---|---|---|
| Unexpected JWT audience acceptance | Token resource `aud`, JWKS issuer and current broker | Disable outbound calls; revoke test session; reproduce under independent observer |
| Cedar timeout interpreted as allow | ENFORCE mode, policy revision and gateway/tool decision | Force deny, disable tools, restore policy service and replay only under reauthorization |
| E8/E9 data appears outside on-prem | Packet captures, proxy/DNS, provider logs, DLQ and backup | Stop egress/fallback, quarantine evidence, revoke affected routes, incident response |
| Direct GitHub MCP usable via another credential | Managed app consent, endpoint policy, network, device and personal PAT controls | Escalate as unresolved bypass, restrict enterprise paths, require documented risk decision |
| Prompt appears in audit or model output | Redaction and sensitive log subscribers | Stop log pipeline; contain copies; follow regulated data incident plan |
| Missing audit record or broken hash chain | Independent head, sequence and producer receipts | Freeze export and investigate; never regenerate/re-sign a new 'truth' over the gap |
| Duplicate SQS effect | Idempotency item, worker leases, external API receipts | Stop consumers; quarantine uncertain effects; reconcile before redrive |
| Cost exceeded in provider outage | Durable reservation, model billing, unknown holds | Disable dispatch; reconcile original provider records; reset only via approved operator |
| Reviewer missing or same as producer | Identity registry, original signing provenance | Maintain NOT_RUN; request independent review |

## Eight-step incident rollback

1. **Contain:** Declare severity and incident commander; disable new Agent II ingress and tool dispatch using an independently controlled switch.
2. **Preserve:** Freeze correlated audit sources, producer/service receipts, signed source/version and replay ledger. Preserve classification residency, especially E8/E9.
3. **Revoke:** Disable compromised user consent, broker sessions and credentials; invalidate caches and stale Cedar policy snapshots.
4. **Block egress:** Restore approved DNS/proxy/egress deny; disable off-zone model fallback and direct MCP routes.
5. **Quarantine:** Hold unknown-outcome effects, queue messages, pending jobs and provider costs. Do not blindly redrive.
6. **Restore:** Return only to previously approved pinned IaC/application and policy versions, with validated IAM, read-only GitHub MCP and on-prem E8/E9 controls.
7. **Retest:** Re-run actual DEV/STAGING negative identity, classification, MCP bypass, audit and replay cases and capture original independent receipts.
8. **Review:** Obtain Security/Identity/Data Governance/Cloud/FinOps signoff and change-control approval; never mark a run production-safe from this schema-only checker.

## Release blockers (explicit)

- All CAMCP-11 live gates A01–A32 and CAMCP-97 independent original-evidence authentication remain unverified in the delivered bundle.
- Enterprise direct GitHub MCP bypass prevention or independently accepted residual risk remains unverified.
- Actual E7/E8/E9 network and storage/queue/log/fallback enforcement remains unverified.
- Actual encrypted, retained, immutable audit export and independent origin receipts remain unverified.
- Durable cross-worker quota/idempotency and original provider-effect reconciliation remain unverified.
- Live rollback drills and independent Security, Data Governance, Identity, Cloud and FinOps signatures remain unverified.
- The historical CAMCP-13–80 cumulative worktree was unavailable in this environment and its original regression has not been rerun.

## Final operator decision

**OFFLINE DOCUMENTATION READY / LIVE DEPLOYMENT NOT APPROVED.** Keep CAMCP-98 and CAMCP-11 open until independent DEV/STAGING acceptance is performed. This document is explicitly not a release authorization.
