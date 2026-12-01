# CAMCP-93 — E7/E8/E9 Data-Classification and Egress Lab

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-93  
**Parent:** CAMCP-11  
**Authoritative classification:** https://theowaf.atlassian.net/browse/CAMCP-36  
**Status:** Source-only, offline fixtures; live controls NOT_RUN

## Objective and hard boundary

CAMCP-36 explicitly defines **E7 = company cloud/on-prem only**, **E8/E9 = on-prem only**, and **callers may not downgrade inherited data classification**. Implement deny-by-default classification routing across source → model → MCP → storage → log → queue → export → cache → telemetry → provider fallback. An E7 route to an external location, or any E8/E9 route outside on-prem, is refused. E1–E6 routes are *eligible for further policy evaluation only*, never automatically production-authorized.

This module is a typed **test harness**, not a network proxy, TLS inspector, authenticated DLP engine, secure model dispatcher, policy decision service, region/location attestation, immutable audit log or live Cedar broker. Boolean attestations supplied in fixtures are not evidence. `review_egress()` returns OFFLINE_EGRESS_REVIEW_ONLY and `execution_permitted=false`; `lambda_handler()` always DENIED. The code does not send payloads anywhere.

## Security trust boundary

1. The **untrusted EgressIntent** names an operation and requested sequence of destination/sink references, but cannot declare classifications, override policy, or name arbitrary URLs.
2. The **ProtectedEgressPolicy** represents what an independently authenticated future adapter must obtain from the classification authority, current employee/tenant identity, Cedar ENFORCE, delegated consent and central credential broker. Its values are local fixtures until this work is integrated.
3. Classification is `max(source_label, inherited_labels)` — never the least restrictive. `classification_authority_valid` and `inherited_provenance_verified` must be true in test fixtures; authoritative real label signatures and propagation are outside this module.
4. The **TrustedRoute** must exactly match each intended sink, target, location and policy revision. Unregistered, unattested, write-enabled, unguarded and unapproved-forwarding routes are denied.
5. **Every step**, including logging, caching, model fallback and queue DLQ, is reviewed before returning an observational receipt. A single unsafe hop fails the entire route review. Nothing is actually dispatched, and a later retry must reauthorize at the real outbound boundary.
6. Receipt includes only opaque operation ID, trace SHA, effective label, sink references, destination zones and SHA-256 fingerprints. No raw messages, secrets, source content or employee names.

### Placement matrix

| Effective label | On-prem | Company cloud | External |
|---|---|---|---|
| E1–E6 | May proceed to additional controls | May proceed to additional controls | May proceed to additional controls |
| E7 | Candidate allowed for further authorization | Candidate allowed for further authorization | DENY |
| E8 | Candidate allowed for further authorization | DENY | DENY |
| E9 | Candidate allowed for further authorization | DENY | DENY |

### Seven gated student exercises

**Gate 01 — Repository and classification authority**: inspect `src/egress_boundary.py` and CAMCP-36; explain why E7 can use company cloud but E8 and E9 cannot. Record Git commit SHA, environment and policy revision.

**Gate 02 — Identity, labels and inherited provenance**: run tests for unknown labels, inherited E8/E9, label downgrade attempts, revoked consent, stale policy, Cedar LOG-only and unknown principal. Explain why protected-source booleans must be verified by an independent control plane in live systems.

**Gate 03 — Model and MCP egress**: demonstrate rejection of E7→EXTERNAL and E8/E9→COMPANY_CLOUD or EXTERNAL. For future live gates, verify the exact outbound provider, DNS/egress proxy, mutual TLS, service account and user-bound delegated OAuth token. Deny direct GitHub MCP bypass and all writes.

**Gate 04 — Storage, logs and queues**: enumerate data paths across S3/on-prem storage, execution logs, traces, cache, queue, retries, DLQ and telemetry. Observe that redaction is useful but **not sufficient** to satisfy mandatory routing policy unless independently approved and classification correctly reapplied. Inject simulated unsafe downstream zones.

**Gate 05 — Failover and service errors**: simulate on-prem provider outage and a proposed external fallback; deny whole E8/E9 flow, including unavailable or stale classification authority, missing guard and changed route. Show that each new retry/redrive needs fresh authorization and durable idempotency.

**Gate 06 — Local acceptance and live DEV/STAGING release hold**: run the 109 focused unit tests, the entire available-source suite and the 60-case synthetic demo. Preserve source evidence and record 18 real D01–D18 checks below as NOT_RUN unless independently executed.

**Gate 07 — Individual architecture defense (100 points)**: have each student present a trace, label propagation, model/MCP route, log+DLQ path, fallback denial, trusted-origin evidence and rollback. An unauthorized egress, label downgrade, GitHub write or fabricated live evidence is automatic security failure.

### Local commands

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp93_egress -v
python -m unittest discover -s tests -q
python -m scripts.camcp93_demo --out evidence/camcp93-offline.json
python -m compileall -q src tests scripts
```

### Live DEV/STAGING acceptance — D01 through D18

| ID | Actual external test | Evidence owner | Status |
|---|---|---|---|
| D01 | Independent classification-label authority and provenance | Data Governance | NOT_RUN |
| D02 | Inherited E8/E9 propagation through transformations | Data Governance | NOT_RUN |
| D03 | Caller downgrade rejected at actual broker | Security | NOT_RUN |
| D04 | E7 external model DNS/HTTP denied by network guard | Cloud Platform | NOT_RUN |
| D05 | E8/E9 company-cloud model endpoint denied | Cloud Platform | NOT_RUN |
| D06 | E8/E9 external MCP tool denied | Security | NOT_RUN |
| D07 | Direct GitHub MCP egress bypass denied or formally blocked | Security | NOT_RUN |
| D08 | E8/E9 storage persistence confined to on-prem | Data Governance | NOT_RUN |
| D09 | E8/E9 logs/traces/export never leave on-prem | Audit | NOT_RUN |
| D10 | E8/E9 queue/DLQ and broker replication confined on-prem | Resilience | NOT_RUN |
| D11 | E8/E9 cache, telemetry and analytics sink confined on-prem | Security | NOT_RUN |
| D12 | On-prem model outage cannot trigger external/cloud fallback | Resilience | NOT_RUN |
| D13 | Redirect, subrequest and nested MCP call egress policy checked | Security | NOT_RUN |
| D14 | Current Cedar ENFORCE, consent, JWT and broker dispatch-time validation | Identity | NOT_RUN |
| D15 | Revocation mid-run cancels further outbound sends | Identity | NOT_RUN |
| D16 | Retry/redrive idempotence without E8/E9 cross-zone spill | Resilience | NOT_RUN |
| D17 | Independent network packet capture, immutable audit and redaction review | Audit | NOT_RUN |
| D18 | Signed Security/Data Governance/Cloud Platform release review | Security | NOT_RUN |

These requirements are **not** satisfied by local tests and require an isolated authorized DEV/STAGING environment. Without real network enforcement, signed current evidence and security signoff, **do not close CAMCP-93**.

### Rollback and troubleshooting

If live tests reveal prohibited egress, **disable outbound model/MCP traffic**, revoke broker-issued credentials, quarantine sensitive queue/log/cache replicas, block egress routes and provider fallback, preserve original immutable audit and network traces, rotate affected credentials if exposed, and notify Security/Data Governance. Do not delete forensic evidence. Restore service only after independently tested containment and approval.

| Symptom | Investigate | Safe response |
|---|---|---|
| E8 request routed to cloud | Inherited label and registered route zone | Deny, isolate route, preserve trace |
| E7 external fallback attempted | Fallback configuration and model region | Remove external fallback; deny |
| Unknown classification or missing provenance | Source authority/lineage service | Deny; recover authority, do not default E1 |
| MCP calls bypass central broker | Endpoint allowlists, DNS/network policy, host controls | Block direct MCP, test independently |
| E8 content in logs or DLQ | Log sink replication and queue retention | Quarantine, preserve evidence, run incident response |
| Runtime says PERMIT but network allows egress | Missing enforcement at actual transport | Treat as failure, block traffic, remediate |

### Individual 100-point defense

- Label and inherited-provenance authority — 15
- Employee identity, Cedar and delegated permissions — 15
- E7/E8/E9 allowed-zone decision — 20
- Model/MCP/storage/log/queue/telemetry paths — 20
- Retry/fallback/revocation and endpoint bypass — 15
- Evidence collection, incident rollback and limitations — 10
- Oral independent scenario explanation — 5

**Academic threshold: 80/100.** Critical unsafe egress, direct MCP bypass, unauthorized writes or fabricated evidence always fail regardless of numerical score.
