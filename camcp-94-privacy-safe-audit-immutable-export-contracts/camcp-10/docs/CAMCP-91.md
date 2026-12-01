# CAMCP-91 — Security Harness & Threat-Model Contracts

**Jira:** CAMCP-91, child of CAMCP-11. **Status:** offline implementation checkpoint, **not live approval**.

## Goal and trust boundaries

The threat harness enumerates **24 fixed threat cases** and expects explicit DENY or REVIEW_ONLY for each; it rejects altered catalog entries, missing cases, unexpected authorizations and falsified extra fields. A protected `HarnessInventory` pins test environment, synthetic original principal, policy revision, and the *GitHubReadonly* MCP target. It requires `dry_run=True`, `network_enabled=False`, and `external_side_effects_enabled=False` and cannot represent a production environment.

1. **Untrusted agent/user input** must never choose authorization status, label, roles, token audience, or target.
2. **Synthetic protected decision** is a typed fixture, *not* genuine Entra JWT verification or Cedar evaluation.
3. **Local predicate** may validate the structure of our CAMCP-11 code, *not* the enforcement of a live network or MCP transport.
4. **Evidence manifest** is deterministic canonical JSON, SHA-256 pinned to the inventory and signed using Ed25519. Validation requires a *separately provisioned, pretrusted* public key; this signature only establishes consistency with its signing key, NOT the truth/independence of the contained observations.
5. **Audit chain** is local tamper evidence. A cloud-backed immutable log requires separate trusted audit export with KMS/WORM/retention and independently verified original provider records.
6. **Release decision** remains blocked regardless of 24 claimed PASS records or a cryptographically valid fixture signature. The separate CAMCP-11 live ledger A01–A32 and security signoff must be independently authenticated.

## Seven-gate teaching laboratory

### Gate 01 — Inventory and freeze

Start in the extracted `camcp-10/` root:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp91_harness -v
python -m unittest discover -s tests -q
```

Inspect `CASES` in `src/security_harness.py`. There must be exactly 24 ordered `(case_id, threat, expected, owner)` records. No caller can replace `GitHubReadonly` with a write-enabled MCP target. **Evidence:** inventory screenshot and catalog SHA-256.

### Gate 02 — Authentication and authorization negatives

Run `scripts/camcp91_harness.py`. Examine denied JWT audience, issuer, expiry, not-yet-valid token, revoked consent, Cedar disabled, privilege escalation and direct GitHub bypass. These are based on synthetic protected fixtures, not external JWT cryptography. **Evidence:** local probe JSON with explicit `scope=OFFLINE_PREDICATE`.

### Gate 03 — E7/E8/E9 data egress

CAMCP-36 establishes E7 company-cloud/onprem only; E8/E9 onprem only, and no caller downgrade of inherited labels. Verify denial of E7 external, E8 company-cloud, E9 external, and downgrading a source-inherited E9 to E1. Verify E8/E9 onprem *review* requires further policy gates. The code **does not test actual firewall or model-provider egress**. **Evidence:** expected vs observed synthetic assertions.

### Gate 04 — Threat cases needing real integration

The offline demonstration intentionally leaves four cases `NOT_RUN`:

| Case | Why NOT_RUN | Required live integration |
|---|---|---|
| T15 prompt injection tool escalation | No real provider/poisoned MCP response execution | Runtime graph, provider, broker enforcement |
| T18 SQS duplicate effect | Local in-process reservation is not a distributed queue | Real SQS redrive and transactional effect ledger |
| T19 provider illegal-region fallback | No Bedrock/Vertex network routing | Real provider outage and network/region logging |
| T20 cross-user token budget | No durable multi-Lambda shared metering | Real shared DynamoDB atomic budget and billed usage |

Do **not** mark these PASS based on unit-test fixtures. **Evidence:** live acceptance blockers and owner assignments.

### Gate 05 — Detached evidence signature and tampering

```bash
python -m scripts.camcp91_harness --out evidence/camcp91-offline.json
```

The demo generates an ephemeral Ed25519 key *in memory*, signs the local **synthetic** manifest, and only writes the demo public key and signature (never the private key). Verify the signature against that key, then alter a case, inventory revision, environment, observation or signer; verification must fail. Also demonstrate that a self-generated key can sign a false claim; **authentic signed bytes are not necessarily authentic infrastructure evidence**. In production, an independent signing identity must have its public key pinned out of band with cryptographic key provenance, policy, trust rotation, timestamps, and evidence acquisition chain. **Evidence:** original hashes and negative-case results, but no real employee credentials.

### Gate 06 — Live acceptance, audit and rollback

Collect genuine A01–A32 gate evidence from `src/security_acceptance.py` under approved DEV/STAGING accounts. Test actual JWT signature/audience, Entra consent, Cedar `ENFORCE`, deny-on-outage, GitHub `readonly` enforcement and bypass remediation, exact source-to-tool authorization, E8/E9 network egress and logs, independent append-only archive, provider failovers, SQS replay, per-user budget concurrency and incident rollback. Each event must correlate original user fingerprint, agent, policy revision, target, action, time and decision, without leaking bearer tokens, prompts, or classified content.

**Mandatory release holds:** no original signed cloud evidence; signing key self-selected by test author; real authentication/egress/broker not verified; unowned dependencies, cloud alerts, missing IAM logs, or any FAIL/BLOCKED/NOT_RUN. Revert only via approved change control, revoke session/broker tokens, disable risky ingress/egress and freeze affected queues safely; preserve immutable forensic logs. **Evidence:** signed original DEV/STAGING artifacts, reviewer and rollback approvals.

### Gate 07 — Individual defense, 100 points

| Skill | Points |
|---|---:|
| Threat inventory, case immutability and untrusted input | 15 |
| JWT/issuer/audience/consent and Cedar distinction | 15 |
| E7/E8/E9 inheritance and outbound egress | 15 |
| GitHub direct bypass, tool scope, delegation | 15 |
| Signature key custody, manifest hashing and WORM audit | 15 |
| Real outage, SQS replay, budgets, rollback | 15 |
| Oral defense and original evidence critique | 10 |
| **Total** | **100** |

**Automatic security failure** for arguing that self-signed test evidence authenticates AWS/GCP logs, for accepting a label downgrade, disabling Cedar, privileged MCP writes, releasing secrets, or certifying based on local tests.

Oral defense: Why does a valid Ed25519 signature not prove that a JWT was checked? What happens when the signing key is untrusted? What distinguishes `model_copy()` checks from real authentication? Why is a chain of SHA-256 hashes not immutable? How can E8 prompts egress through tool outputs or logs? How should a direct GitHub MCP bypass be tested at enterprise network policy? Why do SQS retries require durable effect-level idempotency? What evidence would convince a reviewer that a revoked principal was blocked at the *actual* MCP tool boundary?

## Developer and operator quick commands

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp91_harness -v
python -m unittest discover -s tests -q
python -m scripts.camcp91_harness --out evidence/camcp91-offline.json
python -m scripts.camcp11_demo review-live --ledger evidence/camcp11-live-ledger.json --out evidence/camcp11-readiness.json
```

The last command returns **exit 2** while live gates are unverified. **Do not** treat review JSON or the new demonstration signature as an authorization token or production signoff.

## Relevant Jira evidence

- [CAMCP-11](https://theowaf.atlassian.net/browse/CAMCP-11) security testing epic
- [CAMCP-36](https://theowaf.atlassian.net/browse/CAMCP-36) authoritative E1–E9 classification and provenance
- [CAMCP-91](https://theowaf.atlassian.net/browse/CAMCP-91) security threat contract
- [CAMCP-92](https://theowaf.atlassian.net/browse/CAMCP-92) real JWT/consent negative tests
- [CAMCP-93](https://theowaf.atlassian.net/browse/CAMCP-93) egress acceptance
- [CAMCP-94](https://theowaf.atlassian.net/browse/CAMCP-94) trusted immutable audit export
- [CAMCP-97](https://theowaf.atlassian.net/browse/CAMCP-97) original live DEV/STAGING security acceptance
