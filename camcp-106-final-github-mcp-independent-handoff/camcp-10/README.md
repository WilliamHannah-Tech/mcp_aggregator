# CAMCP-82 — LangGraph/LangChain Operator Handbook & Individual Defense

Standalone offline deliverable for [CAMCP-82](https://theowaf.atlassian.net/browse/CAMCP-82), parent CAMCP-9. Includes seven-gate operator lab, 100-point student defense, 32 CAMCP-81 live test placeholders, 24 operator controls, strict evidence checker, and local negative tests.

**Not cumulative:** previous CAMCP-80 code archive is unavailable in the current runtime. This package must be merged into the main `camcp-13` repository before claiming upstream regression or live runtime acceptance. No AWS/GCP/GitHub/MCP/LLM calls or deployments performed. All 56 acceptance checks are NOT_RUN.

Read `docs/CAMCP-82-OPERATOR-HANDBOOK.md`, `docs/CAMCP-82-STUDENT-DEFENSE.md` and `docs/CAMCP-82-HANDOFF.md` first.

```bash
export PYTHONPATH=.
python -m unittest discover -s tests -v
python -m scripts.camcp82_handoff --mode review --live-ledger evidence/camcp81-live-ledger.json --operator-manifest evidence/camcp82-operator-manifest.json --out evidence/camcp82-review.json
```

Expected review exit code: **2**, incomplete. A fully populated ledger is only structural review, never a production security certificate.

## CAMCP-81 — Adversarial Acceptance Harness (standalone with CAMCP-82)

- `src/acceptance_runner.py`: 32 scenario-specific synthetic predicates, independent evidence-inventory requirements, anti-forgery and strict review-only status.
- `scripts/camcp81_acceptance.py`: `simulate`, `inventory`, `review` CLI.
- `tests/test_camcp81_acceptance.py`: negative tests for synthetic failure detection, evidence tampering, metadata proof, schema safety.
- `docs/CAMCP-81-LIVE-ACCEPTANCE.md`: seven-gate live DEV/STAGING operator lab and exact A01–A32 matrix.
- `docs/CAMCP-81-IMPLEMENTATION-STATUS.md`: source/live blocker table and merge instructions.
- `evidence/camcp81-offline.json`: 32 *synthetic* passes; **not live certification**.
- `evidence/camcp81-inventory.json`: 32 planned evidence sources, empty refs; `camcp81-live-ledger.json`: 32 NOT_RUN.
- `evidence/camcp81-readiness.json`: incomplete review (exit 2).

```bash
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m scripts.camcp81_acceptance --mode simulate --out evidence/camcp81-offline.json
python -m scripts.camcp81_acceptance --mode inventory --out evidence/camcp81-inventory.json
python -m scripts.camcp81_acceptance --mode review --live-ledger evidence/camcp81-live-ledger.json --inventory evidence/camcp81-inventory.json --out evidence/camcp81-readiness.json
```

Do not confuse 32 synthetic predicate checks with 32 real DEV/STAGING results. The current source is a standalone CAMCP-81/82 handoff because cumulative CAMCP-75–80 files were unavailable. No live model/MCP/Entra/Cedar/GitHub calls were made.

## CAMCP-10 — CrewAI Specialist Agents (epic foundation)

New `src/crew_contracts.py` contains strict source-only principal/role/path/tool scope intersection, specialist blueprints with `allow_delegation=false`, source-evidence anchors and typed repository, security and compliance findings. `scripts/camcp10_demo.py` scans only the synthetic `demo_repo` and produces a redacted offline findings report. `docs/CAMCP-10.md` is a seven-gate lab with C01–C16 real DEV/STAGING gates **NOT_RUN**. The CrewAI and LangGraph packages are not available in this runtime; no real specialist agents or MCP calls were run. Jira: CAMCP-83–CAMCP-90. This extends only the available CAMCP-81/82 handoff, not the unavailable earlier cumulative source.

## CAMCP-83 — Per-task delegation security

`src/delegation_enforcement.py` adds strict individual CrewAI specialist task contracts: operation, repo/revision, role, permitted path/tool, exact JSON argument SHA-256, independent broker scope, principal/consent/Cedar state and per-agent/crew call ceilings. Rechecks all protected sources and denies revocation, unknown replay outcome or policy drift. This is **OFFLINE_TASK_SCOPE_REVIEW_ONLY**: no credentials, real Cedar authorization, CrewAI model or MCP calls. Read the seven-gate lab `docs/CAMCP-83.md` and run `python -m scripts.camcp83_demo --out evidence/camcp83-offline.json`; live gates D01–D16 remain NOT_RUN. The complete historical CAMCP-13 project was not available here.

## CAMCP-84 — Read-only GitHub Repository Specialist (offline foundation)

`src/repository_specialist.py` provides protected catalog metadata, exact operation/revision/path/digest-constrained read envelopes, CAMCP-83-per-task delegation checks and observation-only Pydantic findings. It intentionally uses synthetic `RepositorySource` fixtures and does **not** call GitHub, MCP, LangGraph or CrewAI. No live authorization or GitHub source-provenance verification is claimed. `docs/CAMCP-84.md` contains a seven-gate student lab and 16 DEV/STAGING tests still `NOT_RUN`. Run `PYTHONPATH=. python -m unittest tests.test_camcp84_repository -v` and `PYTHONPATH=. python -m scripts.camcp84_repository_demo --out evidence/camcp84-offline.json`.

### CAMCP-85 — Security specialist / adversarial review (offline)

`src/security_specialist.py` consumes only CAMCP-84-approved offline file fixtures and produces structured, source-anchored *candidate* security findings. It recognizes a narrow set of broad workflow permissions, public-read flags, credential-shaped text and prompt-injection phrases, never executes them, never exposes matched values, and never certifies security. `docs/CAMCP-85.md` provides the seven-gate lab and S01–S16 live acceptance requirements (ALL NOT_RUN). `tests/test_camcp85_security.py` covers adversarial cases; `scripts/camcp85_demo.py` writes `evidence/camcp85-offline.json`. No live model/agent or MCP tools are invoked.

### CAMCP-86 — Compliance evidence specialist (offline)

`src/compliance_specialist.py` maps CAMCP-85 source-verified pattern findings into explicitly *non-auditing* NIST SP 800-53 Rev 5, CIS Controls v8.1 and SOC 2 TSC relevance candidates. Every record has source anchors, `control_assessment=UNDETERMINED`, `evidence_sufficiency=INSUFFICIENT_FOR_CONTROL_ASSESSMENT`, `human_review_required=true`; no certification, CrewAI, MCP or cloud connection is possible. See `docs/CAMCP-86.md`, 51 focused tests and `scripts/camcp86_demo.py`. Sixteen live acceptance gates C01–C16 remain NOT_RUN.

### CAMCP-87 — Bounded CrewAI specialist orchestration (offline)

`src/crew_orchestrator.py` coordinates the *offline* CAMCP-84 repository, CAMCP-85 security, and CAMCP-86 compliance reviews, with protected three-stage policy, exact repo and revision, per-stage token/cost/iteration ceilings, cancellation/role/Cedar checks and reference-only hash-linked stage receipts. It contains a genuine LangGraph `StateGraph` topology construction entrypoint, but **LangGraph and CrewAI are not installed and no actual graph or crew runtime was invoked**; a test stub checks topology only. Source review is not a live authorization permit or atomic budget reservation. See `docs/CAMCP-87.md` for seven student gates and 16 live DEV/STAGING acceptance cases, all NOT_RUN. Run:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp87_orchestration -v
python -m unittest discover -s tests -q
python -m scripts.camcp87_demo --out evidence/camcp87-offline.json
```

## CAMCP-88 — Correlated CrewAI telemetry and cost envelopes

The new `src/crew_metering.py` provides an **offline, single-process** atomic reservation test double with strict Pydantic `MeteringPolicy`, `BudgetRequest`, `ProviderUsage`, sanitized `AuditRecord`, and non-executable `BudgetReceipt` models. It tests concurrent same-ID retries, per-agent/run/user caps, unknown outcomes, cancellation, conservative holds, and metadata-only logging. It does **not** connect to CrewAI, LangGraph, DynamoDB, Cedar, an IAM/credential broker or real model providers; the per-user cap applies only to the current in-memory instance. Never deploy it as a production ledger. See [`docs/CAMCP-88.md`](docs/CAMCP-88.md) for seven teaching gates and M01–M18 live requirements (all NOT_RUN).

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp88_metering -v
python -m unittest discover -s tests -q
python -m scripts.camcp88_demo --out evidence/camcp88-offline.json
```

### CAMCP-89 — CrewAI specialist adversarial acceptance

See [`docs/CAMCP-89.md`](docs/CAMCP-89.md). `src/crew_acceptance.py` pins 32 DEV/STAGING acceptance gates, typed evidence and independent source-owner responsibilities, forbids fake PASS evidence and always sets `production_certified=false`. `src/crew_adversarial.py` performs 32 local synthetic probes exercising existing CAMCP-83–88 contracts with fixture data, not live systems. `scripts/camcp89_acceptance.py` generates offline results and initializes/reviews an explicitly incomplete live ledger.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp89_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp89_acceptance simulate --out evidence/camcp89-offline.json
python -m scripts.camcp89_acceptance init-live --environment STAGING --ledger evidence/camcp89-live-ledger.json
python -m scripts.camcp89_acceptance review-live --ledger evidence/camcp89-live-ledger.json --out evidence/camcp89-readiness.json
```

**Not completed:** actual CrewAI/LangGraph SDK inference, real GitHub MCP, Entra/Cedar, durable DynamoDB budgets, SQS replay and independent production security signoff. Review returns code `2` intentionally. Do not close CAMCP-89 based on offline checks.

### CAMCP-90 — CrewAI operator handbook and 100-point individual defense

Operator training and handoff: [`docs/CAMCP-90-OPERATOR-HANDBOOK.md`](docs/CAMCP-90-OPERATOR-HANDBOOK.md), [`docs/CAMCP-90-STUDENT-DEFENSE.md`](docs/CAMCP-90-STUDENT-DEFENSE.md), [`docs/CAMCP-90-HANDOFF.md`](docs/CAMCP-90-HANDOFF.md). New `src/crew_operator_handoff.py` pins 24 operator controls O01–O24, a fixed 100-point student rubric and CAMCP-89's exact 32 live gates S01–S32. `scripts/camcp90_handoff.py` provides safe initial templates and structural review. Real cloud evidence, independent security signatures, and production authorization are **NOT** validated, even if metadata claims PASS. See `evidence/camcp90-review.json` for the incomplete initial state. `python -m unittest tests.test_camcp90_handoff -v` runs focused tests. This cumulative-available archive excludes unavailable original CAMCP-13–80 full source; historical regression must be run after restoring it.

## CAMCP-11 — Security Testing, Audit & Resilience (offline epic foundation)

Read [`docs/CAMCP-11.md`](docs/CAMCP-11.md) and [`docs/CAMCP-11-HANDOFF.md`](docs/CAMCP-11-HANDOFF.md). This epic introduces strict `src/security_resilience.py` identity/consent/Cedar/placement review fixtures and metadata-only hash-linked audit, plus `src/security_acceptance.py` with 32 pinned DEV/STAGING acceptance cases. It follows the **actual CAMCP-36 E7 company-cloud/on-prem and E8/E9 on-prem-only policy**. `scripts/camcp11_demo.py` runs local adversarial cases, produces offline evidence, and checks the live evidence record (which remains 32 NOT_RUN). The positive local review is never an execution permit, and hash-chained local audit is not immutable signed cloud evidence. No live JWT, Cedar, MCP, provider, GitHub or egress call occurs in these tests.

### CAMCP-91 — Pinned security-harness cases and independently verifiable *bytes*

New `src/security_harness.py`, `scripts/camcp91_harness.py`, `tests/test_camcp91_harness.py`, `docs/CAMCP-91.md` and `evidence/camcp91-offline.json`. Exactly 24 fixed cases, with 20 locally executable offline predicates and 4 explicit NOT_RUN integration cases. The dry-run inventory prohibits network and side effects. Detached Ed25519 demonstration signatures attest synthetic manifest bytes under an **ephemeral demo key only**; neither signature nor expected-behavior matches are evidence of true cloud authorization. Offline review always `production_certified=false`; original live CAMCP-11 A01–A32 remain NOT_RUN. Run `PYTHONPATH=. python -m unittest discover -s tests -q` and `PYTHONPATH=. python -m scripts.camcp91_harness --out evidence/camcp91-offline.json`.

### CAMCP-92 — Local cryptographic JWT negative-test lab

[`docs/CAMCP-92.md`](docs/CAMCP-92.md): `src/jwt_boundary.py` verifies local RS256 tokens with pinned RSA keys, precise issuer/audience, exp/nbf/iat, tenant/user/client and delegated `scp`; reviews separate gateway and MCP audience-scoped tokens against current consent, Cedar and broker fixture snapshots. `tests/test_camcp92_jwt.py` and `scripts/camcp92_demo.py` demonstrate negative cases with ephemeral test keys. No Azure JWKS fetched, no real token exchange, no Cedar/MCP execution or production authorization. All 16 live acceptance gates J01–J16 remain NOT_RUN.

### CAMCP-93 — E7/E8/E9 egress routing (offline test foundation)

[`docs/CAMCP-93.md`](docs/CAMCP-93.md) covers CAMCP-36 classification restrictions, classification-inheritance, registered route binding and 9 categories of downstream sinks (model, MCP, storage, logging, queue, export, cache, telemetry and fallback). `src/egress_boundary.py` accepts only exact, bounded, read-only route envelopes and reviews all hops; 109 focused tests and the 60-case offline demo check fail-closed routing. It **does not perform live network/DLP enforcement** and its protected-source flags are synthetic. 18 real DEV/STAGING acceptance controls remain NOT_RUN. Run `PYTHONPATH=. python -m unittest discover -s tests -q` and `PYTHONPATH=. python -m scripts.camcp93_demo --out evidence/camcp93-offline.json`.

### CAMCP-94 — Correlated, privacy-safe audit and signed-export byte contracts

Read [`docs/CAMCP-94.md`](docs/CAMCP-94.md). `src/audit_export.py` adds strict Pydantic correlated events, limited local append + chain/replay checks and Ed25519 signatures over a pinned export manifest with SHA-256 retention/KMS/CloudTrail/Object Lock policy fingerprints. `tests/test_camcp94_audit.py` and `scripts/camcp94_demo.py` demonstrate fail-closed tampering, key substitution, synthetic E8/E9 egress and metadata-only auditing. **This is not a connected immutable audit service:** KMS/CloudTrail/Object Lock values are unverified fingerprints of a fixture policy, never proof of deployed retention or provenance. All 18 CAMCP-94 live checks remain NOT_RUN, as do CAMCP-11's 32 live epic gates. No real production signing keys or tokens are written.

### CAMCP-95 — Revocation, prompt-injection and direct GitHub MCP bypass rehearsal

See [`docs/CAMCP-95.md`](docs/CAMCP-95.md). `src/revocation_injection_bypass.py` models non-executable original-employee revocation, consent/Cedar review, trusted MCP catalog hashes, prompt-injected repository content as inert data, GitHub read-only tools, forbidden direct bypass and changed policy at final review. `tests/test_camcp95_adversarial.py` provides focused negative tests; `scripts/camcp95_demo.py` produces explicitly synthetic adversarial results at `evidence/camcp95-offline.json`. **Not live protection:** three local source rereads cannot prove atomic outbound reauthorization, and `bypass_blocked_enterprise` fixture data does not prove enterprise network or OAuth controls. Sixteen live acceptance gates R01–R16 remain NOT_RUN; do not close the story or CAMCP-11 epic based only on local simulations.

### CAMCP-96 — Offline fault injection, SQS replay and recovery contract

Read [`docs/CAMCP-96.md`](docs/CAMCP-96.md). `src/resilience_replay.py` implements a **non-executable, in-process** replay/health/cancellation contract with reference-only receipts and tamper-evident local audit. The 63 focused tests and 21-case synthetic demo exercise outage, retry, unknown outcome, replay and quota limits. `threading.RLock` does **not** provide durable cross-worker claims, at-most-once external effects or live cloud fault evidence. The original CAMCP-11 A01–A32 and CAMCP-96 F01–F18 live security gates remain **NOT_RUN**. Never treat a local simulation result as a production release signal.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp96_resilience -v
python -m unittest discover -s tests -q
python -m scripts.camcp96_demo --out evidence/camcp96-offline.json
```

## CAMCP-97 — Independent DEV/STAGING security and resilience acceptance (structural handoff)

`src/independent_acceptance.py` crosswalks all 32 CAMCP-11 acceptance gates to CAMCP-92–96 evidence owners and requires bounded original-evidence references with producer/reviewer/signer separation. It has no cloud client, cannot authenticate remote evidence or signer identities, and unconditionally forbids production certification, even for 32 self-reported PASS records. See `docs/CAMCP-97.md`. The 32 live tests remain NOT_RUN; in-process previous tests are not live evidence.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp97_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp97_acceptance review --ledger evidence/camcp97-live-bundle.json --out evidence/camcp97-readiness.json
```

The live review deliberately exits code 2. CAMCP-97 is an acceptance *preparation* checkpoint, not completed independent live acceptance.

## CAMCP-98 — Security operator handbook and individual student defense

CAMCP-98 adds `src/security_operator_handoff.py`, 24 pinned operator controls, an immutable 100-point eight-category identity/egress/audit/resilience defense with seven automatic-failure conditions, a strict crosscheck against CAMCP-97's 32 security gates and source revisions, and a non-certifying review CLI `scripts/camcp98_handoff.py`. Includes seven-gate live operator guide `docs/CAMCP-98-OPERATOR-HANDBOOK.md`, student oral defense `docs/CAMCP-98-STUDENT-DEFENSE.md`, and epic handoff `docs/CAMCP-98-HANDOFF.md`. All generated example operator controls are `NOT_RUN`, grade is 0/100, and live acceptance is 0/32. No real cloud services, original external evidence verification, independently verified reviewer signatures, deployed security enforcement, or production certification occur. Release remains **BLOCKED**.

## CAMCP-12 — Final GitHub MCP Demonstration (stage 12/12; offline foundation)

This epic requires actual Entra -> AgentCore Gateway -> Agent II/Cedar -> user-bound GitHub OAuth -> official GitHub MCP. `src/final_github_demo.py` is a non-executable strict Pydantic foundation that permits only `REVIEW_ONLY` results. The future write-enabled issue demo is **a distinct explicit approval exception**, not a change to the existing GitHub `/readonly` CAMCP-61 or CrewAI specialist authorization. Unauthorized PR, merge, delete and ordinary writes remain denied. `scripts/camcp12_demo.py` performs fixture-only negative probes; the `evidence/camcp12-live-ledger.json` has 20 real DEV/STAGING gates **NOT_RUN** and source review always says no issue was created and release is BLOCKED. All previous CAMCP-11 A01–A32 live security gates also remain unresolved. Eight child Jira stories CAMCP-99–106 cover each live integration and approval stage. See [`docs/CAMCP-12.md`](docs/CAMCP-12.md). Historical CAMCP-13–80 cumulative source was unavailable in the current execution workspace.

## CAMCP-99 — Final Demo Identity and Explicit Write Trust Contracts

`src/final_demo_trust.py` adds nested Principal/Gateway/Policy/User-OAuth/MCP trust contracts, a separate exact `create_issue` approval, a non-executable review, and no live transport. Test with `python -m unittest tests.test_camcp99_trust -v`, or demonstrate `python -m scripts.camcp99_demo --out evidence/camcp99-offline.json`. The extensive seven-gate runbook is `docs/CAMCP-99.md`. **All live Entra/Cedar/GitHub, authorized external writes and release acceptance remain NOT_RUN.**

## CAMCP-100 — Entra to AgentCore Gateway inbound authentication (local crypto rehearsal)

`src/inbound_gateway.py` extends CAMCP-92's locally RSA-verified JWT contracts with a pinned AgentCore Gateway inventory and non-executable `CUSTOM_JWT` configuration preview. Source must match operation, tenant, employee, client, issuer/discovery, gateway audience, target, read-only tool, policy revision and freshness. Forged Pydantic extras, JWT claim substitutions, consent/Cedar revocation and protected-source drift fail closed; `create_issue` is intentionally forbidden here. `tests/test_camcp100_gateway.py` has 43 focused tests; `scripts/camcp100_gateway.py simulate` performs 27 deterministic local scenarios. `docs/CAMCP-100.md` contains the detailed seven-gate lab and 16 REAL DEV/STAGING acceptance gates, all NOT_RUN. No live Microsoft Entra JWT, actual AWS Gateway, provider token, MCP call, GitHub issue or cloud deployment occurred.

## CAMCP-101 — GitHub user-delegated OAuth and official MCP catalog (offline only)

Read [`docs/CAMCP-101.md`](docs/CAMCP-101.md). `src/github_oauth_target.py` adds strict protected-user GitHub OAuth grants (authorization code or verified user-bound OBO only), separate inbound and outbound token fingerprints/audiences, protected account/region/target binding, exact synchronized MCP tool-entry digest and Cedar/broker/egress controls. `create_issue` requires separate user and Security one-use approval for a review-only result; no credential is leased and **nothing is dispatched**. `tests/test_camcp101_oauth.py` adds 47 focused tests, while `scripts/camcp101_oauth.py simulate` creates the 28-case local adversarial evidence at `evidence/camcp101-offline.json`. Sixteen CAMCP-101 live DEV/STAGING gates O01–O16 remain **NOT_RUN**, including actual GitHub user authorization, provider permissions, authenticated tool sync, no direct MCP bypass, and narrowly approved write operation. The `repo:read` and `issues:write` strings are **test contract placeholders**, not asserted deployable GitHub OAuth scope names. AWS/MCP/GitHub resources are unchanged.

### CAMCP-102: Central Policy Broker, One-Use GitHub Issue Exception (offline)

- Source: [`src/issue_policy_broker.py`](src/issue_policy_broker.py); tests: [`tests/test_camcp102_broker.py`](tests/test_camcp102_broker.py); operator and seven-gate lab: [`docs/CAMCP-102.md`](docs/CAMCP-102.md).
- Run: `PYTHONPATH=. python -m unittest tests.test_camcp102_broker -v`, `PYTHONPATH=. python -m scripts.camcp102_broker simulate --out evidence/camcp102-offline.json`.
- `LocalBrokerLedger` is thread-atomic in a single interpreter only. No real OAuth, policy service, SQS, MCP, GitHub or cross-worker global effect is invoked. `LOCAL_RESERVED_NO_DISPATCH` is **not** permission to dispatch. CAMCP-61 and existing specialists remain read-only.
- Live verification: `PYTHONPATH=. python -m scripts.camcp102_broker review-live --ledger evidence/camcp102-live-ledger.json --out evidence/camcp102-readiness.json` always fails closed with exit code 2.

### CAMCP-103 — Tracked GitHub issue and original audit evidence (offline)

- `src/tracked_issue_evidence.py`: non-executing, strict issue URL/provider metadata, reservation+policy/approval hash, pseudonymous audit correlation and detached Ed25519 evidence contract. **Signed fixtures are not GitHub provider proof**.
- `tests/test_camcp103_issue_evidence.py`: synthetic provider receipt tampering, claim and audit correlation, signer substitution, hidden Pydantic extras, URL phishing, false certification tests.
- `scripts/camcp103_issue.py`: 27 synthetic adversarial demos; `init-live`/`review-live` ledger with 20 independent live gates and deliberately blocked release.
- `docs/CAMCP-103.md`: seven-gate authorized DEV/STAGING operator lab, real issue creation evidence, replay/reconciliation, incident rollback and 100-point defense.
- No GitHub issue was created; no external MCP/GitHub write occurs; CAMCP-61 /readonly remains enforced by design. Live operator approval must be obtained separately.

### CAMCP-104 — Negative security and provider-zero-effect evidence (offline only)

- `src/negative_security_demo.py`: strict negative-case denial contracts, local SHA256 audit chain and synthetic Ed25519 signed report; no real JWT, Gateway, Cedar, broker, MCP, GitHub or cloud invocations.
- `tests/test_camcp104_negatives.py`: focused token/consent/revocation/catalog/bypass/write-expansion, source-forgery, audit-chain and signature-tampering tests.
- `scripts/camcp104_negative.py`: `simulate`, `init-live`, `review-live` (live review intentionally exits `2`/BLOCKED).
- `docs/CAMCP-104.md`: detailed seven-gate lab, 22 original-evidence DEV/STAGING live gates, incident rollback and 100-point individual defense.
- **No live negative test or provider zero-effect verification has been performed.** Current fixture signing key is not a real Entra/AWS/GitHub authority; previous security release holds remain.

## CAMCP-105 — Terraform pinned-source review and constrained issue proposal

- `src/terraform_review.py`: deterministic pinned-file heuristic findings with line/whole-blob SHA256; strict protected context and no actual network/tool/model calls.
- `tests/test_camcp105_terraform.py`: source substitution, comment injection, CVE hallucination, authorization, E7–E9, hidden Pydantic fields, line evidence, read-only tests.
- `scripts/camcp105_terraform.py`: `simulate`, `init-live` (never overwrite) and fail-closed `review-live`.
- `docs/CAMCP-105.md`: seven-gate lab, real-acceptance T01–T20, rollback/troubleshooting, individual 100-point defense.
- `evidence/camcp105-offline.json`, `camcp105-live-ledger.json`, `camcp105-readiness.json`.
- This is a **source-local, non-executable** learning contract. A GitHub issue requires separately approved live CAMCP-102/103 transactions, not just a `propose_issue` intent.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp105_terraform -v
python -m unittest discover -s tests -q
python -m scripts.camcp105_terraform simulate --out evidence/camcp105-offline.json
```

## CAMCP-106 — Final independent GitHub MCP acceptance and handoff (offline)

- `src/final_demo_acceptance.py`: pinned 28 CAMCP-106 final-demo acceptance gates, preserved CAMCP-97 `A01-A32` and CAMCP-98 `O01-O24` crosschecks, strict evidence-owner roles and 100-point student defense; non-certifying `review_final()` always blocks deployment.
- `tests/test_camcp106_final.py`: explicit and dynamically pinned adversarial tests for every gate, nested-forgery and false self-reported PASS claims.
- `scripts/camcp106_final.py`: `simulate`, `init` (no overwrite) and `review` (intentionally exits 2) with original-evidence caveats.
- `docs/CAMCP-106.md`: seven-gate reproducible DEV/STAGING deployment/test/rollback runbook, independent signoff, 20 oral questions, 100-point assessment and incident handling.
- `evidence/camcp106-offline.json`, `camcp106-final-ledger.json`, `camcp106-student-defense.json`, `camcp106-readiness.json`: synthetic test evidence and blank NOT_RUN records ONLY.
- No actual Entra/Gateway/Cedar/OAuth/MCP/GitHub calls, external issue creation, original service evidence authentication or independent release signoff. Previous 32 security gates and all live dependencies remain open.

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp106_final -v
python -m unittest discover -s tests -q
python -m scripts.camcp106_final simulate --out evidence/camcp106-offline.json
python -m scripts.camcp106_final review --out evidence/camcp106-readiness.json  # exits 2, BLOCKED
```
