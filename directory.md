# Central Agentic MCP (CAMCP) — Project Directory Guide

**Jira project:** [CAMCP](https://theowaf.atlassian.net/jira/software/projects/CAMCP)  
**Document:** `directory.md`  
**Purpose:** Explain the current source repository, each file family, how the modules connect, and the intended AWS deployment layout.  
**Inventory baseline:** The verified `camcp-106-final-github-mcp-independent-handoff.zip` cumulative *available-source* archive (195 files), plus the separate `camcp-1-aws-foundation-recovery-handoff.zip` recovery package.

> **Important:** This document distinguishes **files actually present** from a **recommended future deployment organization**. The cumulative archive is packaged under `camcp-10/` for historical reasons; that folder name does **not** mean the entire Central Agentic MCP project is only Epic 10. The original CAMCP-13 through CAMCP-80 CDK/core implementation files are not present in the available cumulative archive. Do not interpret a filename, synthetic PASS result, or example ledger as evidence of a deployed AWS resource.

---

## 1. How to read this project

The system has six conceptual layers:

1. **AWS foundation** — CDK, IAM, KMS, S3, DynamoDB, Lambda, queues, logging and networking (Epic CAMCP-1; original infrastructure source still to be reconciled).
2. **Employee identity and authorization** — Microsoft Entra ID, JWT, AgentCore Gateway, Cedar policy, consent and user-bound outbound OAuth.
3. **Agent and MCP execution contracts** — delegated scopes, repository/security/compliance specialists, constrained orchestration and tool catalogs.
4. **Security and resilience** — E7/E8/E9 egress, privacy-safe audit, revocation, prompt-injection boundaries, replay and recovery.
5. **Final GitHub demonstration** — a narrowly authorized `create_issue` exception, original provider receipt correlation and pinned Terraform review.
6. **Acceptance and evidence** — offline simulations, unit tests, live DEV/STAGING gate ledgers, operator runbooks and individual student defenses.

The Python modules in the currently available archive largely implement **offline contracts, review functions and test doubles**. They generally do **not** connect to Entra, Cedar, AWS, GitHub, LLM providers, CrewAI, or real MCP transports. Where a module reports `DENIED`, `REVIEW_ONLY`, or `NOT_RUN`, that is not evidence of enforcement by a cloud service.

## 2. Actual directory tree — available source

Extract `camcp-106-final-github-mcp-independent-handoff.zip`. Its main project root is `camcp-10/`:

```text
camcp-10/                              # Available-source project root (historical name)
├── README.md                          # Incremental story/module notes and commands
├── demo_repo/                         # Synthetic repository used for security review tests
│   ├── .github/workflows/build.yml     # Fixture GitHub Actions workflow
│   ├── infra/storage.tf               # Fixture Terraform configuration
│   └── requirements.txt               # Fixture dependency file; NOT a project lockfile
├── src/                               # Core security/agent/acceptance Python contracts
│   ├── __init__.py
│   ├── ...                             # See complete module guide in Section 3
├── scripts/                           # Offline demos, inventory and readiness CLIs
│   ├── __init__.py
│   ├── ...                             # See Section 4
├── tests/                             # Python unittest security and behavior regression
│   ├── __init__.py
│   ├── ...                             # See Section 5
├── docs/                              # Epic/story laboratories, handoffs, operator guides
│   ├── CAMCP-10.md
│   ├── CAMCP-11.md
│   ├── CAMCP-12.md
│   ├── CAMCP-83.md ... CAMCP-106.md
│   └── ...-OPERATOR-HANDBOOK.md, ...-STUDENT-DEFENSE.md, ...-HANDOFF.md
└── evidence/                          # Synthetic evidence and unexecuted live checklists
    ├── camcp*-offline.json            # Output of local fixture/simulation campaigns
    ├── camcp*-live-ledger.json         # DEV/STAGING gate records (often NOT_RUN)
    ├── camcp*-readiness.json           # Non-certifying review outcomes
    ├── camcp*-inventory.json           # Required evidence source inventory
    ├── camcp*-operator-manifest.json   # Operator control checklists
    └── camcp*-student-defense.json     # Student grade and critical-failure records
```

The archive currently includes **195 files**. Source, tests and scripts use a flat Python-module layout rather than a conventional `pyproject.toml` package structure. Run commands from `camcp-10/` with `PYTHONPATH=.` until the codebase is formally packaged and integrated.

### Directory responsibilities

| Folder | Purpose | Authority / warning |
|---|---|---|
| `src/` | Pydantic contracts, offline guards, audit and evidence review, local simulation ledgers | Never assume `review_*()` constitutes live authorization to perform an external action. |
| `scripts/` | Reproducible simulation, checklist initialization and readiness review entrypoints | Readiness exit code `2` commonly means **release blocked**; it is intentional. |
| `tests/` | Positive/negative tests, invariants, malformed input, token/key fixtures, replay tests | Unit-test passing does not replace real DEV/STAGING acceptance. |
| `docs/` | Seven-gate labs, threat models, architecture defense, troubleshooting and rollback | Story docs are source-level guides; cloud details must be reconciled before deployment. |
| `evidence/` | Synthetic local output and placeholders for independently verified provider evidence | `*-offline.json` is not a signed provider original. Keep live artifacts in access-controlled storage. |
| `demo_repo/` | Deliberately limited GitHub workflow, Terraform and dependency examples | Fixture files may contain intentional anti-patterns; never apply them to production. |

---

## 3. `src/` — Python module catalog (actual files)

All paths in this section are relative to `camcp-10/`.

### A. CrewAI specialist foundation and delegation — CAMCP-10, CAMCP-83–90

| File | Role |
|---|---|
| `src/crew_contracts.py` | Strict specialist roles, original-principal scope intersection, typed task and source-evidence contracts. |
| `src/delegation_enforcement.py` | Per-task authorization review: exact repo, tool, path, argument hash, delegation, consent and budget bounds. |
| `src/repository_specialist.py` | Read-only GitHub repository observation contracts using synthetic source fixtures. |
| `src/security_specialist.py` | Bounded source-anchored *candidate* security findings; no live vulnerability certification. |
| `src/compliance_specialist.py` | Candidate compliance-control relevance and insufficient-evidence labels. |
| `src/crew_orchestrator.py` | Protected three-stage repository → security → compliance orchestration contracts and topology. |
| `src/crew_metering.py` | Local concurrency, token/cost budgets, cancellation, and reference-only metering receipts. |
| `src/crew_adversarial.py` | Synthetic negative/security probes for specialist execution boundaries. |
| `src/crew_acceptance.py` | Specialist live-gate catalog and structural acceptance evidence contracts. |
| `src/crew_operator_handoff.py` | Specialist operational controls, student grading and handoff review. |
| `src/acceptance_runner.py` | Original CAMCP-81 acceptance-scenario predicates and evidence inventory. |
| `src/operator_handoff.py` | CAMCP-82 operator and student defense readiness contracts. |

### B. Security, privacy, audit and resilience — CAMCP-11, CAMCP-91–98

| File | Role |
|---|---|
| `src/security_resilience.py` | Base security/recovery contracts and chained audit metadata. |
| `src/security_acceptance.py` | Security acceptance scenario and evidence gate model. |
| `src/security_harness.py` | Threat/evidence harness and local signature validation fixtures. |
| `src/jwt_boundary.py` | Cryptographic JWT negative/positive checks using locally trusted test key material. |
| `src/egress_boundary.py` | Classification-aware E7/E8/E9 data routing review across models, tools, logs, queues and fallback. |
| `src/audit_export.py` | Correlated metadata-only audit events, local integrity chain and signed offline-export manifest. |
| `src/revocation_injection_bypass.py` | Revocation, poisoned tool description, indirect prompt injection and bypass review. |
| `src/resilience_replay.py` | In-memory fail-closed outage/replay/unknown-outcome/cancellation test ledger. |
| `src/independent_acceptance.py` | Fixed 32-gate security acceptance catalog with original-evidence reference requirements. |
| `src/security_operator_handoff.py` | Security operator controls, student defense and release-hold review. |

### C. Final GitHub MCP demonstration — CAMCP-12, CAMCP-99–106

| File | Role |
|---|---|
| `src/final_github_demo.py` | Overall final-demo operation, boundary and approval-intent contracts. |
| `src/final_demo_trust.py` | Cross-boundary Entra, Gateway, Cedar, user-bound GitHub OAuth and pinned MCP trust envelopes. |
| `src/inbound_gateway.py` | Gateway inbound `CUSTOM_JWT` inventory, RSA token checking and configuration preview. |
| `src/github_oauth_target.py` | User-delegated OAuth review, token audience separation, approved MCP tool catalog hashes. |
| `src/issue_policy_broker.py` | Deny-by-default `create_issue` exception and **in-process only** one-use claim/replay test ledger. |
| `src/tracked_issue_evidence.py` | Canonical GitHub issue URL/receipt and approval-policy-audit correlation verification. |
| `src/negative_security_demo.py` | Synthetic unauthorized, revoked, bypass and bad-tool denial reports. |
| `src/terraform_review.py` | Pinned Terraform file/commit/line-hash review with limited candidate findings. |
| `src/final_demo_acceptance.py` | 28 final-demo gates plus retained security/operator checks and 100-point defense. |

**Trust rule:** `src/` contains *policy and receipt contracts*, not a production authorizer, OAuth token broker, distributed idempotency database, real Gateway connector, GitHub writer, or Agent II deployed runtime. Source-local protected Boolean fields are fixture inputs, not independently authenticated cloud observations.

---

## 4. `scripts/` — executables and generated output

All scripts are invoked as Python modules from `camcp-10/`:

```bash
export PYTHONPATH=.
python -m scripts.camcp105_terraform simulate --out evidence/camcp105-offline.json
```

Typical naming and output patterns:

| Script family | Examples | Function |
|---|---|---|
| Specialist demonstrations | `camcp10_demo.py`, `camcp83_demo.py` through `camcp88_demo.py` | Rehearse read-only specialist scopes, findings and orchestration. |
| Specialist acceptance | `camcp81_acceptance.py`, `camcp89_acceptance.py`, `camcp90_handoff.py` | Initialize/review original-gate ledgers and handoff controls. |
| Security demonstrations | `camcp91_harness.py`, `camcp92_demo.py` through `camcp96_demo.py` | Execute synthetic JWT, egress, audit, injection and replay cases. |
| Security readiness | `camcp97_acceptance.py`, `camcp98_handoff.py` | Review structural gate/evidence/operator records; never certify production. |
| Final-demo setup | `camcp12_demo.py`, `camcp99_demo.py`, `camcp100_gateway.py`, `camcp101_oauth.py` | Exercise identity/Gateway/GitHub delegated-OAuth contracts. |
| Broker and evidence | `camcp102_broker.py`, `camcp103_issue.py`, `camcp104_negative.py` | Rehearse narrow approved write, signed receipt and denial evidence. |
| Terraform and final acceptance | `camcp105_terraform.py`, `camcp106_final.py` | Deterministic Terraform source review and cross-epic final release hold. |

A number of scripts use subcommands (`simulate`, `init-live`, `review-live`, `review`, etc.), but **their argument shapes differ**. Consult `python -m scripts.<name> --help` and the matching `docs/CAMCP-<story>.md` rather than assuming every CLI has identical options.

## 5. `tests/` — regression organization

There is one or more `test_camcp<story>_*.py` file per implemented available-source story. Example mappings:

```text
tests/test_camcp92_jwt.py              -> src/jwt_boundary.py
tests/test_camcp93_egress.py           -> src/egress_boundary.py
tests/test_camcp94_audit.py            -> src/audit_export.py
tests/test_camcp95_adversarial.py      -> src/revocation_injection_bypass.py
tests/test_camcp96_resilience.py       -> src/resilience_replay.py
tests/test_camcp100_gateway.py         -> src/inbound_gateway.py
tests/test_camcp101_oauth.py           -> src/github_oauth_target.py
tests/test_camcp102_broker.py          -> src/issue_policy_broker.py
tests/test_camcp103_issue_evidence.py  -> src/tracked_issue_evidence.py
tests/test_camcp104_negatives.py       -> src/negative_security_demo.py
tests/test_camcp105_terraform.py       -> src/terraform_review.py
tests/test_camcp106_final.py           -> src/final_demo_acceptance.py
```

Run the entire **available-source** suite:

```bash
cd camcp-10
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests
```

At the last CAMCP-106 checkpoint, **1,510/1,510 available-source tests** passed. That number excludes the missing original CAMCP-13–80 code and is not proof of any live deployment.

## 6. `docs/` — how students should find instructions

Most stories include a dedicated Markdown lab. The student should start with the document for the Jira ticket currently being implemented, then work through its explicit gates and evidence requirements.

| Document group | Start here | When to use |
|---|---|---|
| Specialist development | `docs/CAMCP-10.md`, `docs/CAMCP-83.md`–`CAMCP-89.md` | Read-only specialists, delegated tasks, orchestration, budgeting, source-anchored findings. |
| Specialist operations | `docs/CAMCP-90-OPERATOR-HANDBOOK.md`, `docs/CAMCP-90-STUDENT-DEFENSE.md` | Operations, oral assessment, rollback and specialist acceptance. |
| Security | `docs/CAMCP-11.md`, `docs/CAMCP-91.md`–`CAMCP-97.md` | JWT/Cedar boundary, E7–E9, audit, revocation, fault handling, evidence review. |
| Security operations | `docs/CAMCP-98-OPERATOR-HANDBOOK.md`, `docs/CAMCP-98-STUDENT-DEFENSE.md` | Security signoff preparation and grading. |
| Final GitHub demo | `docs/CAMCP-12.md`, `docs/CAMCP-99.md`–`CAMCP-106.md` | User-bound OAuth, one-use issue approval, evidence-backed Terraform review, final demo acceptance. |
| Cross-story handoff | `docs/*HANDOFF.md` | Dependency reconciliation and unresolved acceptance issues. |

The lab gates generally follow the same teaching structure: inventory → trust/configuration → tests → negative cases → independent evidence → rollback → individual defense. **Do not mark Jira Done simply because the local demo passes.**

## 7. `evidence/` — four kinds of records

| Pattern | Meaning | May be used as live proof? |
|---|---|---|
| `camcpNN-offline.json` | Synthetic fixture campaign results | **No** |
| `camcpNN-live-ledger.json` / `camcp97-live-bundle.json` | Checklist and proposed evidence references | Only after external verification, not automatically |
| `camcpNN-readiness.json` / `camcpNN-review.json` | Structural gate/readiness outcome | **No** automatic production certification |
| `camcpNN-inventory.json`, `*-operator-manifest.json`, `*-student-defense.json` | Required evidence sources, operator controls and academic assessment | Not provider-original service proof |

When gathering real evidence, store the **original redacted logs and provider receipts** in separately permissioned, retention-controlled locations. Record their immutable digest, event time, cloud account/region, invocation and principal pseudonym, producing service, source revision and independent reviewer. Never commit access tokens, customer records, raw prompts, passwords, OAuth secrets or production keys into `evidence/`.

## 8. Separate CAMCP-1 recovery package — actual contents

The `camcp-1-aws-foundation-recovery-handoff.zip` package is a **different tree** and does not provide deployable CDK stacks:

```text
camcp-1-foundation-handoff/
├── README.md
├── docs/CAMCP-1-SEVEN-GATE-LAB.md
├── src/foundation_readiness.py
├── scripts/camcp1_readiness.py
├── tests/test_foundation_readiness.py
└── evidence/
    ├── camcp1-live-ledger.json
    └── camcp1-readiness.json
```

Its purpose is to track **16 AWS foundation acceptance gates** and help recover/reconcile the original CDK source. The original existing Jira children are CAMCP-13 (bootstrap), CAMCP-14 (IAM/KMS), CAMCP-15 (DynamoDB/S3), CAMCP-16 (observability/cost), CAMCP-17 (Lambda/queues), CAMCP-18 (network), and CAMCP-19 (deploy/teardown). They are not replaced by the recovery files.

## 9. Recommended target repository layout — **NOT YET PRESENT**

Once the original CAMCP-13–80 source and live AWS stack inventory have been recovered, consider merging into a coherent repository along these lines. **The following is a proposed organization, not a claim that these folders exist or are deployed:**

```text
central-agentic-mcp/                      # PROPOSED future authoritative repo root
├── README.md                             # System overview, safe startup and release status
├── directory.md                          # This maintained file map
├── pyproject.toml / requirements*.txt    # Locked and reviewed Python dependencies
├── .github/workflows/                    # OIDC-based tests, synth, gated DEV deploy
├── infrastructure/                       # RECOVER from CAMCP-13–19, then reconcile
│   ├── app.py                             # CDK v2 application entrypoint
│   ├── cdk.json                           # CDK context; no credentials
│   ├── config/                            # Environment/account/region allowlists
│   └── stacks/
│       ├── security.py                    # IAM, KMS, key policy
│       ├── data.py                        # DynamoDB/S3 encrypted stores
│       ├── observability.py               # CloudTrail/CloudWatch/budgets
│       ├── execution.py                   # Lambda, SQS/DLQ, EventBridge
│       ├── network.py                     # Optional, approved private connectivity
│       └── gateway.py                     # AgentCore resources owned by CAMCP-3
├── lambdas/                              # RECOVER real service handlers
│   ├── health/handler.py
│   ├── authz/handler.py
│   ├── broker/handler.py
│   └── orchestration/handler.py
├── src/                                  # Integrate the currently available contracts
│   ├── shared/                            # Common config, logging, redaction, schemas
│   ├── identity/                          # Entra/JWT/Gateway/consent/Cedar
│   ├── mcp/                               # Approved tools and user OAuth broker
│   ├── agents/                            # Agent II / LangGraph / CrewAI specialists
│   ├── security/                          # Egress, audit, injection, revocation
│   ├── resilience/                        # Durable replay, budgets, recovery
│   └── demo/                              # GitHub issue and Terraform review
├── tests/
│   ├── unit/                              # Existing offline contracts (ported)
│   ├── integration/                       # Actual DEV/STAGING service testing
│   └── security/                          # Independent adversarial acceptance
├── scripts/                               # Operational CLI, smoke tests, rollback
├── docs/
│   ├── architecture/
│   ├── deployment/
│   ├── security/
│   ├── operations/
│   └── labs/
├── evidence/                              # Tracked manifests only; no secrets/original PII
└── examples/                              # Clearly isolated synthetic demo repository
```

### Before restructuring anything

1. **Recover the original authoritative source** and its pinned Git commit for CAMCP-13–80. Verify where it actually lives; do not overwrite it with the available `camcp-10/` archive.
2. **Inventory live DEV AWS state**: account ID (do not publish), region, CDK bootstrap, CloudFormation stack names, S3/KMS/DynamoDB resources, registered OAuth/Gateway targets, IAM trust and CI OIDC roles.
3. **Compare source to deployed state** with approved, read-only commands; record drift and migrations separately.
4. **Merge module-by-module** through PRs with tests. Avoid bulk moving code before CI and import paths are stable.
5. **Preserve authorization invariants**: original employee identity, Cedar ENFORCE, user-bound GitHub OAuth, GitHub read-only for existing specialists, separately approved one-use `create_issue`, E8/E9 on-premises processing, no direct MCP bypass.
6. **Deploy only to an approved DEV account** with explicit, reviewed CDK changes. Require original cloud evidence for each gate.

## 10. Deployment order and dependency navigation

The following is the **logical order**, not evidence that prior stages are deployed:

```text
CAMCP-1 / CAMCP-13–19       AWS CDK foundation and deployment identities
             |
CAMCP-2                      Employee Entra identity and JWT/consent
             |
CAMCP-3                      AgentCore Gateway and authenticated MCP target
             |
CAMCP-4–9                    Agent policy, orchestration, connectors and runtime
             |
CAMCP-10 / CAMCP-83–90       Specialist agent contracts and handoff
             |
CAMCP-11 / CAMCP-91–98       Security, privacy, audit, resilience and signoff
             |
CAMCP-12 / CAMCP-99–106     Final GitHub MCP issue + Terraform demonstration
             |
                    INDEPENDENT DEV/STAGING ACCEPTANCE
             |
                  SECURITY RELEASE AUTHORIZATION
```

### First commands for an engineer

```bash
# 1. Extract the latest cumulative AVAILABLE source in a clean directory.
unzip camcp-106-final-github-mcp-independent-handoff.zip
cd camcp-10

# 2. Read the relevant story runbook, then run the available offline tests.
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests

# 3. Run only the story-specific synthetic demo when ready.
python -m scripts.camcp105_terraform simulate \
  --out evidence/camcp105-offline.json

# 4. For actual AWS deployment, STOP until original CDK source is recovered
#    and the approved DEV environment/identity guardrails are verified.
```

## 11. Definition of done for the **whole** project

- The original infrastructure and application source are recovered, merged, reproducibly built and reviewed.
- A real Entra employee logs in and invokes AgentCore through authenticated, correctly scoped Gateway authorization.
- The original employee's permissions survive Cedar, the MCP broker, GitHub OAuth, and per-tool policy intersection.
- An explicitly approved, one-use `create_issue` produces a genuine GitHub issue with an independently retrieved original provider receipt.
- Unauthorized, revoked and bypass requests produce demonstrable **zero downstream effects**.
- E7/E8/E9 routes, model inference, logs, backups, queue contents and fallback satisfy actual network/data-location controls.
- Real SQS redrive, uncertain outcomes, cross-worker idempotency, budget limits and rollback have been tested.
- Original audit evidence is independently verifiable, appropriately retained and privacy-safe.
- The relevant CAMCP-11 security gates, CAMCP-12 final-demo gates, original CAMCP-1 foundation gates and per-story live acceptance checks are independently signed off.
- A production decision is made by authorized Security/Identity/Cloud/Data Governance/Operations reviewers—not by a self-reported checklist or a passing offline unit test.

**Current state:** The cumulative *available-source* offline tests passed at CAMCP-106, and the CAMCP-1 recovery package contains a separate foundation-readiness checker. Live infrastructure validation, original CAMCP-13–80 source reconciliation, and independent production release remain outstanding.
