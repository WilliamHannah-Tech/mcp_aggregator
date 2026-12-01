# Central Agentic MCP (CAMCP)

**Enterprise identity-bound AI agents, policy-governed MCP tools, and evidence-driven security.**

> **Project status — 1 December 2026:** Twelve epics have been planned, and the available offline contracts, simulations, tests, and operator handoffs have been assembled through CAMCP-106. This **does not** mean the platform is deployed or production-approved. The original CAMCP-13–80 infrastructure/application source must be recovered and reconciled with the latest available package. Live DEV/STAGING acceptance and independent signoff remain outstanding.

**Project management:** [CAMCP Jira project](https://theowaf.atlassian.net/jira/software/projects/CAMCP)  
**Start here:** `README.md` (this overview) → [`directory.md`](directory.md) (verified file map) → story runbook in `docs/`  
**Initial deployment target:** AWS DEV, `us-east-1` (subject to service availability and approved architecture)  
**Primary IaC approach:** AWS CDK v2 / Python, deployed with short-lived GitHub Actions OIDC credentials

---

## 1. Purpose

Central Agentic MCP is an architecture for **securely connecting employees, AI agents, enterprise policies, and Model Context Protocol (MCP) tools**. It is designed to make automation useful **without allowing the model to invent its own permissions**.

The intended end-to-end experience is:

1. An employee signs in with Microsoft Entra ID.
2. Amazon Bedrock AgentCore Gateway validates the inbound identity and routes an approved request.
3. Agent II evaluates original-user permissions, Cedar policy, delegated consent, data classification, and tool restrictions.
4. A central broker obtains or uses **user-bound** outbound authorization for an approved MCP tool.
5. A specialist agent performs a tightly scoped task, such as a read-only repository/Terraform review.
6. A separate, human-approved, one-use exception may permit a specific `create_issue` action for the final demonstration.
7. Privacy-safe audit records and independently reviewed evidence explain the authorization decision and observable result.

**Core principle:** The employee's authorization is the ceiling. Neither Agent II, a specialist agent, a tool description, nor an LLM response may increase it.

## 2. Architecture at a glance

```text
                          ORIGINAL EMPLOYEE
                       Microsoft Entra ID / OIDC
                                  |
                       signed JWT + delegated consent
                                  |
                       Amazon AgentCore Gateway
                         inbound authentication
                                  |
                          Agent II / policy
                     Cedar ENFORCE + classification
                                  |
                  central user-bound credential broker
                     |                       |
              Agent / workflow          MCP tool catalog
             LangGraph / CrewAI         schema + target pinning
                     |                       |
                     +-----------+-----------+
                                 |
                        authorized MCP tool
                                 |
                          Official GitHub MCP
                                 |
                      Read-only review by default
                                 |
                     Separately approved create_issue
                        (final-demo exception only)
                                 |
                   Provider receipt + correlated audit
                                 |
                      independent DEV/STAGING review
```

The blocks above describe the **target deployed system**, not an assertion that these services are currently connected.

### Technology responsibilities

| Layer | Proposed/used technology | Purpose |
|---|---|---|
| AWS foundation | CDK v2, Lambda, IAM, KMS, DynamoDB, S3, SQS/DLQ, EventBridge | Managed infrastructure, state, queues, guardrails |
| Enterprise identity | Microsoft Entra ID, OIDC/JWT | Original employee identity and consent |
| Gateway | Amazon Bedrock AgentCore Gateway | Inbound authentication and controlled MCP routing |
| Policy | Cedar, protected broker contracts | Authorization at the point of external action |
| Agent orchestration | Agent II, LangGraph, CrewAI, Pydantic | Delegated specialist workflows and typed state |
| External tools | Official GitHub MCP and other approved targets | Limited access to enterprise systems |
| Observability | CloudWatch, CloudTrail, application audit receipts | Traceability, security review, incident response |
| Evidence | SHA-256 chains, signed manifests, live gate records | Integrity checks and independent acceptance |

## 3. The twelve-epic roadmap

The epics describe an **implementation and acceptance plan**, not twelve certified production deployments.

| Epic | Focus | Key handoff |
|---|---|---|
| [CAMCP-1](https://theowaf.atlassian.net/browse/CAMCP-1) | AWS infrastructure and CDK | IAM, storage, queues, Lambda, deployment runbooks |
| [CAMCP-2](https://theowaf.atlassian.net/browse/CAMCP-2) | Microsoft Entra identity | Enterprise JWT, original user and consent |
| [CAMCP-3](https://theowaf.atlassian.net/browse/CAMCP-3) | AgentCore Gateway | Approved gateway and MCP target control |
| [CAMCP-4](https://theowaf.atlassian.net/browse/CAMCP-4) | Agent II policy and enums | Policy types, classifications and original-user boundaries |
| [CAMCP-5](https://theowaf.atlassian.net/browse/CAMCP-5) | MCP-to-MCP authentication and trust | Trust boundaries between MCP endpoints |
| [CAMCP-6](https://theowaf.atlassian.net/browse/CAMCP-6) | GitHub Remote MCP integration | User-bound repository tools and target integration |
| [CAMCP-7](https://theowaf.atlassian.net/browse/CAMCP-7) | Cedar authorization and repository access | Enforced policy and repository scope |
| [CAMCP-8](https://theowaf.atlassian.net/browse/CAMCP-8) | Step Functions and Lambda execution | Workflow orchestration and bounded execution |
| [CAMCP-9](https://theowaf.atlassian.net/browse/CAMCP-9) | LangGraph and LangChain orchestration | Graph/agent coordination and operator handoff |
| [CAMCP-10](https://theowaf.atlassian.net/browse/CAMCP-10) | Specialist agents | Repository, security, compliance and bounded orchestration |
| [CAMCP-11](https://theowaf.atlassian.net/browse/CAMCP-11) | Security, audit and resilience | JWT/egress, signed evidence, revocation, replay, release gates |
| [CAMCP-12](https://theowaf.atlassian.net/browse/CAMCP-12) | Final GitHub MCP demonstration | Approved issue creation, Terraform review, independent handoff |

The authoritative scope and completion status of each epic live in Jira. The latest offline work is concentrated in CAMCP-81–106. The original CAMCP-13–80 source has **not yet been reconciled** with the cumulative available-source archive.

## 4. Repository and documents

The latest available-source archive is packaged under **`camcp-10/`**, a historical directory name rather than the scope of the entire project.

```text
camcp-10/
├── README.md           # Historical incremental implementation notes
├── src/                # Python contracts, review logic and local ledgers
├── tests/              # Unit and adversarial tests
├── scripts/            # Offline demos and readiness CLIs
├── docs/               # Per-story seven-gate labs and operator handoffs
├── evidence/           # Synthetic outputs and NOT_RUN live ledgers
└── demo_repo/          # Deliberately limited synthetic repository fixtures
```

This master `README.md` and [`directory.md`](directory.md) should be placed together at the **authoritative repository root** after source reconciliation.

**Document ownership:**

- **`README.md`** — why the project exists, architecture, quick start, roadmap, operating principles, and release status.
- **`directory.md`** — precise current file inventory, module-to-Jira mapping, and proposed repository reorganization.
- **`docs/CAMCP-*.md`** — ticket-specific implementation, seven-gate labs, troubleshooting and rollback.
- **`evidence/*.json`** — simulation output and gate inventories; synthetic evidence is **not** a provider-authenticated event.
- **Jira** — story ownership, required live acceptance, cross-epic dependencies, signoff and release decisions.

See [`directory.md`](directory.md) before importing or moving source modules.

## 5. Quick start — offline source validation

**Prerequisites:** a supported Python environment, dependencies from the reconciled project's reviewed dependency manifest, and the latest cumulative available-source archive. Do not treat `demo_repo/requirements.txt` as the platform dependency manifest.

Extract `camcp-106-final-github-mcp-independent-handoff.zip` into a clean workspace and enter its included project root:

```bash
unzip camcp-106-final-github-mcp-independent-handoff.zip
cd camcp-10

export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests
```

**Last verified cumulative available-source checkpoint:** **1,510/1,510 Python tests passed** at CAMCP-106. That count applies to the archived available source, **not** the unrecovered historical implementation or live cloud integrations. Environment dependency installation and runtime setup may be necessary on a new machine.

Example non-executable security and IaC demonstration:

```bash
python -m scripts.camcp105_terraform simulate \
  --out evidence/camcp105-offline.json
```

Read the relevant `docs/CAMCP-105.md` before using fixtures. The local review uses simple rules and deliberately does **not** execute Terraform, contact GitHub, run real agents, or confirm CVEs.

**Readiness reviews:** Exit code `2` often means **release blocked / live evidence absent**, not a unit-test failure. Do not change an evidence ledger from `NOT_RUN` to `PASS` without authentic original records and an authorized reviewer.

## 6. Deploying to AWS — prescribed order

**Do not deploy the offline ZIP as if it were the complete CDK platform.** First recover and reconcile the original CAMCP-13–19 foundation, then build outward.

1. **Recover original source and inventory deployed state.** Locate the authoritative Git history and pinned commit for CAMCP-13–80; identify approved AWS account, region, CloudFormation stacks, IAM/OIDC principals, resources and drift. Never overwrite existing stacks just because they are absent from the available archive.
2. **Establish the AWS foundation (CAMCP-1).** Validate CDK synth, IAM least privilege, KMS/S3/DynamoDB, Lambda/SQS/DLQ, observability, cost limits, idempotent deployment and teardown in approved DEV.
3. **Integrate identity (CAMCP-2) and Gateway (CAMCP-3).** Verify real Entra issuer/JWKS, tenant, audience and delegated scopes; test actual AgentCore Gateway positive/negative invocation before adding tools.
4. **Integrate policies, agent runtime and MCP.** Connect real Cedar checks, authenticated tool catalogs, user-bound outbound GitHub OAuth, provider credential isolation, workload bounds and audit at actual dispatch.
5. **Exercise specialist workflows and the final demo.** Prove read-only GitHub/Terraform review first. Only perform `create_issue` after exact original-employee and Security authorization plus a durable one-use broker claim.
6. **Run independent DEV/STAGING acceptance.** Collect original provider, Gateway, broker, audit and GitHub evidence; verify negative tests, cross-worker replay, E7–E9 egress, alarms, rollback and reviewer signatures.
7. **Make an explicit release decision.** Production deployment requires authorized Security, Identity, Cloud, Data Governance, Operations and other applicable owner signoff.

**Infrastructure scope:** The original CAMCP-1 design uses `us-east-1`, Python CDK v2, narrowly scoped runtime IAM, GitHub Actions OIDC, encrypted stores, and **no baseline NAT/EC2/ECS/EKS**. Confirm current service and security requirements before actual deployment.

## 7. Non-negotiable security rules

1. **Original user identity always survives delegation.** Never replace employee authorization with unrestricted application permissions.
2. **Default deny.** Cedar must be enforcing, consent current, the broker reachable and the target/tool explicitly approved before any external effect.
3. **Read-only means read-only.** Existing GitHub specialists cannot create, merge, modify or delete. CAMCP-12's `create_issue` is a **separate, precisely bound, one-use exception**, not a general write grant.
4. **Classification controls every destination.** E7 remains within authorized company cloud/on-premises routes; E8/E9 processing and sensitive audit data remain on-premises. This applies to models, MCP, logs, queues, telemetry, backups and fallbacks.
5. **Untrusted content never grants authority.** Source files, Terraform comments, repository READMEs, tool descriptions and model outputs are data, not policy.
6. **Authorization must be enforced at live dispatch.** Repeated local fixture checks do not eliminate TOCTOU races; distributed claims and replay safety must be proven with real workers.
7. **Protect secrets and personal information.** Never store raw access tokens, prompts, customer content, OAuth secrets or unnecessary identifiers in telemetry or evidence.
8. **Evidence must be authentic.** A locally signed mock report or self-reported PASS is not proof of an AWS or GitHub action or denial.
9. **Fail closed on uncertainty.** Unknown provider outcomes require reconciliation, not blind retry or assumed no effect.
10. **No production certification by test count.** Only independent original service evidence and authorized release signoff can clear production gates.

## 8. Status and release readiness

| Area | Current verified state |
|---|---|
| Offline security/application contracts | Available through CAMCP-106 |
| Available-source regression | **1,510/1,510 passed** at last checkpoint |
| CAMCP-1 recovery handoff | Prepared separately; **11/11 local checker tests passed** |
| Original CAMCP-13–80 source merge | **Not verified** |
| CAMCP-1 live foundation gates | **0/16 verified** |
| CAMCP-11 independent security gates | **0/32 verified** |
| CAMCP-98 operator controls | **0/24 verified** |
| CAMCP-106 final-demo gates | **0/28 verified** |
| Actual authorized GitHub issue creation | **Not performed** |
| Production release | **BLOCKED** |

These counts are checkpoint snapshots, not continuously queried infrastructure status.

**Meaning of “complete” in this repository:** The documented source-level work and offline tests for a story may be complete, while the Jira story remains open until its live acceptance criteria are independently satisfied.

## 9. Operator and student workflows

**Engineers** should start with [`directory.md`](directory.md), recover the authoritative infrastructure source, and follow the CAMCP-1 runbooks before connecting any external account.

**Students** should begin with the relevant seven-gate story lab and first execute the offline tests, capture redacted evidence, explain each fail-closed behavior and complete the individual 100-point defense. Live exercises require a designated approved DEV/STAGING environment, real owner approvals and appropriate access.

**Security reviewers** should demand original service records tied to the same run, trace, principal, policy version, target, action and outcome; independently verify signer trust and provider effects; and document every unresolved bypass or egress risk.

## 10. Definition of done

CAMCP is ready for an authorized release decision only when:

- Reconciled source builds reproducibly and the foundational CDK infrastructure passes actual approved DEV deployment and teardown checks.
- Genuine Entra users can access AgentCore Gateway with correct tenant, issuer, scope and audience validation.
- Current Cedar/consent and user-bound OAuth permissions are enforced at real MCP dispatch.
- A deliberately authorized, one-use GitHub issue is created in the approved demo repository, with an independently retrieved provider receipt and correlated original audit.
- Revoked, unauthorized, direct-bypass and injected requests have verified zero prohibited downstream effects.
- E7/E8/E9 data placement, distributed retries/budgets, retention, encryption and incident rollback have been independently tested.
- All applicable live gates and operator controls are supported by authentic evidence and signed by authorized owners.

**Until those conditions are met, the platform remains a documented and offline-tested integration candidate—not a production-certified agentic system.**

---

## Project references

- [CAMCP Jira project](https://theowaf.atlassian.net/jira/software/projects/CAMCP)
- [CAMCP-1 — AWS Infrastructure & CDK](https://theowaf.atlassian.net/browse/CAMCP-1)
- [CAMCP-11 — Security Testing, Audit & Resilience](https://theowaf.atlassian.net/browse/CAMCP-11)
- [CAMCP-12 — Final GitHub MCP Demonstration](https://theowaf.atlassian.net/browse/CAMCP-12)
- [CAMCP-106 — Independent Final-Demo Acceptance](https://theowaf.atlassian.net/browse/CAMCP-106)
- [`directory.md`](directory.md) — detailed file structure, module inventory and recommended deployment layout

> **Maintenance note:** Update this document when the authoritative source tree, deployment status, acceptance gates, or release approvals change. Do not change a security status based solely on a generated report.
