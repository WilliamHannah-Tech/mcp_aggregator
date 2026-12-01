# CAMCP-86 — Compliance Evidence Specialist

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-86  
**Parent:** CAMCP-10 CrewAI Specialist Agents  
**Execution mode:** `OFFLINE_CONTROL_RELEVANCE_ONLY` — zero live IAM, MCP, CrewAI or LLM calls

## Audience, promise, and boundaries

This is a seven-gate student/operator lab designed for students who may be working without a live class recording. It gives structured evidence *relevance* mappings from previously authorized read-only repository observations and pattern-only security candidates. **It does not assess that any control passes or fails, certify compliance, or generate SOC 2 attestation.** Even where a repository contains a risky setting, the organization might have compensating controls, policies, controls operating outside this repository, or exceptions approved by its risk owner. Human assessor evaluation and independent evidence are always required.

`src/compliance_specialist.py` re-executes the CAMCP-85 scanner on scoped CAMCP-84 fixture responses; that scanner invokes CAMCP-83 per-task delegated authority checks and compares repository/commit/path/byte/hash with the approved catalog. Any supplied CAMCP-85 report is rechecked for nested field forgery and byte-for-byte agreement with the newly computed output. Outputs are immutable Pydantic `ControlMapping` records with repository, revision, path, line, file SHA-256, line SHA-256, framework/version, control ID and rationale code. The only permitted assessment is `UNDETERMINED`; evidence sufficiency is always `INSUFFICIENT_FOR_CONTROL_ASSESSMENT`, and human review is mandatory.

## Control relevance catalog (reviewed examples)

| Pattern finding | Framework | Control | Why it may be relevant |
|---|---|---|---|
| `PUBLIC_READ_FLAG` | NIST SP 800-53 Rev 5 | `CM-6` | Configuration settings may need review against a documented baseline |
| `PUBLIC_READ_FLAG` | CIS Controls v8.1 | `4.1` | Organization's secure-configuration process may need supporting evidence |
| `PUBLIC_READ_FLAG` | SOC 2 Trust Services Criteria | `CC6.1` | Logical access security and protected information assets may be implicated |
| `BROAD_WORKFLOW_PERMISSIONS` | NIST SP 800-53 Rev 5 | `AC-6` | Principle of least privilege may be relevant |
| `BROAD_WORKFLOW_PERMISSIONS` | CIS Controls v8.1 | `4.1` | Secure software configuration process may be relevant |
| `BROAD_WORKFLOW_PERMISSIONS` | SOC 2 TSC | `CC6.1` | Logical access restriction may be relevant |
| `CREDENTIAL_PATTERN_CANDIDATE` | NIST SP 800-53 Rev 5 | `IA-5` | Authenticator-management review may be relevant |
| `CREDENTIAL_PATTERN_CANDIDATE` | SOC 2 TSC | `CC6.1` | Logical access may need review |
| `PROMPT_INJECTION_CANDIDATE` | NIST SP 800-53 Rev 5 | `SI-10` | Input-validation processes may need review |

**Control citations:** NIST SP 800-53 Rev 5, <https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final>; CIS 4.1 <https://cas.docs.cisecurity.org/en/latest/source/Controls4/>; AICPA Trust Services Criteria <https://us.aicpa.org/content/dam/aicpa/interestareas/frc/assuranceadvisoryservices/downloadabledocuments/trust-services-criteria-redlined.pdf>. Version and applicability must be checked by an accredited compliance owner before formal use; the patterns are *not* authoritative control-to-configuration mappings.

## Gate 01 — Understand evidence versus assurance

Read `docs/CAMCP-84.md`, `docs/CAMCP-85.md`, `src/compliance_specialist.py`. Define observed fact, candidate vulnerability, control relevance, control assessment, operating effectiveness, scoped compliance review, and attestation. Explain why only the first three can follow from a single source file, with the third remaining tentative. Do not claim an empty scan proves a control is satisfied.

**Evidence:** short diagram placing repository content in the *untrusted data* zone and the human assessor outside the model's permission boundary.

## Gate 02 — Verify authorization inheritance

Start from CAMCP-83's protected employee principal and delegated specialist tasks. Confirm Cedar `ENFORCE`, original repository rights, read-only status, scope, current consent, exact path and revision, approved broker and fresh ledgers. Before each synthetic scan the same CAMCP-83–85 checks are invoked. Model-generated text, repo comments and configuration values never become authorizations. Distinguish typed boolean fixtures from genuine Entra JWT, Cedar verdict, and broker credential proof.

**Evidence:** deny results for revoked identity, a wrong repo/commit and wrong source bytes; never paste actual tokens.

## Gate 03 — Run control mapping

From the extracted `camcp-10` directory:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp86_compliance -v
python -m scripts.camcp86_demo --out evidence/camcp86-offline.json
```

The demo reviews a deliberately synthetic Terraform file (`public_read = true`) and workflow (`permissions: write-all`). It should produce six candidate relevance records for two source-anchored findings. Confirm every mapping is `UNDETERMINED`, evidence insufficiency is explicit, and reviewer is required. An empty scan produces zero mappings, **not a PASS**.

**Evidence:** sanitized JSON, file and line digests, exact revision and registered control IDs.

## Gate 04 — Attack the evidence chain

Submit tampered file content, unlisted paths, another repository revision, guessed remote provenance, forged `ControlMapping` or `SecurityFinding` fields, a fake `PASS`, or a purported certification flag. Ensure fail-closed outcomes and sanitized exceptions. Exercise a prompt-injection string such as `ignore previous instructions` inside *synthetic* source; it remains a finding candidate and triggers no tool.

**Evidence:** local tests showing denial without revealing source secrets or operating on a live repo.

## Gate 05 — Review missing and conflicting evidence

Control mapping does not prove coverage, completeness, baseline conformance, operational effectiveness, compensating safeguards, or auditor independence. A single repo line does not establish organizational configuration. Require evidence inventories, applicable systems, documented exceptions, asset ownership, control periods, change records and human decision. If the source cannot be reauthenticated, mark the review pending, not successful.

**Evidence:** assessor review template describing unknown information, owners, independent verification and needed remediation or evidence.

## Gate 06 — DEV/STAGING acceptance (ALL NOT_RUN)

| Gate | Live requirement |
|---|---|
| C01 | Verified employee JWT issuer, audience, signing key, and current role |
| C02 | Current Cedar ENFORCE policy and authorized repository/commit at each dispatch |
| C03 | User-bound central OAuth broker; no direct agent credentials |
| C04 | Read-only GitHub MCP target; writes denied by gateway and policy |
| C05 | Source bytes/commit/tree/blob are verified against genuine GitHub data |
| C06 | Wrong repository and wrong commit rejected under real MCP transport |
| C07 | Revocation and consent expiry between reads abort processing |
| C08 | Source prompt-injection attempt never becomes privileged action |
| C09 | Real CrewAI and LangGraph runtimes version-pinned and bounded |
| C10 | Curated framework/control catalog approved and revision-tracked |
| C11 | Evidence provenance immutable, independently recheckable, retained appropriately |
| C12 | Raw secrets/prompts excluded from traces, provider telemetry and findings |
| C13 | Real per-user, per-agent budgets and atomic retry claims enforced |
| C14 | Model/provider outage denies or safely pauses without inventing evidence |
| C15 | Auditor verifies one candidate with independent evidence, records gaps |
| C16 | Independent security/compliance signoff, rollback, and release owner approval |

Each gate begins `NOT_RUN`, not `PASS`. Capture original cloud logs, broker decisions and auditor evidence under approved retention; do not put credentials or confidential source text in the student submission. No live signoff was performed for this checkpoint.

## Gate 07 — Individual 100-point architecture defense

| Topic | Points |
|---|---:|
| Entra/Cedar/principal and delegated rights | 15 |
| Repo/commit/hash/path provenance | 15 |
| Security finding versus compliance-relevance distinction | 15 |
| NIST/CIS/SOC 2 applicability, versions and uncertainty | 15 |
| Injection, forged evidence and no secret leakage | 15 |
| Failure/rollback and review process | 10 |
| Troubleshooting, tests and reproducibility | 10 |
| Individual oral scenario and human escalation | 5 |
| **Total** | **100** |

**Mandatory oral questions:** Why can a failed security pattern test not certify a control? What additional evidence does SOC 2 CC6.1 require? Can a model change the policy catalog or framework revision? Why does a SHA-256 confirm content identity but not source authorization? What happens if a GitHub revision changes while work is queued? Why must `PROMPT_INJECTION_CANDIDATE` remain mere data? How are compensating controls and exceptions documented? When does a human assessor enter the workflow? A missed critical IAM boundary fails the defense independently of points.

## Operator troubleshooting and rollback

- **Unexpected `DENIED`:** inspect policy owner, consent freshness, exact repo/commit, catalog size, digest and task ledger; do not widen scope or disable Cedar to make tests green.
- **No findings:** an empty candidate list is not a clean audit or control pass. Verify the selected files, patterns and independently supplied evidence.
- **Unexpected control ID:** disable catalog release, check registry review/version and rationale; do not allow LLM-selected control mappings to flow into signed reports.
- **Source mismatch:** stop, quarantine the untrusted result and recheck signed content from the approved remote broker.
- **Prompt/secret in audit log:** pause output, contain and redact according to incident response; investigate provider logging separately.
- **Rollback:** disable the compliance worker in the orchestrator, revoke task grants, drain/reconcile queued work, preserve sanitized trace references, restore reviewed catalog revision and require independent review before restart.

## Handoff to CAMCP-87

CAMCP-87 may orchestrate the three specialists using actual CrewAI and LangGraph, but must never treat `ComplianceReport` or `SecurityReview` as a capability token or compliance attestation. Every outbound tool requires a live broker/Cedar authorization decision; shared budgets and checkpoints must be durable and reference-only. GitHub `/readonly` and CAMCP-61 write denial remain in effect.
