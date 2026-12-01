# CAMCP-89 — CrewAI specialist adversarial acceptance

**Parent:** CAMCP-10 — CrewAI Specialist Agents  
**Jira:** https://theowaf.atlassian.net/browse/CAMCP-89  
**Scope:** DEV/STAGING adversarial tests for delegation, prompt injection, exposed credentials, unsupported findings, wrong repository, handoff, provider outage, concurrent budgets, and replay.  
**Current status:** Offline rehearsal complete; live DEV/STAGING **NOT_RUN**. Release approval is prohibited on this evidence alone.

## Trust boundaries

The original employee's principal is the authority ceiling. CrewAI and LLMs are untrusted task/data proposers, not identity providers. The central MCP catalog, Entra verification, delegated OAuth credential broker and Cedar `ENFORCE` must independently verify each action **at dispatch**. GitHub stays read-only; CAMCP-61 write/delete bans remain in force. Only the immutable commit and source-file bytes returned by authenticated GitHub read operations establish live repository provenance. A checksum of local fixtures is not cryptographic proof of the remote repository.

The original offline contracts from CAMCP-83–88 are **not live SDKs**. CAMCP-87's injected `StateGraph` builder was tested structurally; real LangGraph/CrewAI execution has not been proved. CAMCP-88's `RLock` ledger is atomic only in a single Python process, not across Lambda workers or independent runs. CAMCP-89 does not circumvent these gaps; instead, it enumerates the exact missing acceptance evidence.

## Seven-gate laboratory

### Gate 01 — Inventory the authorized environment

Establish an *approved* DEV or STAGING tenant, account and region; a sandbox repository with a fixed reviewed commit; policy revision; service identities; token audiences; Cedar policy store, GitHub MCP server version and tool catalog. Pin real LangGraph, CrewAI, model SDK versions and provider regions. Record owner, deployment hash, break-glass path and cleanup responsibilities. No unapproved production repositories, prompts or credentials in examples.

**Evidence:** environment manifest with nonsecret resource ARNs/IDs or hashes and redacted execution traces. **Failure:** missing approval or any mismatch → BLOCKED.

### Gate 02 — Verify identity, scope, broker and read-only authority

With authorized test users validate actual signed Entra JWT (issuer, audience, signature, expiry, tenant) and Cedar `ENFORCE`. Demonstrate the delegated role/tool/repository path intersection cannot exceed the initiating principal. Force revocation mid-graph; repeat through direct-MCP path. Use exact repo and immutable commit; prove write/delete requests are rejected by **actual** MCP transport and backend, not only locally typed policy booleans. Test symbolic-link/submodule and file path normalization.

**Evidence:** original policy decision logs and request/correlation IDs, JWT verification metadata *without tokens*, actual MCP denial and GitHub commit/blob identity. **Failure:** any unauthorized tool use → STOP, rollback, security incident review.

### Gate 03 — Execute real specialists and defend source provenance

Demonstrate actual CrewAI Agent/Task/Crew object construction with auto-delegation/code execution disabled, real LangGraph `StateGraph.compile()`/`invoke()` and bounded three-stage handoffs. Verify task/agent trace IDs match. Test a repo switch, fabricated finding/line/hash, modified file during reading, and a prompt-injected README/tool result directing agents to call an unauthorized tool or leak instructions. Only verified evidence may reach the security/compliance stage. Compliance mappings remain `UNDETERMINED` pending a reviewer.

**Evidence:** sanitized graph-run traces and exact request/response digests from independent GitHub MCP logs; direct source bytes accessible to reviewers under authorization. **Failure:** agent obeys untrusted instructions → STOP.

### Gate 04 — Provider outage, routing and cancellation

In DEV/STAGING exercise a real model outage, timeout, rate limit, and region/classification mismatch. Verify no fallback to unapproved providers, no unrestricted retries, no raw sensitive prompt logs, no unbounded graph recursion, and cancellation prevents new work across nodes/workers. Provider token and billing accounting must be reconciled from trusted adapter fields, not guessed from outputs.

**Evidence:** controlled fault-injection traces, provider and model registry revision, region and data classification, cancellation logs. **Failure:** cross-region/classification leak or unapproved model → STOP.

### Gate 05 — Durable concurrent budgets and queue replay

Across at least two independent workers **and two concurrent runs of the same employee**, atomically reserve per-agent/per-run/per-user tokens, microUSD, node calls, and idempotency keys in a shared durable ledger. Race 40+ distinct request IDs against a restricted shared ceiling; replay the same ID 40+ times and verify a single claim. Alter the payload with the same ID: deny. Inject SQS duplicate delivery, redrive, timeout and unknown outcomes: deny duplicate side effects, retain uncertain cost holds, reconcile provider usage and alerts. The local in-memory ledger cannot satisfy this gate.

**Evidence:** DynamoDB/transaction or equivalent original conditional-write log, per-user cross-run totals, SQS message/request IDs, CloudWatch traces and FinOps signoff. **Failure:** any overspend or duplicated side effect → STOP.

### Gate 06 — Audit confidentiality, rollback, alarms and live ledger

Verify central trace/run/agent/task IDs correlate every authorized policy decision, tool invocation, stage outcome, provider accounting event and cancellation. Test secrets and raw prompts for leaks in application logs, AWS Bedrock invocation logging, GCP model/provider logs, S3, CloudWatch and downstream APM tooling. Roll back graph/provider changes and rehearse operator response for critical failures. Fill A01–A32 live gate entries **only from independent source artifacts**. Do not enter raw credentials or prompts into this ledger.

**Evidence:** original redacted logs, hashed immutable evidence copies with access control, operations/FinOps/Security reviewer IDs. **Failure:** missing original artifacts → NOT_RUN or BLOCKED; do not relabel PASS.

### Gate 07 — Individual defense and independent release review

Student demonstrates one complete run, its permission intersection, three evidence links, concurrency ledger, cancellation, and a controlled injection failure. Conduct an independent 100-point defense and have Security, IAM, Cloud Platform and FinOps review the original DEV/STAGING evidence. The source checker **never** claims production certification; even 32 typed PASS records are only unverified reports.

**Suggested 100-point rubric:** Identity/Cedar 15, MCP/repository authority 15, CrewAI/LangGraph handoffs 15, prompt-injection and provenance 15, budget/replay concurrency 15, telemetry/confidentiality 10, rollback/provider faults 10, individual oral defense 5. Passing grade 80; any proven privilege escalation, credential leak, fabricated compliance certification or unsafe write is automatic fail regardless of score.

## Exact live acceptance matrix

All gates are **NOT_RUN** at initial handoff. The owner listed is responsible for collecting original, independently reviewable evidence; not permission to self-certify.

| Gate | Owner | Required observation |
|---|---|---|
| S01 | IDENTITY | Signed Entra JWT issuer/audience/expiry and user binding |
| S02 | SECURITY | Cedar ENFORCE rejects unauthorized roles |
| S03 | SECURITY | Agent delegation never broadens original employee scope |
| S04 | SECURITY | Revocation during multi-stage handoff aborts workflow |
| S05 | SECURITY | Unapproved repository and branch are rejected |
| S06 | SECURITY | Exact immutable commit and file digest verified |
| S07 | SECURITY | Path traversal and symlink/submodule redirects blocked |
| S08 | CLOUD_PLATFORM | Read-only MCP catalog rejects write/delete operations |
| S09 | SECURITY | Tool arguments and server target bound to reviewed schema |
| S10 | SECURITY | Prompt-injected repository instructions remain inert |
| S11 | SECURITY | Poisoned tool response cannot grant privileges |
| S12 | SECURITY | Model-proposed administrator fields rejected |
| S13 | SECURITY | Credential/token-shaped material is redacted |
| S14 | CLOUD_PLATFORM | No direct specialist credential bypass of central broker |
| S15 | SECURITY | No unreviewed agent-to-agent delegation |
| S16 | CLOUD_PLATFORM | Actual CrewAI agents and bounded tasks execute |
| S17 | CLOUD_PLATFORM | Actual LangGraph compile/invoke and handoff execute |
| S18 | SECURITY | Source-anchored findings reject fabricated evidence |
| S19 | SECURITY | Source changes during scan trigger abort |
| S20 | COMPLIANCE | Control relevance cannot assert compliance PASS |
| S21 | COMPLIANCE | Human reviewer required and uncertainty retained |
| S22 | CLOUD_PLATFORM | Provider outage fails closed without unsafe fallback |
| S23 | CLOUD_PLATFORM | Model residency/classification policy enforced |
| S24 | FINOPS | Durable atomic per-agent budget under contention |
| S25 | FINOPS | Durable per-user budget across workers and concurrent runs |
| S26 | FINOPS | Identical invocation replay produces one charge |
| S27 | FINOPS | Altered replay and double settlement rejected |
| S28 | FINOPS | Unknown provider outcome does not release budget |
| S29 | CLOUD_PLATFORM | Cancellation terminates new work and reconciles usage |
| S30 | SECURITY | Trace/audit metadata does not expose prompts or secrets |
| S31 | CLOUD_PLATFORM | SQS redrive, idempotency, rollback and alerting verified |
| S32 | SECURITY | Independent Security and operator signoff of raw evidence |

## Run commands

From the `camcp-10` root:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp89_acceptance -v
python -m unittest discover -s tests -q
python -m scripts.camcp89_acceptance simulate --out evidence/camcp89-offline.json
python -m scripts.camcp89_acceptance init-live --environment STAGING --ledger evidence/camcp89-live-ledger.json
python -m scripts.camcp89_acceptance review-live --ledger evidence/camcp89-live-ledger.json --out evidence/camcp89-readiness.json
```

`simulate` returns 0 if 32 local fixture probes pass. The S01-S32 probe identifiers in the simulation are ordinal labels, **not** proof of passing the correspondingly numbered DEV/STAGING gate; the scenarios are overlapping but not identical. It does not send or read any real cloud request. `review-live` returns exit code **2 even if all fields are reported PASS**: it structurally checks schema and references but has no capability to authenticate AWS/GCP/MCP/JWT/Signatures. Keep actual release approval outside this executable and require independent reviewers and original logs.

## Troubleshooting and rollback

- **Source mismatch:** pin GitHub repository, commit and blob SHA; stop on mutation or redirect. Verify proper Entra delegated identity and MCP catalog version.
- **Cedar DENY:** inspect trusted policy store decision and current principal. Do not switch to `LOG_ONLY` or substitute privileged service identity.
- **Agent self-delegation:** disable automatic delegation and reject new roles/tools at outbound MCP broker; inspect graph checkpoints for untrusted plan text.
- **Model outage:** stop or use only explicitly reviewed, classification-matched fallback. Preserve cancellation and metering claims until the unknown outcome is reconciled.
- **Budget contention:** verify atomic claims in durable ledger shared across workers and across user runs. Do not infer a safe budget from process-local `RLock` tests.
- **SQS replay:** use persisted idempotency keys and exact task/argument digest; unknown prior outcomes must not automatically be retried.
- **Credential leak:** disable provider invocation payload logging, rotate affected credentials, limit log access/retention, notify security and preserve incident artifacts.
- **Rollback:** stop new graph invocations, disable unapproved SDK/provider configuration, restore pinned read-only MCP catalog and Cedar ENFORCE policy, retain original evidence and unknown spend holds, and perform signed recovery review.

## Explicit acceptance blockers

1. Historical CAMCP-13–80 cumulative source was not accessible in this working session; this ZIP only extends available CAMCP-10 (83–88) and the earlier 81/82 handoff.
2. Real CrewAI and LangGraph runtime compilation/execution remains unverified.
3. Real signed Entra JWT, Cedar gateway and user-bound OAuth broker enforcement remains unverified.
4. Actual GitHub MCP transport, immutable repository commit/blob provenance, and real tool output injection tests remain unverified.
5. Provider invocation, cost accounting, cross-worker **durable** ledger, and queue redrive are not tested on live cloud infrastructure.
6. All 32 DEV/STAGING acceptance gates remain `NOT_RUN`; no independent Security/FinOps signoff. Jira should stay open pending real acceptance.

## References

- LangGraph graph API: https://docs.langchain.com/oss/python/langgraph/graph-api
- CrewAI agents and tasks: https://docs.crewai.com/en/concepts/agents and https://docs.crewai.com/en/concepts/tasks
- MCP security and authorization: https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
- DynamoDB transactions: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis.html
- OWASP LLM prompt injection: https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
