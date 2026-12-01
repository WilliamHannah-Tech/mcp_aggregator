# CAMCP-87 — Bounded CrewAI Specialists Coordinated from LangGraph

**Jira:** CAMCP-87 (CAMCP-10 CrewAI Specialist Agents)  
**Delivery:** OFFLINE source-review foundation with LangGraph `StateGraph` construction code, **not** a verified live LangGraph/CrewAI execution.  
**Dependency:** CAMCP-83 delegation, CAMCP-84 source evidence, CAMCP-85 security findings, CAMCP-86 compliance relevance.

## Architecture

```text
Authenticated employee + current Cedar ENFORCE + user-bound credential broker
    -> Agent II / trusted parent scope
    -> Bounded three-specialist plan
       [repository review] -- hash-bound references --> [security review]
           -- hash-bound references --> [compliance mapping]
                -> deterministic sanitized fan-in receipt
    -> independent human reviewer
```

**The only safe delegation rule:** a specialist's tool, repo, immutable revision, file path, budget, and permission set are a strict subset of the original employee's reviewed grants. Each stage must ask protected sources directly; a previous agent's output is untrusted evidence, not an authorization grant. No implicit specialist-to-specialist delegation. Untrusted file content is never executed or converted into instructions.

`src/crew_orchestrator.py` introduces:

- `CrewRunPolicy`: trusted-source *shape* for an approved operation/repo/revision, exact three-role order, maximum 3 agents, maximum 12 approved repository reads, 1–3 per-agent iteration ceiling, bounded per-agent and total token/micro-USD budgets, 100–30000 ms wall-time budget, at most 3 parallel tasks, current identity/Cedar/consent/user-bound broker/revocation and policy revision.
- `CrewRunSource`: protected adapter protocol; Pydantic objects are **not** IAM, signed policy, or durable budget claims.
- `review_offline_crew`: repeatedly checks the protected run policy and CAMCP-83 delegation, invokes the offline bounded CAMCP-84/85/86 reviewer functions, validates inter-stage repository/revision and digest relationships, emits exactly three ordered `StageReceipt` records and one reference-only `CrewReview` fingerprint. Raw source content, tokens, secrets and privileged identities are never in the output.
- `build_langgraph_review()`: real `langgraph.graph.StateGraph` *construction source* for `repository -> security -> compliance -> finish` nodes. Its nodes only advance opaque state markers and never run the specialist functions; it is deliberately a topology-only skeleton, **not** a fully integrated orchestration runtime. The real `langgraph` package was unavailable in this build and topology tests use an injected builder.
- No actual `crewai.Agent`, `Task` or `Crew` is constructed; no model or MCP client invoked. Budgets are reviewed ceilings, **not** live metered token/spend or enforced deadlines. The elapsed-time check cannot stop a blocked synchronous call. All Lambda entry points deny.

## Gate 01 — Verify the trust boundaries

Read CAMCP-83..86 source. Require a **real** Entra/Graph identity with validated issuer/audience/signature, current Cedar `ENFORCE` resource and tool decision, and user-bound delegated GitHub authorization. Verify original principal can only read a pinned approved repository commit. Keep CAMCP-61 write forbids and GitHub `/readonly` unchanged. Do not grant security or compliance specialists a broader scope than repository specialist.

## Gate 02 — Build the specialist run envelope

Verify the protected source owns operation, tenant, subject, repo, pinned commit, selected roles, per-stage budgets, cancellation status, and broker/OAuth. Reject any `role=Admin`, credential, API key, system prompt, model/provider override, tool URL, or unrestricted delegation inserted through the caller or `model_copy(update=...)`. Each specialist's `max_iterations` must be reviewed and separately enforced by its eventual CrewAI runtime.

## Gate 03 — Bind a source-anchored repository stage

Authorize each repository read through CAMCP-83 and exact CAMCP-84 catalog, schema, path, immutable revision, expected bytes, and SHA-256. Reject wrong path/repo/commit, source drift, symlinks, submodules or redirects without an explicit reviewed adapter. Treat source as data, not instructions. Never infer live GitHub provenance from `OFFLINE_FIXTURE`.

## Gate 04 — Coordinate specialist handoffs

Run repository analysis first; pass only digests and approved evidence references into security. Security must revalidate protected reads and produce bounded candidate findings. Compliance must recompute security evidence and produce only `UNDETERMINED`, `INSUFFICIENT_FOR_CONTROL_ASSESSMENT`, human-reviewed mapping candidates. No specialist may authorize or invoke the next specialist. The graph/host decides transitions from protected policy. For actual LangGraph nodes use **fresh** per-dispatch resource authorization before every real tool/model call, plus rechecks after interrupt/resume and retry.

## Gate 05 — Enforce fanout, deadlines and cancellation

Current offline flow is sequential and bounded to three stages; maximum parallel work must not imply privilege inheritance. Enforce per-agent iteration, model tokens, costs, wall time and tools **at** the provider and MCP dispatch boundaries, using a transactional per-user/operation ledger with atomic claims. Cross-request fanout, duplicate SQS messages, retries, crash recovery and unknown outcomes must not consume or bypass limits. A Python wall-time check cannot preempt hung network I/O; add service-level timeouts and cancellation tokens in the live worker. Provider/tool failures fail closed.

## Gate 06 — Test offline then live (live gates NOT_RUN)

From the extracted `camcp-10` root:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp87_orchestration -v
python -m unittest discover -s tests -q
python -m scripts.camcp87_demo --out evidence/camcp87-offline.json
```

The offline tests are **synthetic**: 52 focused cases, 17 demo cases. They neither invoke real LangGraph nor CrewAI nor MCP/AWS/GCP/Entra/Cedar/GitHub services. A real deployment must demonstrate all of:

| Gate | DEV/STAGING acceptance | Status |
|---|---|---|
| G01 | Independently verified original principal JWT/issuer/audience and delegated role | NOT_RUN |
| G02 | Cedar `ENFORCE` checks exact repository/commit/path/tool for every specialist | NOT_RUN |
| G03 | IAM and user-bound credential broker prevent direct bypass | NOT_RUN |
| G04 | Real LangGraph pinned dependency installed; graph nodes and branches compile/invoke | NOT_RUN |
| G05 | Real CrewAI pinned dependency, strict Pydantic output, delegation and code execution disabled | NOT_RUN |
| G06 | Read-only MCP GitHub reads use pinned immutable commit and authenticated provenance | NOT_RUN |
| G07 | Unauthorized repo, path, tool and write calls denied at outbound broker/MCP | NOT_RUN |
| G08 | Security specialist treats prompt-injected files and tool output as untrusted data | NOT_RUN |
| G09 | Compliance specialist cannot claim SOC 2/NIST/CIS certification | NOT_RUN |
| G10 | Per-agent iteration/token/time limits enforced in live model/worker | NOT_RUN |
| G11 | Atomic shared operation/user tool and spend quota prevents concurrent fanout bypass | NOT_RUN |
| G12 | Mid-graph principal/Cedar/consent revocation stops downstream dispatch | NOT_RUN |
| G13 | Interrupt/resume, SQS redrive, retry and uncertain outcomes preserve reauthorization | NOT_RUN |
| G14 | Cancellation and provider/MCP timeout stop subsequent model/tool actions | NOT_RUN |
| G15 | Sanitized trace links correlate all three agents without prompts, secrets or raw source | NOT_RUN |
| G16 | Authenticated original evidence, rollback runbook and independent reviewer signoff | NOT_RUN |

## Gate 07 — Individual defense (100 points)

- **20:** Principle of least privilege: principal/agent/tool intersections, token handling and Cedar enforcement.
- **15:** Source provenance: commit pinning, digest, symlink, file substitution and poisoned README scenario.
- **15:** Orchestration state: graph topology, fanout/fanin and how downstream agents revalidate.
- **15:** Agent behavior and prompt injection: no model-authored rights, no implicit delegation and safe structured output.
- **15:** Budgets and concurrency: atomic claims, retries, cancellation, wall-time and provider cost.
- **10:** Security/compliance: candidate evidence vs formal certification.
- **10:** Operations: rollback, evidence hygiene, independent operator signoff.

**Critical-fail override:** any proposed design granting wider tools than principal, executing source instructions, leaking credentials in checkpoint/log, treating fabricated compliance findings as certification, or bypassing broker/Cedar fails regardless of numeric grade.

## Runbook, troubleshooting, rollback

1. **Provider SDK missing:** stop; pin and install reviewed LangGraph and CrewAI versions in an approved isolated virtual environment. Do not count mock graph tests as real integration tests.
2. **Unknown/revoked principal or broker outage:** reject all stages. Avoid detailed errors that leak credential data.
3. **Catalog/commit/hash drift:** stop, discard results, collect an independently authenticated repository snapshot, then request fresh employee consent and policy decision.
4. **Tool or model timeout:** stop downstream stages, cancel pending work in the service worker, reconcile unknown spend and call claims before resuming.
5. **Incident/rollback:** disable graph entrypoint or feature flag, revoke/rotate leased credentials, revoke outstanding broker capability, dead-letter queued work, preserve sanitized trace/evidence, restore previous reviewed image, and require security signoff before reenabling.
6. **Logging:** emit only opaque operation/run/stage IDs, digest, status, duration, token counts and cost estimates; review actual Bedrock/Vertex provider-level prompt logging separately. No source snippets, tokens, secrets or private principal names in telemetry.

**Release hold:** this source checkpoint does not establish production authorization, live provider execution, authentic GitHub source provenance, durable spend limits or security certification. CAMCP-88 adds real coordinated telemetry and budget contracts; CAMCP-89 performs live adversarial acceptance.
