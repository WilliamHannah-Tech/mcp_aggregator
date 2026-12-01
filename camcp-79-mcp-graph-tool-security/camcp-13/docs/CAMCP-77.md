# CAMCP-77 — Bounded LangGraph Planning, Execution & Response

**Jira:** CAMCP-77  
**Status:** Source review-graph wiring complete; real LangGraph integration and live security **NOT_RUN**.  
**Audience:** Agent II operators and SEIR students.

## Architecture and security contract

CAMCP-75 and CAMCP-76 define a strict, authenticated-source interface for routing and model governance. This story adds a concrete `langgraph.graph.StateGraph` constructor with a *non-executing review graph*:

```text
Agent II / protected route
    ├── DIRECT_MCP -> OFFLINE review receipt (zero graph/model calls)
    └── GRAPH_PLAN
        START -> plan -> authorize_step --(more steps)--> authorize_step
                                       \--(finished)--> respond -> END
```

The `plan` node reads the already-reviewed plan from protected source and verifies it again. `authorize_step` re-reads current Cedar/role/consent/repository/catalog metadata for **each step** and advances the reviewed-step counter. `respond` produces a hashed **metadata receipt**, not a model-generated answer. Nodes never invoke an LLM, MCP tool, GitHub client, network, Step Functions or any cloud API. They cannot report live permission.

**Important:** This is legitimate LangGraph `StateGraph` source code, but the current build environment lacks the `langgraph` dependency and package installation was unavailable. Graph wiring is unit-tested with a deliberately injected fake builder; the actual `StateGraph.compile()` and `.invoke()` have **NOT** been run. The optional dependency must be pinned, reviewed, and installed in DEV; do not treat structural tests as LangGraph acceptance.

## Seven teaching gates

### Gate 01 — Verify upstream trust and environment

Inspect CAMCP-75 `GraphRequest`, `ProtectedPlan` and CAMCP-76 `ModelRegistry`. Route input must contain only operation/tool/argument digest/planning hint. Roles, model credentials, classification, and tenant must come from verified protected adapters. Before using the real graph, require a fresh signed Entra identity, Graph revocation checks, Cedar `ENFORCE`, approved repository, active user-bound consent and exact tool catalog.

### Gate 02 — The direct-MCP bypass

Run a direct request with `requires_planning=False`. Confirm `GraphOutcome` records `DIRECT_MCP`, zero step/model counts, and does not call the plan source or compile the graph. This only omits unnecessary inference: **it does not authorize a real MCP dispatch**. The eventual direct worker must still reauthorize at the actual outbound boundary.

### Gate 03 — Construct the graph topology

Inspect `src/orchestration/bounded_graph.py`, including `StateGraph(RuntimeState)`, `add_node`, `add_edge`, and `add_conditional_edges`. Nodes are `plan`, `authorize_step` and `respond`; conditional edges loop only while approved plan steps remain. The immutable plan remains outside graph state. Graph state is restricted to opaque operation, plan digest, step count/index, review count, status, and result digest. No bearer tokens, prompts, tool payloads, raw model answers, approval IDs, or user identity are persisted.

### Gate 04 — Enforce limits

Graph source allows at most 16 steps, eight planned LLM calls and 65,536 tokens; CAMCP-76 applies tighter per-provider limits. `graph.invoke` is called with an explicit derived `recursion_limit` capped at 42 supersteps. The review adds a 0–30 second caller-selected elapsed-time check, **but this synchronous check cannot preempt a blocking node**; a real executor needs a supervisor, cancellation, service timeouts, provider budgets and AWS Lambda/Step Functions constraints. The current graph has no actual model calls, so `max_llm_calls` and token budgets remain ceilings, not metered consumption.

### Gate 05 — Attack the tool and plan bindings

Attempt unauthorized `delete_file`, altered arguments, duplicate steps, forward dependencies, invalid catalog digests, revoked user, Cedar `LOG_ONLY`, missing consent, model classification changes, outage, and Pydantic `model_copy(update=...)` forgery. Fail closed with sanitized errors. The protected plan's booleans are typed fixtures—not cryptographic or cloud evidence.

### Gate 06 — DEV LangGraph runtime and authorization integration (NOT_RUN)

In a reviewed virtual environment install pinned `langgraph` and its lockfile. Execute the graph with an injected **non-dispatching** source; compare state topology, branch behavior, recursion limit and state privacy against mock tests. Verify real `StateGraph.compile` and `.invoke`; ensure no tool, model or credential client is initialized. Future real execution nodes (CAMCP-79) must run current authorized arguments through Agent II/Cedar/consent checking **immediately before each tool dispatch**, including retry, interrupt/resume and redrive. Models and tools are untrusted sources of text. No arbitrary `ToolNode` is authorized by a `GraphReview` receipt.

### Gate 07 — Evidence, review, and architecture defense

Collect sanitized unittest output, current dependency lock/version, Graph visualization or topology validation, node/recursion bounds, permissions and IAM deny logs, and signed independent operator review. The following live acceptance cases are still `NOT_RUN`:

| Test | Required observation |
|---|---|
| G01 | Real LangGraph import and pinned package version |
| G02 | Real StateGraph compile with exact node/edge topology |
| G03 | Direct request invokes no graph or LLM |
| G04 | Planned request has bounded review nodes |
| G05 | Authorized read-only canary under live Cedar ENFORCE |
| G06 | Unauthorized tool blocked at Gateway, not just Python |
| G07 | Wrong repository/path/ref blocked at dispatch |
| G08 | Mid-graph Entra revocation aborts next tool |
| G09 | Cedar outage fails closed |
| G10 | Model endpoint/region/classification constraints |
| G11 | Graph recursion and timeout actually bounded |
| G12 | Token/spend budgets metered against real provider |
| G13 | Callback/queue resume reauthorizes next tool |
| G14 | No credentials/raw prompts in checkpoints/logs |
| G15 | Independent evidence and rollback signoff |

**Architecture-defense questions:** (1) Why is a plan hash not an authorization token? (2) What happens if a user loses a role after planning? (3) Why doesn't `recursion_limit` enforce wall-clock deadlines? (4) What security property is missing when mock graph tests pass but LangGraph isn't installed? (5) Why should a direct path skip LLMs but not Cedar?

## Student commands

From the `camcp-13` root:

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp77_bounded_graph -v
python -m unittest discover -s tests -q
python -m scripts.camcp77_graph_demo --out evidence/camcp77-offline.json
```

## Next

CAMCP-78 will build approved LangChain model clients. CAMCP-79 will implement dispatch-time MCP normalization and exact per-tool reauthorization. Neither should consume this offline review outcome as an executable grant. GitHub `/readonly` and CAMCP-61 Cedar write forbids remain unchanged.
