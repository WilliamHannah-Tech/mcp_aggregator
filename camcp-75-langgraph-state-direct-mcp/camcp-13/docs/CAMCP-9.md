# CAMCP-9 — LangGraph & LangChain Orchestration (Seven Gates)

**Status:** OFFLINE CONTRACT FOUNDATION. **Not AWS, Entra, LangGraph, LangChain, MCP, or model-provider validated.**

## Goal

Route directly to an approved MCP tool for a simple invocation, without any LLM inference. Allow LangGraph planning only for requests where Agent II's *protected* route policy explicitly authorizes it. All tools must pass full Cedar and resource checks at execution time. Model providers and data classifications are policy-controlled.

## Gate 01 — Baseline and trust boundaries

Unzip the cumulative release. From `camcp-13`, execute `export PYTHONPATH=src:.` then run `python -m unittest discover -s tests -q`. Compare the checksum and package count against the Jira checkpoint. No credentials needed.

## Gate 02 — Reference-only incoming event

`RouteIntent` accepts exactly operation_ref, tool_name, tool_args_sha256, and requires_planning. Agents must **never** supply trusted app roles, OAuth identity, provider choice, environment, classification, or executable tool args as authority. Python validation is only shape validation.

## Gate 03 — Direct MCP optimization

Call `select_route` for a simple read. A valid direct request produces `DIRECT_MCP` with `llm_calls_budget=0`, `graph_steps_budget=0`, and `token_budget=0`. The result is `OFFLINE_REVIEW_ONLY`, `execution_permitted=False`. No actual MCP call occurs. A production direct executor must still check current Cedar ENFORCE, user bound consent, exact repository, request arguments and IAM before the call.

## Gate 04 — Planning eligibility and model classification

Set requires_planning true. A fresh protected snapshot must authorize graph planning, choose a **pinned approved model key**, and impose graph steps, model calls and tokens. The model registry sets max classification and allowed DEV/STAGING/PROD environments. Reject overclassification, unapproved providers, unknown key, unbounded budgets, and user-controlled model choices. Never route sensitive data to a lower-trust model on failure.

## Gate 05 — Simulated adversarial checks

`python -m unittest tests.test_camcp9_routing -v` and `python -m scripts.camcp9_routing_demo --out evidence/camcp9-offline.json`. Challenge invalid args hash, role injection, catalog drift, consent revocation, Cedar LOG_ONLY, source outage, bogus model IDs and unauthorized tools. No actual LangGraph graph or LangChain adapter is invoked by these checks.

## Gate 06 — Real graph and provider integration prerequisites (NOT RUN)

CAMCP-75 creates schema contracts. CAMCP-76 pins reviewed model endpoints and data policies. CAMCP-77 adds actual `StateGraph` planning/approval/execute/respond nodes, strict recursion/parallel-fanout budgets, checkpoints and abort paths. CAMCP-78 integrates provider-specific LangChain clients with trusted non-client-supplied credentials and pinned provider/model IDs. CAMCP-79 binds EVERY proposed tool call to a current authorization check including prompt-injection defenses, and CAMCP-80 implements no-secret telemetry and cost controls. Complete actual AWS/Entra/GitHub DEV/STAGING negative tests in CAMCP-81 and independent security review before promoting any graph.

## Gate 07 — Student defense and evidence

Explain: (1) Why a direct tool request must bypass inference; (2) Why a Pydantic bool `cedar_permit=True` is not a real permit; (3) Why `requires_planning` is not itself authorization; (4) How model classification and environment restrict provider; (5) Why model output is untrusted; (6) How each tool execution rechecks access after a graph interruption; (7) Why graph checkpoint text cannot contain OAuth tokens; (8) How to prevent unlimited tool fanout and cost; (9) What a real deployment evidence ledger must prove.

## Live blockers

- **NOT_RUN:** Signed Entra JWT+Graph role verification, Cedar policy ENFORCE with real Gateway, direct IAM target bypass denial and cross-user user-bound GitHub consent.
- **NOT_RUN:** Real LangGraph compile/invoke, LangChain Bedrock/Vertex model invocation, per-node Pydantic validation and authenticated tool adapter.
- **NOT_RUN:** True classification routing, provider account/Region and credential isolation, model failure and token limits, graph interrupt/resume and telemetry.
- **NOT_RUN:** Operator-independent review and rollback. Existing GitHub `/readonly` target and CAMCP-61 write forbids stay in force.

Official references: https://reference.langchain.com/python/langgraph/graph/state/StateGraph/add_conditional_edges and https://reference.langchain.com/python/langchain/chat_models/base/init_chat_model
