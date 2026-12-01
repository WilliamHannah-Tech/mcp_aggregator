# CAMCP-75 — Pydantic Graph State and Direct-MCP Bypass

**Jira:** CAMCP-75 · **Epic:** CAMCP-9 · **Stage:** 9 of 12 · **Mode:** OFFLINE ONLY

## Goal and technical boundaries

Implement one verifiable boundary separating a simple single-tool request from an approved multi-step plan. A simple request must cost **zero LLM calls and zero LangGraph state transitions**; authorization is still required at the real MCP dispatch boundary. The planning route must not treat model-generated actions or changed argument hashes as authority. No graph invocation, remote model, AWS, GitHub or Step Functions call is made by this package.

The following existing contracts remain the source of authority for the present **local simulation**: `src/orchestration/route_foundation.py` for role/Cedar/environment/model routing; CAMCP-59–66 for actual Cedar/repository/approval intent; CAMCP-68/72 for future execution/idempotency. A Python `ProtectedPlan` is not signed or independently verified—its fields describe what a protected runtime *must* obtain, not what has already been proven.

## Seven gates

### Gate 01 — Environment and baseline

From `camcp-13`:

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp9_routing -v
python -m unittest tests.test_camcp75_graph_contract -v
```

Record source revision, environment and sanitized output. Never record raw prompts, OAuth tokens or GitHub repository contents in demonstration evidence.

### Gate 02 — Strict state and result schemas

Review `GraphRequest`, `ToolBinding`, `PlanStep`, `ProtectedPlan`, `GraphReview` and `ResultEnvelope`. Public input contains **only** operation reference, exact approved tool name, canonical argument digest and planning hint. No client-origin role, model choice, tenant, reviewer or credential. Pydantic `extra=forbid`, strict frozen models, and explicit detection of `model_copy(update=...)` hidden fields apply at trust boundaries. The result envelope is metadata-only, no raw model text or tool output.

### Gate 03 — Zero inference on direct MCP requests

Call `review_graph()` with `requires_planning=False`; show that the protected plan source is never accessed. `max_llm_calls=0`, `max_tokens=0`, `max_graph_steps=0`, and no model key or plan digest are returned. **This does not execute MCP**, and the future direct executor must still authenticate the caller and verify tool schema, scope, current Cedar ENFORCE and exact outbound arguments.

### Gate 04 — Bounded plan validation

For planning, route policy first approves the exact selected model, environment, data classification, graph step budget and LLM/token budgets. The protected plan then binds operation, root tool and argument digest, policy revision, authorized tool registry and current consent. Each step must reference an exact `(target,tool,args_sha256)` approved triple and permission revision; duplicate IDs, future dependencies, unapproved tools, writes, invalid refs, and oversized plans fail closed. Model output is **untrusted**: even a syntactically valid plan is never executable based on these checks alone.

### Gate 05 — Adversarial tests and simulated evidence

```bash
python -m scripts.camcp75_graph_demo --out evidence/camcp75-offline.json
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests
```

Test role revocation, LOG_ONLY, model classification, wrong tool/digest, write escalation, unauthorized dependency, duplicate step, stale plan and route change between reads. Expected positive outcome remains `OFFLINE_GRAPH_CONTRACT_ONLY`, not `ALLOW`.

### Gate 06 — Live DEV/STAGING acceptance (NOT RUN)

| Case | Live operator requirement | Expected result |
|---|---|---|
| G01 | Verify real Entra principal and current role | Independent evidence |
| G02 | Real Cedar policy engine in ENFORCE | Read permit, disallowed action deny |
| G03 | Simple direct tool invocation | Exactly zero Bedrock/Vertex calls |
| G04 | Unapproved planning hint | No LLM call, deny |
| G05 | Approved planner on pinned provider | Authorized model only |
| G06 | Confidential data on public-only model | Deny |
| G07 | Planner invents tool name | Deny before dispatch |
| G08 | Planner changes tool argument digest | Deny before dispatch |
| G09 | Current repository consent revoked | Deny |
| G10 | User role removed between plan and execution | Deny |
| G11 | Graph interrupt/resume and queue retry | Fresh authorization per tool |
| G12 | Cyclic/fanout plan and token budget exhaustion | Bound and cancel |
| G13 | Malicious prompt-injected tool result | No privilege escalation |
| G14 | Direct-target IAM bypass attempt | Deny |
| G15 | Provider outage, abort, logging and rollback | Fail closed, sanitized audit |

Collect independently reviewed original AWS/Entra/provider logs; sanitized references alone are NOT proof. Do not activate writes: GitHub remote `/readonly` and CAMCP-61 Cedar write forbids remain active. CAMCP-76–81 must implement and prove live model providers, graph execution, tool checks, telemetry and adversarial tests before acceptance.

### Gate 07 — Individual architecture defense

Explain: (1) Why skipping LLM does **not** mean skipping authorization; (2) why a graph plan cannot grant a tool permission; (3) how an argument SHA-256 differs from an authenticated policy decision; (4) how exact repository/path/ref bindings are checked at dispatch; (5) how checkpoint resume and SQS retries invalidate stale permits; (6) how a model outage differs from a Cedar outage; (7) why this lab has **zero actual LangGraph execution**.

## Rollback and handoff

No cloud resources were changed, so local rollback is source reversion. In DEV/STAGING, contain execution traffic before policy rollback; do not switch an enforcing Gateway to LOG_ONLY to make demonstrations pass. **Next CAMCP-76:** review model registry and classification policy, followed by CAMCP-77 actual bounded LangGraph orchestration.
