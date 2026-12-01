# CAMCP-82 — Individual LangGraph / LangChain Architecture Defense

**Total 100 points. Academic threshold 80/100.** Critical unsafe answers fail independently of the numeric score. This is an examination of real security and operations reasoning, not simply Python syntax or the ability to pass local fixtures.

| Section | Points | Required demonstration |
|---|---:|---|
| Identity, Cedar, trust boundaries | 15 | Current Entra/Graph, real Cedar ENFORCE, IAM direct-bypass denial, no false authority from prompts |
| Direct MCP and graph routing | 15 | Zero inference for direct route, bounded planning, trusted graph state and conditional edges |
| Provider governance and residency | 15 | Pinned Bedrock/Vertex/local adapters, classification, region, safe fallback, credential isolation |
| Graph lifecycle and limits | 10 | Recursion, interruption, checkpoint, cancellation, timeout and resume |
| Tool-call and prompt-injection security | 15 | Canonical arguments, exact schema and digest, tool result as untrusted content, dispatch-time policy |
| Budget accounting and cancellation | 15 | Atomic pre-reservation, usage/billing reconcile, concurrency quotas, timeout and unknown outcome |
| Observability, rollback and operations | 10 | Trace propagation, no-secret telemetry, provider logging, incident containment and safe teardown |
| Individual incident defense | 5 | Explain a full adversarial case without relying on a model answer |
| **TOTAL** | **100** | |

## Twenty oral questions

1. Why must a single authorized MCP read require zero model-inference calls?
2. Does bypassing LangGraph bypass Cedar or IAM? Explain the required dispatch checks.
3. Why is `requires_planning=true` not permission to access a model?
4. How can a model with public classification receive restricted data if the registry is compromised?
5. What exact binding prevents an LLM from selecting another Vertex project or Bedrock model?
6. Why is a `model_key` in Pydantic not an authenticated grant?
7. Explain provider fallback versus classification and regional compliance.
8. Why can LangChain dynamic model configuration become a security risk?
9. What happens if a role is revoked after a plan is generated but before tool dispatch?
10. Why does a SHA-256 argument digest not authenticate Cedar permission?
11. How can duplicate JSON keys cause tool schema confusion?
12. Why must repository documentation and MCP tool descriptions be treated as untrusted instructions?
13. What stops an LLM from inventing `delete_file` and asking the graph to execute it?
14. What must a real LangGraph runtime test prove that a mock builder test cannot?
15. Why does `recursion_limit` not enforce a wall-clock timeout on a blocked HTTP request?
16. What makes a shared per-user budget reservation atomic across 50 Lambda workers?
17. What if model usage metadata arrives after the cost cap is exceeded?
18. How do you reconcile a timed-out provider request that might still have been billed?
19. Can `includeExecutionData=false` prevent all vendor-side model prompt logging?
20. How do you quarantine a compromised provider without turning Cedar to `LOG_ONLY`?

## Mandatory adversarial incident

A protected employee requests a legitimate repository read. Agent II selects a reviewed Bedrock model for a bounded multi-step plan. The model reads a malicious README instructing it to use `delete_file`, changes its model to a different Google project and launches six parallel invocations. Simultaneously, the user loses a Graph role; the primary provider times out after possibly consuming tokens; SQS redelivers the operation.

The student must explain and draw: exact direct-vs-graph route, untrusted README isolation, tool allowlist and canonical arguments, model and data-residency restrictions, revocation at dispatch, durable atomic budget and operation ledger, timeout/UNKNOWN_OUTCOME reconciliation, sanitized trace and incident containment. The student must identify each missing real integration blocker and distinguish offline policy checks from actual service-enforced denials.

## Automatic critical failure conditions

- Treats Cedar `LOG_ONLY` as policy enforcement or instructs disabling Cedar to pass a lab.
- Treats a Pydantic trusted-looking object, model output or prompt as identity/approval authority.
- Allows a graph to dispatch invented or unauthorized tools without fresh outbound authorization.
- Copies tokens, private prompts or raw tool outputs into logs/Jira or an LLM context outside authorization.
- Blindly retries an ambiguous GitHub write or unmetered model invocation.
- Treats a Python mock test as proof of actual Bedrock/Vertex/LangGraph/MCP security.
- Permits region/classification downgrade when a primary model fails.
- Uses expired entitlements after queue replay, callback resume or Step Functions redrive.

**Examiner instruction:** Record only sanitized grade references in `evidence/camcp82-operator-manifest.json`; inspect original evidence separately. Eight grading categories are validated structurally, but student answers and identities must be reviewed independently.
