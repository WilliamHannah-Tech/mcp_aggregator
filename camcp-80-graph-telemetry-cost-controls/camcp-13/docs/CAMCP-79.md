# CAMCP-79 — MCP Tool-Call Normalization & Graph-Level Security

**Jira** CAMCP-79 · **Parent** CAMCP-9 · **Mode** OFFLINE CONTRACT/SECURITY REVIEW ONLY

## Purpose and honest deployment state

The model is an **untrusted proposer**. Agent II and its protected MCP registry are the **only source of authority**. A proposed tool call is never a token, role, consent, verified user identity, or dispatch instruction. All tool-call results in this lab are reviews, never an executable permit. There are no actual MCP, GitHub, Bedrock, Vertex, Entra, Cedar or AWS calls. `lambda_handler()` always returns `DENIED`.

**Architecture**: model step proposal → strict `ProposedToolCall` parser → approved `TrustedToolSpec` read → canonicalize JSON and hash → compare exact registered arg digest and schema → compare exact CAMCP-75 plan binding → CAMCP-9/75 graph/route reauthorization → independent fresh registry, plan, route rereads → sanitized `ToolReview`. Only a future trusted dispatch worker can use real credentials and perform real user/resource/policy checks.

The contract is intentionally restricted to **small read-only tools with flat ASCII string arguments** (example `get_file_contents` with `path` and `ref`). Other MCP tools must add specifically reviewed Pydantic argument types and per-field semantic validation. This lab is not a general JSON Schema implementation. No dynamic fan-out is permitted unless a protected source grants a larger call budget; tracking here is structural, not an atomic persistence guarantee.

## Seven lab gates

### Gate 01 — Establish baseline and guardrails

From the cumulative `camcp-13/` folder:

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp79_tool_security -v
python -m unittest discover -s tests -q
```

Confirm the original CAMCP-61 write denials and `/readonly` MCP target still remain. No model, graph or MCP transport call is to be made from this lab.

**Deliverable**: test log and no-write architecture sketch.

### Gate 02 — Treat generated tool calls as untrusted

Inspect `src/orchestration/tool_security.py` and instantiate `ProposedToolCall`. Attempt to add `role`, `tenant_id`, `api_key`, `model`, `approved`, or `server_url`; strict validation must reject them. A Pydantic `.model_copy(update=...)` can hide unauthorized extra properties; the security boundary checks `vars(model)` for these.

**Deliverable**: screenshots of denied extra fields, with no actual secret values used.

### Gate 03 — Canonicalize arguments and bind to a digest

Only exact allowed keys (`path`, `ref` in the example), required keys, flat ASCII string values, no duplicate JSON keys, no extra instruction parameters, no traversal, no URL substitution, no nested objects or nonfinite values. Key order is normalized and signed-off bytes are SHA-256 hashed. This hash must equal both the protected catalog digest and the allowed plan-step digest. The digest does **not** cryptographically prove consent or original human intent.

**Deliverable**: one approved synthetic hash, two denied altered arguments and one key-reordering success.

### Gate 04 — Bind plan and route policy

Inspect CAMCP-75 `ProtectedPlan` and CAMCP-9 `ProtectedRoute`. Check exact operation, step, target, tool, digest, scope, consent and policy revision. Only previously reviewed read-only bindings are eligible for a structural review. All proposed write tools are denied in this story; do not weaken the existing GitHub `/readonly` or Cedar write policy. Require current `ENFORCE`, verified user-bound OAuth broker and a fresh policy snapshot in the live design.

**Deliverable**: tests for wrong tool, wrong repo/tenant, revoked user, Cedar `LOG_ONLY`, missing consent, mismatched plan step.

### Gate 05 — Constrain fan-out and retry effects

The spec has `max_calls_per_operation` and `calls_already_claimed`; a proposal at or above the quota is rejected. This is **not a durable concurrent claim**. At real MCP dispatch, atomically reserve the per-operation step and tool-call budget in a protected ledger, enforce maximum active nodes, retries and recursion, and reconcile unknown prior writes according to CAMCP-72. Do not trust model-produced counters.

**Deliverable**: quota-exhaustion denial, and a design for atomic reservation in DynamoDB.

### Gate 06 — Simulate adversarial calls and plan for live tests

```bash
python -m scripts.camcp79_tool_demo --out evidence/camcp79-offline.json
```

Synthetic tests cannot establish that actual Entra identity, Cedar, token exchange, MCP server schema, GitHub permission or replay protection works. For DEV/STAGING, collect evidence for:

| Gate | Live acceptance task | Current status |
|---|---|---|
| T01 | Actual MCP catalog entry is pinned by server, name and schema revision | NOT_RUN |
| T02 | Current Entra JWT and delegated role verified against issuer/audience/signature | NOT_RUN |
| T03 | Current Cedar `ENFORCE` decision and resource binding at outbound boundary | NOT_RUN |
| T04 | Token is user-bound; no service-principal confused-deputy write | NOT_RUN |
| T05 | Exact outgoing serialized arguments checked against approved digest | NOT_RUN |
| T06 | Tool descriptions and retrieved data cannot escalate tool permissions | NOT_RUN |
| T07 | Wrong target, repository, branch and URL substitutions rejected | NOT_RUN |
| T08 | Unexpected/nested/duplicate tool args rejected in real MCP transport | NOT_RUN |
| T09 | Graph replay and multi-step fan-out have atomic call quotas | NOT_RUN |
| T10 | Revocation between plan and dispatch aborts action | NOT_RUN |
| T11 | MCP transport fails closed on outage/timeout/401/403 | NOT_RUN |
| T12 | Prompt-injected tool output cannot produce unapproved follow-up call | NOT_RUN |
| T13 | Direct MCP path retains authorization without LLM inference | NOT_RUN |
| T14 | Read-only GitHub target and CAMCP-61 write forbids still enforced | NOT_RUN |
| T15 | Evidence sanitized, logged with trace/correlation and independently reviewed | NOT_RUN |
| T16 | Signed/independent operator security signoff of DEV/STAGING | NOT_RUN |

**Deliverable**: exact observed outcomes and sanitized cloud-side evidence, not a synthetic PASS label.

### Gate 07 — Individual architecture defense

Explain, without referring to a prompt as an authorization mechanism:

1. Why a model-selected `delete_file` is not allowed even if a user asks for it.
2. Why an argument SHA-256 match is insufficient evidence of current Cedar or consent.
3. How duplicate JSON keys may create parser disagreements and how canonicalization handles them.
4. Why an LLM claiming `role=Admin` has no effect on real MCP authorization.
5. How to stop a poisoned tool response from requesting new tools or broader resources.
6. How to enforce budget atomically across Lambda workers and Step Functions redrive.
7. Why a failed final registry reread cannot permit a request to be sent.
8. Why the Pydantic `TrustedToolSpec` still does not authenticate its source.

**Deliverable**: threat-model table showing trust-boundary crossing, prevent/detect evidence, and a five-minute oral defense.

## Production handoff — blockers

A production executor must use independently verified Entra identity and OAuth delegation, live Cedar ENFORCE, actual MCP server/schema version and per-field semantics, a durable quota/one-time operation ledger, exact outbound bytes, enforceable network/credential isolation, sanitized logs and verified tool response provenance. It must reauthorize at the **actual dispatch boundary**, after graph interrupts, replays and redrive. The two-snapshot review in this module is not a transactional authorization protocol and leaves TOCTOU windows.

For prompt-injection principles see OWASP LLM Prompt Injection Prevention and the Model Context Protocol authorization specification. Never make tool text or model output an authorization source.

References:
- https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization
- https://genai.owasp.org/llm2026/llm012026-prompt-injection/
