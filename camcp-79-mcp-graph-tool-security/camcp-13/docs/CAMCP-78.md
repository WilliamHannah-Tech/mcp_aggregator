# CAMCP-78 — LangChain pinned multi-provider adapters

**Jira:** https://theowaf.atlassian.net/browse/CAMCP-78  
**Status:** source-level OFFLINE review ONLY. Never a production permission.  
**Primary goal:** fix the exact model and provider at the Agent II security boundary; never allow prompt-controlled model names, endpoint URLs, credentials or fallbacks.

## Architecture

```
Pydantic caller operation ref -> CAMCP-75 routing -> CAMCP-76 policy/registry
    -> CAMCP-78 immutable provider recipe (no SDK or network access)
    -> future privileged runtime: current identity/Cedar/IAM/region/key re-check
    -> one credential-isolated LangChain provider adapter -> bounded response
    -> CAMCP-79 tool-call authorization / CAMCP-80 cost telemetry
```

**Why recipes, not automatic live clients?** The class `ProviderSelection` cannot contain a role, API key, model or endpoint. `review_provider()` consults the current policy and registry, rechecks for drift and gives a sanitized immutable recipe. It never imports or initializes LangChain. Actual models, token leasing, region enforcement and provider networking are explicitly blocked until the privileged runtime implements real checks. Boolean policy fixtures and model hashes are not signatures, IAM evidence or permission.

## Provider integration matrix

| Registry provider | Reviewed candidate package/class | Credential boundary | Production action |
|---|---|---|---|
| `bedrock` | `langchain_aws.ChatBedrockConverse` | Server-owned AWS identity, scoped `bedrock:Converse` / model ARN, enforced Region, CloudTrail/logging | Pin integration and model ID and verify Bedrock model access in target Region |
| `google_vertexai` | `langchain_google_genai.ChatGoogleGenerativeAI` | Workload Identity Federation / attached server service identity, Vertex mode enabled, fixed project/location | Pin consolidated Google GenAI SDK and validate Vertex routing; `ChatVertexAI` is deprecated |
| `local` | `langchain_ollama.ChatOllama` | Server allowlisted endpoint alias and egress, never arbitrary user `base_url` | Keep behind managed network boundary and verify data residency |

**Important:** the mapping is *class selection metadata*, not validated constructor invocation. Google SDK versions and constructors change; do not assume that `google_vertexai` as our internal registry label is a direct SDK `model_provider` identifier. Never simply feed user text to `init_chat_model(configurable_fields='any')`; it can expose `api_key` and `base_url` as runtime-configurable settings. Do not infer model provider from model ID; use an approved explicit mapping.

## Gate 01 — Inspect inherited security contract

Read `src/orchestration/route_foundation.py`, `graph_contract.py`, `model_registry.py`. Inspect why direct MCP bypass requires zero model calls and does **not** skip current Cedar ENFORCE. List distinct trust boundaries: employee, Agent II policy, model registry, provider IAM, MCP gateway and GitHub OAuth.

## Gate 02 — Choose a provider from protected policy

Read `src/orchestration/provider_adapters.py`. `ProviderSelection` contains only operation/tool/digest/planning hint. `review_provider()` validates the CAMCP-76 route and then returns the exact registered provider/key/model/region/endpoint with server-side credentials only. Verify direct path never reads the model source.

## Gate 03 — Enforce classification/residency/budget

Attempt to swap to a model with an insufficient classification ceiling, wrong Region, disabled flag, unsafe logging settings, smaller permitted input/output/time/cost ceilings or unauthorized environment. Each must fail closed. A reviewed provider is not automatically a reviewed target model.

## Gate 04 — Failover without downgrade

Set explicit `fallback_order`; verify each fallback satisfies all current policy limits, current protected source, and same data residency. No arbitrary round-robin models and no model fallbacks from prompts. **Do not implement automatic retries after uncertain provider behavior** until CAMCP-80 usage accounting and a per-request attempt budget exist.

## Gate 05 — Credential and endpoint attack simulations

Attempt forged `api_key`, `model_provider`, `base_url`, role and tenant in caller input and via Pydantic `model_copy(update=...)`, including nested registry entries. Deny. Rotate/revoke the protected role or broker mid-review and deny. Verify outputs contain no secret bytes, user IDs or raw tool arguments. Configure provider and service account access using independently verified IAM, not only the contract flags.

## Gate 06 — Offline tests and live acceptance backlog

From root `camcp-13`:

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp78_provider_adapters -v
python -m unittest discover -s tests -q
python -m scripts.camcp78_provider_demo --out evidence/camcp78-offline.json
```

**Live gates, all NOT_RUN:**

- **P01:** Dependency versions pinned and reproducible (LangChain core, AWS, Google, Ollama integrations).
- **P02:** Bedrock model and `region_name` exact; allowed `bedrock:InvokeModel` and/or Converse path proven for only chosen resources.
- **P03:** AWS credential broker and STS role restrictions enforce actual authorized principal.
- **P04:** Bedrock inference input/output and invocation logging disabled or appropriately KMS-encrypted/retained for classification.
- **P05:** Google consolidated GenAI SDK Vertex mode and fixed project/location verified in actual cloud.
- **P06:** GCP workload identity IAM restricts exact model, project, region, network and logging.
- **P07:** Approved local Ollama endpoint fixed by server-side allowlist; SSRF/egress blocked.
- **P08:** Public/Internal/Confidential/Restricted cases tested with actual provider accounts.
- **P09:** Real prompt injection attempts to set provider, model or endpoint denied.
- **P10:** Credential rotation/revocation between selection and invocation fails closed.
- **P11:** Provider outage and rate limit cannot trigger unauthorized cross-region or cross-provider fallback.
- **P12:** Hard timeout and token-output limits observed under real invocation.
- **P13:** Provider error paths redact secrets and raw prompts in audit/logging.
- **P14:** Spend, token and retry accounting checked in real account before automatic failover.
- **P15:** Direct MCP path verified end-to-end zero model client creation and zero inference.
- **P16:** Independent security reviewer signs verifiable deployed evidence and rollback.

Tests may run only in explicitly authorized DEV/STAGING environments and must not weaken CAMCP-61 writes or GitHub `/readonly` to achieve passing results.

## Gate 07 — Architecture defense

Answer individually: Why is a Pydantic `ProviderReview` not permission to call Bedrock? What happens if an admin revokes a role between routing and provider invocation? Why is a registry alias different from a raw URL? Why does `configurable_fields='any'` open an injection path? Why can model availability failover violate data-residency policy? Describe independent cost, timeout and credential checks at the live model boundary. Diagram where prompts, temporary identity and Pydantic schema validation reside.

## Handoff — CAMCP-79 and CAMCP-80

CAMCP-79 must validate untrusted model-produced tool calls and **reauthorize every actual MCP dispatch**. CAMCP-80 must track real model usage, retry counts, token/cost budget, per-provider timeout and safe telemetry. `AdapterRecipe` is metadata only and cannot be passed as a bearer capability. Integrate real clients in a privileged server runtime only after all current Agent II, Entra/Cedar, classification and IAM controls have independent live evidence.

## References

- https://reference.langchain.com/python/langchain/chat_models/base/init_chat_model
- https://reference.langchain.com/python/langchain-aws/chat_models/bedrock_converse/ChatBedrockConverse
- https://reference.langchain.com/python/langchain-google-vertexai
