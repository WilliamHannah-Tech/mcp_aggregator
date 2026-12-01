# CAMCP-76 — Agent II route policy and data-classification model registry

**Jira:** CAMCP-76 (CAMCP-9)  
**Status:** Offline source and contract tests only; **NO live model invoke**  
**Target:** AWS Bedrock, Google Vertex AI, and optionally a reviewed local provider  
**Required standard:** no arbitrary caller-chosen model, provider, API key, URL, environment, or role.

## Learning outcomes

Students can explain why Agent II must decide whether a model is needed, choose an exact model, control regional data residency, and bound token/time/cost budgets before connecting LangChain. A model registry must not become a policy bypass simply because the language model proposes a different endpoint.

## Architecture and security boundaries

- **Caller envelope:** `ModelIntent` contains only operation ref, requested exact tool, canonical tool-argument digest, and a non-authoritative planning hint. It contains no bearer credentials, user identity, prompt, API key, or model name.
- **Existing route:** CAMCP-9 `select_route` rechecks verified user, current authorization, Cedar `ENFORCE`, exact tool catalog, repository scope, user-bound OAuth, environment and classification. Direct MCP has **zero** model registry reads.
- **Protected model policy:** `TrustedModelPolicy` comes from a separately secured IAM/Entra-backed source; it must be bound to exactly the same tenant and user as Agent II's protected route.
- **Reviewed registry:** `ModelRegistry` pins provider, exact model ID, approved endpoint ID, Region, allowed environments, sensitivity ceiling, per-request maximum input/output tokens, timeout and cost. Not just a model alias.
- **Preflight decision:** `review_model_route()` returns a metadata-only `ModelBindingReview`. It never creates a client or grants execution.
- **Runtime boundary still absent:** actual LangChain initialization, network egress policy, signed identity, verified KMS/secret bindings, model-invocation authorization, live budget accounting and inference remain for CAMCP-77/78/80/81.

The current `RegisteredModel` and `TrustedModelPolicy` are *typed contracts*, NOT proof that AWS or Google has granted the stated permissions. In particular `logging_safe=True` does not disable vendor logging; verify actual account/project configuration and retention controls.

## Gate 01 — Review current Agent II route and trust source

1. Review `src/orchestration/route_foundation.py` and `graph_contract.py` from CAMCP-75.
2. Explain why `requires_planning` is a hint, not an approval.
3. Verify that direct-MCP routing returns zero LLM calls, model selection, tokens, and graph steps.
4. Ensure the trusted source never derives `tenant_id`, `subject_id`, classification, environment or role from an event or model output.

**Evidence:** a sanitized route decision, never a JWT or prompt.

## Gate 02 — Build the reviewed registry

Open `src/orchestration/model_registry.py`. For each model confirm:

- Immutable registry revision and owner/tenant.
- Explicit provider and pinned exact model ID; avoid floating aliases.
- Explicit approved account/project and endpoint mapping at the production adapter.
- One or more approved environments; maximum sensitivity; approved deployment Region.
- Maximum input and output token budgets, operation timeout and cost ceiling.
- `enabled`, `reviewed`, `logging_safe` and `allows_fallback` all have documented, independently enforceable runtime meanings.
- No user-configurable model IDs, API keys, endpoints or base URLs.

**Important:** an example model ID in test fixtures is synthetic; consult provider-specific listings for current real model access and regional availability. LangChain's `init_chat_model(configurable_fields="any")` is not appropriate for untrusted configurable values.

## Gate 03 — Data classification, region, environment

Demonstrate that a PUBLIC-capable model cannot receive INTERNAL data; that a model approved for DEV cannot be selected in PROD; and that a US-East constrained operation cannot be rerouted to a US-West endpoint. Label fallback transitions as a potential *data-governance event*, not simply an availability optimization.

## Gate 04 — Budget and deterministic fallback

1. Bind maximum input tokens, output tokens, wall-clock milliseconds and micro-USD to the trusted policy.
2. A fallback is allowed only if the primary model explicitly permits fallback and the alternate is independently enabled/reviewed, in the same approved residency region, with a sufficient sensitivity ceiling and budgets.
3. Provider outage must NOT silently choose an unapproved model or degrade to a lower security classification.
4. Circuit breakers, actual usage measurement, per-tenant quotas and cancellation are production responsibilities for CAMCP-80.
5. Never send raw prompt or response bodies to general CloudWatch application logs. AWS Bedrock model invocation logging, if explicitly enabled at account/Region level, can capture full input and output; check retention and KMS permissions.

## Gate 05 — Local adversarial regression

From the repository root (`camcp-13`):

```bash
export PYTHONPATH=src:.
python -m unittest tests.test_camcp76_model_registry -v
python -m unittest discover -s tests -q
python -m scripts.camcp76_model_demo --out evidence/camcp76-offline.json
```

Verify denied conditions include: cross-tenant, cross-user, stale entitlement, Cedar `LOG_ONLY`, environment/classification mismatch, foreign region, unreviewed/disabled model, registry drift, fallback downgrade, over-budget request, model/endpoint injection and provider outage. The direct path must not access the registry.

## Gate 06 — DEV/STAGING live acceptance (NOT RUN)

Do **not** enable the live provider path until CAMCP-63/65 Cedar enforcement and current identity/GitHub repo permission checks have independent signed evidence. Tests must use pre-approved synthetic, non-sensitive data.

| Gate | Real-world evidence required | Status |
|---|---|---|
| M01 | Entra principal cryptographically validated from trusted issuer/audience | NOT_RUN |
| M02 | Direct MCP call bypasses all model-client construction | NOT_RUN |
| M03 | Current Cedar `ENFORCE` and repo/tool authorization at dispatch | NOT_RUN |
| M04 | Bedrock precise model/Region/IAM allowlist enforced | NOT_RUN |
| M05 | Vertex model/project/Region/service account allowlist enforced | NOT_RUN |
| M06 | Unapproved model ID rejected | NOT_RUN |
| M07 | Arbitrary caller `base_url`/API key/model denied | NOT_RUN |
| M08 | INTERNAL/CONFIDENTIAL/RESTRICTED classification denial canaries | NOT_RUN |
| M09 | Region/data residency mismatch denied | NOT_RUN |
| M10 | Cross-environment PROD policy denied in DEV (and reverse) | NOT_RUN |
| M11 | Actual token and spend budget hard-stops and attribution | NOT_RUN |
| M12 | Timeout and cancellation cannot allow additional model calls | NOT_RUN |
| M13 | Provider outage denies or takes only reviewed fallback | NOT_RUN |
| M14 | Model/registry-policy revision change stops queued call | NOT_RUN |
| M15 | CloudWatch/Bedrock/Vertex logs and prompt retention independently checked | NOT_RUN |
| M16 | IAM/egress bypass denied, independent reviewer signs original evidence | NOT_RUN |

Retain only sanitized evidence references and measured timing; do not store access tokens, prompt bodies, task tokens, user identifiers, or provider credentials in student reports.

## Gate 07 — Individual architecture defense

1. Explain why direct tool calls must bypass inference but still pass Cedar.
2. Show why `ModelIntent` cannot include `model_id`, `role`, `provider`, or `base_url`.
3. Explain why Pydantic `TrustedModelPolicy` is not authenticated authorization evidence.
4. Can a Bedrock model failure trigger an unreviewed Vertex fallback? **No.**
5. Why are the region and classification ceilings checked separately for each fallback?
6. Describe a TOCTOU race between a metadata-only review and live model invocation.
7. Explain why cost caps in preflight are not equivalent to a provider-enforced budget.
8. Describe how a newly revoked role must interrupt an already queued graph step.

## Operator checklist and signoff

**Live blockers:** current IAM/Graph/JWT source; real pinned model availability; data-residency/retention approval; hard egress restrictions; LangChain adapter with immutable model/provider config; real usage/cost enforcement; graph execution reauthorization; original live evidence and independent review.

**Outcome for this story:** source-level deterministic model governance contracts and tests only. NO AWS/GCP resource modified, no LLM called, no MCP tool dispatched, and no production certification.

References:
- https://reference.langchain.com/python/langchain/chat_models/base/init_chat_model
- https://docs.aws.amazon.com/bedrock/latest/userguide/model-invocation-logging.html
