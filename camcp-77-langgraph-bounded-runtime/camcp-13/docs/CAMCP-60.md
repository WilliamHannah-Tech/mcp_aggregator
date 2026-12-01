# CAMCP-60 — Trusted Repository and Resource Policy Context

> **Status: locally tested source contract; no live Cedar enforcement or GitHub operations.** This lab deliberately returns `OFFLINE_REVIEW_ONLY` instead of `ALLOW` or execution permission.

## Objective
A valid `Reader`, `Developer` or `Admin` role from CAMCP-59 must **never** imply access to an arbitrary GitHub repository, branch or file. Bind the signed/current Entra identity, approved target, exact tool arguments, tenant-specific resource grant, sensitivity and catalog/policy revisions through separate protected sources. A policy-service outage or mismatched source must deny.

AWS AgentCore's Cedar request uses `AgentCore::OAuthUser` as principal, a target-qualified `AgentCore::Action`, and the **Gateway** ARN as the Cedar resource. The exact GitHub `owner`, `repo`, `path`, `ref` and other tool arguments are carried in `context.input`; they are not Cedar's top-level `resource`. Therefore, the protected interceptor/execution adapter must bind actual parsed tool arguments to approved resource metadata, and the real Cedar policy must check trusted context fields. See https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authorization-flow.html .

## Seven student gates

### Gate 01 — Map the trust boundary
Read `src/agent_ii/cedar_resource_context.py` and CAMCP-59's `cedar_role_contract.py`. `ResourceIntent` contains only target, action, operation reference, owner/repo/path/ref. It rejects `tenant_id`, `role`, `approval`, tokens and other injected fields. Explain why user-supplied repository arguments **are not authorization evidence**.

### Gate 02 — Normalize exact GitHub tool arguments
Review `canonical_arguments` and `canonical_sha256`. An independently authenticated adapter must extract the **real outgoing tool payload**, reject unapproved keys, and compute its canonical digest. `VerifiedArguments` is a typed test interface only—not actual verification. Compare target/action/operation/repo/path/ref with the user request. Deny ambiguity, `..`, encoded path traversal, unexpected refs and any extra arguments not covered by the hash.

### Gate 03 — Retrieve approved resource scope
Review `ResourceGrant`: exact tenant, subject, MCP target, owner/repo, allowed paths/refs/actions, sensitivity ceiling, active/expiration, policy revision, catalog revision. This must be loaded via IAM-scoped strongly consistent storage, never from the LLM prompt or GitHub tool output. Explain how sensitivity policy can forbid an `Admin` accessing a `RESTRICTED` repository even when their role permits the tool.

### Gate 04 — Apply CAMCP-59 role eligibility
`review_resource_context` calls CAMCP-59's `review_role_action` with the exact argument digest, current roles and `ENFORCE`/healthy-policy prerequisite, then intersects that eligibility with the current resource grant. A write-eligible Developer/Admin returns `requires_human_approval=true` but **must not execute** until CAMCP-62's atomic human approval consumption is in place.

### Gate 05 — Execute adversarial tests
```bash
python -m unittest tests.test_camcp60_resource_context -v
python -m unittest discover -s tests -q
python -m scripts.camcp60_resource_demo --out evidence/camcp60-offline.json
```
Check wrong repository, owner, file, Git ref, cross-tenant grant, stale catalog revision, sensitivity escalation, fraudulent `model_copy` fields, lost policy service, role revoke on retry and no private context in the review output. A passing offline test cannot prove an AWS IAM rule.

### Gate 06 — Plan live integration and failure evidence (NOT_RUN)
In an approved development account, verify actual signed Entra JWT + Graph current roles, IAM-isolated registry/resource read, current tool inventory and canonical real tool arguments. Validate Cedar syntax against the **live AWS AgentCore policy schema**, use policy engine `ENFORCE`, check actual repo/path/ref in `context.input`, separately require current delegated GitHub consent, and confirm direct target/queue worker paths cannot bypass it. Test resource policy outage, revocation between preview and dispatch, DNS/redirect restriction, and tool schema drift with sanitized evidence. No such tests were performed by this source package.

### Gate 07 — Student defense
Explain (1) Cedar's Gateway resource versus GitHub's repository in tool arguments, (2) why a hashed request preview is not an authorization token, (3) why an Admin requires resource and privileged approval, (4) why a role/tool grant cannot override sensitive data restrictions, (5) why `LOG_ONLY` is insecure as an enforcement guarantee, and (6) what happens if a queued job is replayed after revocation.

## Operator invariants and limitations
- Authorization is an **intersection**, never a union: current verified role AND current repository grant AND exact tool argument binding AND live Cedar permit AND current user-specific GitHub permission AND (for writes) a consumed approval.
- Deny unknown tool, wrong tenant, repo, path, ref, catalog revision, pending target sync, expired grant, sensitivity escalation, policy outage, or client-supplied role.
- No grant comes from `model_copy` or a Pydantic model instance alone. Separate protected adapters and IAM restrictions must authenticate every source.
- The `VerifiedArguments` test structure is not evidence of a verified MCP payload. Bind real dispatch bytes to approved arguments and prevent TOCTOU at the executor; reauthorize async retries.
- Local normalized hashes and policy decision values **never** authorize actual writes, read private repositories, validate Cedar syntax, perform OAuth token exchange, or retrieve AWS resources.
- Existing GitHub `/mcp/readonly` remains read-only. CAMCP-61 will implement and validate the Cedar source; CAMCP-62 will enforce single-use privileged approvals; CAMCP-63 will deploy controlled `ENFORCE` mode.

## References
- AWS AgentCore authorization request: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-authorization-flow.html
- Cedar context best practice: https://docs.cedarpolicy.com/bestpractices/bp-using-the-context.html
- AWS AgentCore policies: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-core-concepts.html
