# CAMCP-59 — Exact Cedar RBAC and Default-Deny Contracts

> **State: offline source contract, not live Cedar enforcement.** Requires CAMCP-59 review, and CAMCP-60 through CAMCP-66 to deploy and validate protected resource contexts, Cedar policies, approval consumption, and actual gateway decisions.

## Learning outcomes
- Treat signed Entra JWT app-role IDs as evidence only after trusted signature, issuer, audience, application ID and **current** entitlement/revocation verification.
- Map three reviewed app-role GUIDs to `Reader`, `Developer`, and `Admin`; never derive a role from a request, LLM response, prompt, tool parameter or arbitrary OAuth claim.
- Qualify GitHub MCP actions exactly as `GitHubRemote___get_file_contents`, `GitHubRemote___create_branch`, `GitHubRemote___push_files`, and `GitHubRemote___delete_file`; never wildcard the target or tool.
- Use default-deny for unknown roles, unregistered targets, unhealthy engines, `LOG_ONLY`, current-revoked users, malformed claims or new tool names.
- Separate **role eligibility** from actual **resource approval**, actual **Cedar permit**, GitHub permission, **human approval** and protected **execution**.

## The seven student gates

### Gate 01 — Read and explain the trust boundary
Review `src/agent_ii/cedar_role_contract.py` and `cedar_rbac.py`. The Python `VerifiedRoleClaims` type does **not** verify Microsoft signatures. Only a backend protected JWT + Graph adapter can populate its fields. Never use client-provided `roles` or `tenant_id`.

### Gate 02 — Demonstrate role mappings
Provide three distinct Entra app-role GUIDs approved by the identity administrator. The demo uses synthetic GUIDs. `Reader` is limited to `get_file_contents`; `Developer` may also be eligible for branch creation/push; `Admin` may be eligible for delete. A current and approved repository grant is mandatory later. Unknown role IDs are **denied** rather than ignored.

### Gate 03 — Exact action qualification
The action format is `<TargetName>___<ToolName>`; review `GitHubRemote___get_file_contents` and ensure an unknown tool fails. The qualified target name is controlled by the approved catalog—not a client-supplied arbitrary gateway target. The provider's actual MCP tool names and schema must be captured through trusted live discovery, not inferred from these fixtures.

### Gate 04 — Default-deny negative testing
Run `python -m unittest tests.test_camcp59_roles -v`. Verify unknown roles, missing signature/issuer/audience evidence, stale/revoked roles, invalid gateway mode, policy outage, catalog tampering, forged `model_copy` fields and wrong target all deny. A `Reader` can never obtain a write-eligible preflight.

### Gate 05 — Demonstrate non-executable previews
Run `python -m scripts.camcp59_role_demo --out evidence/camcp59-offline.json`. Inspect the JSON and verify that `production_certified=false`, `execution_authorized=false`, and no real GitHub or Entra token appears. A Developer or Admin may show **eligible for later approval**, but must not perform writes. The existing GitHub target is `/mcp/readonly` and does not permit writes.

### Gate 06 — Live prerequisites, intentionally NOT_RUN
Confirm exact JWT issuer, audience and signing keys; current Graph roles and DynamoDB emergency revocation; read-only runtime IAM and protected configuration, current tool catalog; Cedar policy schema validation in AWS, policy engine `ENFORCE`, integration with trusted repository arguments in CAMCP-60 and consumed approval in CAMCP-62; direct target and worker bypass denial. Log with sanitized timed evidence and independent reviewer. Do not deploy a write-enabled target from this lab.

### Gate 07 — Architecture defense
Explain why `Admin` doesn't authorize a write without separate resource and operation approval; why Cedar `LOG_ONLY` does not enforce; why a `model_copy` object is not an authenticated security record; why a new GitHub tool must be explicitly reviewed; why a Python preflight's eligibility is not a permit to execute.

## Role eligibility matrix

| Action | Reader | Developer | Admin |
| --- | --- | --- | --- |
| `get_file_contents` | eligible | eligible | eligible |
| `create_branch` | deny | approval required | approval required |
| `push_files` | deny | approval required | approval required |
| `delete_file` | deny | deny | approval required |
| `search_repositories` | deny | deny | deny |

**No row authorizes execution.** Resource grants, Cedar schema validation, Azure/Entra authorization, OAuth vault consent, Gateway tool-bound checks and GitHub permissions are independently required.

## Official references
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-scope.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-schema-constraints.html
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-test-a-policy.html

## Next: CAMCP-60
Implement source-authenticated repository/resource context and bind tenant, owner/repo/path/ref and tool arguments immediately before execution. CAMCP-61 then generates and validates actual Cedar policies.
