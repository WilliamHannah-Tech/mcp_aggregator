# CAMCP-7 — Cedar Authorization and Repository Access

**Stage 7 of 12 · Source-level foundation · Live enforcement NOT verified**

## Learning outcome

Defend default-deny authorization for exact tools and exact repository resources, showing why Reader, Developer and Admin have different capabilities, why a privileged operation needs **independent human approval**, and why a policy service outage must stop execution rather than fall back to implicit permit.

## Architecture and prerequisites

- **CAMCP-24/25/30:** verified Entra JWT issuer/audience/azp, current app roles and emergency revocation. Do not take roles from a tool request or model conversation.
- **CAMCP-39/40:** obligation enforcement and execution/queue boundary; every queued or retried operation must reauthorize.
- **CAMCP-41:** previously implemented demo Cedar allowlist, *not* a complete GitHub repository ACL.
- **CAMCP-43/44:** strongly consistent IAM-isolated registry records and conditional revisioned administration.
- **CAMCP-45/47/48:** per-user credential association, exact downstream target and no delegated-to-service fallback.
- **CAMCP-51–56:** official GitHub read-only target, reviewed tool catalog, approved owner/repo/path/ref and user-specific consent.
- **CAMCP-57/58:** security evidence structures, still not run live.

AWS documentation distinguishes **policy engine `LOG_ONLY`** (does NOT enforce any deny, even for ACTIVE policies) from **`ENFORCE`** (can enforce active Cedar policies). Also note individual policies can be LOG_ONLY under an enforcing engine. Verify both layers. Documentation: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-test-a-policy.html

## Proposed role matrix

| Entra verified role | Read file on approved repo/path/ref | Create branch | Push files | Delete file | Global repository search |
|---|---|---|---|---|---|
| Reader | Scope permitting | Deny | Deny | Deny | Deny |
| Developer | Scope permitting | Approval required | Approval required | Deny | Deny |
| Admin | Scope permitting | Approval required | Approval required | Approval required | Deny |

**Important:** The existing GitHub Remote MCP integration points to `/mcp/readonly`; the privileged operations above are **future authorization contracts**, not executable tools against that target. A dedicated write-capable target and reviewed GitHub permissions would be needed, with independent approved change control and fresh authorization. Do not enable GitHub writes in CAMCP-7 foundation.

## Seven student gates

### Gate 01 — Protected caller and resource boundaries

Read `src/agent_ii/cedar_rbac.py`. Explain why `ToolIntent` accepts no tenant, actor, role, bearer token, provider ARN, approval assertion, or authorization verdict. Explain why typed source records aren't authenticated automatically.

### Gate 02 — Role-level least privilege

Run `python -m unittest tests.test_camcp7_cedar_rbac -v`. Prove Reader cannot push, Developer cannot delete, and Admin cannot delete without a separate approval record. A user with several verified roles must also satisfy the same resource constraints.

### Gate 03 — Repository argument intersection

Try unapproved owner/repo, file path, ref, target ID and tool. Check that the decision does not depend only on the tool name. `search_repositories` remains denied because it is not constrained to an exact repo in this first lab.

### Gate 04 — Privileged approval model

Review the metadata `ApprovalRecord` binding actor, tenant, action, target/repo/path/ref digest, argument digest, operation reference and expiry. Show that missing/expired/consumed approval is denied. This is **not** a live use-once approval ledger; CAMCP-62 must atomically consume approvals and protect against replay. A SHA-256 digest is not a signature.

### Gate 05 — Policy engine fail-closed mode

Run `python -m scripts.camcp7_cedar_demo --out evidence/camcp7-offline.json`. Confirm LOG_ONLY, missing engine, out-of-service engine and revoked caller result in deny. This offline reference simulates a mode check; actual AWS Gateway attachment mode and Cedar results are **NOT tested**. Deployment requires a validated Cedar policy set and explicit `ENFORCE` with guarded rollback.

### Gate 06 — Live acceptance and negative tests (NOT RUN)

Before claiming completion, deploy the actual policy engine, validate Cedar against AgentCore's schema, and independently capture sanitized evidence of: Reader read permitted; Reader write denied; Developer unauthorized repo denied; Developer write without approval denied; reviewed approval usable once; Admin not exempt from approval; revoked approval denied; extra synchronized tool denied; policy-service outage denied; engine-level LOG_ONLY does not protect traffic and must not be used in production; direct target invocation IAM denied; queue retry after revocation denied; GitHub independent repo permission still enforced. Never place actual JWTs, OAuth codes, user email or GitHub tokens in evidence.

### Gate 07 — Individual defense and operations handoff

Explain principal/action/resource/context in Cedar, why `forbid` wins, how to use change tickets and policy versions, why approval must be atomic, and how to roll back safely to a **deny-all**, not unprotected `LOG_ONLY` mode. Compare platform cost for policy evaluation, CloudWatch logs, Graph entitlement freshness and DynamoDB reads. Security owner must verify and sign actual live evidence.

## Running the foundation

```bash
python -m unittest tests.test_camcp7_cedar_rbac -v
python -m unittest discover -s tests -q
python -m scripts.camcp7_cedar_demo --out evidence/camcp7-offline.json
```

## Explicit limitations

`evaluate_policy()` returns `OFFLINE_REVIEW_ONLY`, **never execution authorization**. It has no Cedar runtime parser, IAM principal authentication, OAuth broker access, AWS network calls, atomic approval transaction, or GitHub write tools. Its `policy_engine_mode()` method is an input from a synthetic/protected interface; in production it must be verified against the actual Gateway configuration. No runtime adapter is shipped for the new source. CAMCP-59–66 must progressively implement and live-test the actual permission boundaries. The local test matrix is not proof of real-world policy enforcement or approval security.
