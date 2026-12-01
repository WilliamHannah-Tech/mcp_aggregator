# CAMCP-56 — GitHub Repository Metadata Read & Least-Privilege Policy

> **Stage:** CAMCP-6 GitHub Remote MCP Integration · Story CAMCP-56  
> **Mode:** OFFLINE_SIMULATED, source foundation only · **Jira:** CAMCP-56 · **Live security acceptance:** NOT_RUN

## Intended learning outcome

A GitHub user can access some repositories independently of an enterprise's permission to expose the same resources to AI agents. Both controls must permit the *exact* read operation. The student must distinguish an approved **argument-level preflight** from a successful authenticated GitHub MCP invocation.

**Trust pipeline:** CAMCP-30 Entra current principal and emergency revoke → CAMCP-43/44 registry → CAMCP-45/55 individual OAuth consent and workload-bound vault association → CAMCP-47 approved GatewayTarget → CAMCP-51/54 current tool catalog → **CAMCP-56 repository/path/ref allowlist** → protected execution broker → GitHub's independently enforced repository permissions. The last two are **not implemented live** in this package.

### Important GitHub OAuth nuance

The official GitHub MCP server offers `get_file_contents` and `search_repositories` in its repository toolset. In this initial lab the operator authorizes **only `get_file_contents`**, with exact `owner`, `repo`, `path`, `ref` values. Broad `search_repositories` is explicitly **denied**: even a query mentioning a permitted repository can return results from others unless response-side access controls exist. The remote `/mcp/readonly` endpoint and MCP `readOnlyHint` *do not* provide repository-specific access control.

GitHub OAuth Apps' `repo` scope grants broad repository privileges, not an intrinsically read-only grant. Private repository reads may need `repo`; **CAMCP-56 does not silently request that scope in production**. In the offline fixture, `repo` is synthetically approved only to exercise intersection logic. A live operator must independently approve the scope and test it against real GitHub permissions, consider a GitHub App with fine-grained permissions where compatible, and prove no write tools are exposed despite an overbroad token.

## Source inventory

- `src/mcp_trust/github_repo_policy.py`: strict Pydantic `RepoReadIntent`, IAM-isolated `RepositoryGrant` metadata contract, `ProtectedRepoSource`, `prepare_repo_read`.
- `tests/test_camcp56_repo_policy.py`: baseline plus negative/adversarial coverage.
- `scripts/camcp56_repo_policy_demo.py`: repeatable synthetic scenarios.
- `evidence/camcp56-offline.json`: generated offline simulation, not real GitHub evidence.

## Seven-gate lab

### Gate 01 — Establish upstream prerequisites

Ensure CAMCP-43–55 source and tests are present, including protected CAMCP-44 reader and CAMCP-55 verified Entra subject + delegated consent. Review the target endpoint `https://api.githubcopilot.com/mcp/readonly`. In production obtain actual reviewed GitHub `tools/list` input schemas, real OAuth user consent, and exact customer GatewayTarget metadata; do not treat synthetic artifacts as signed approvals.

### Gate 02 — Approve repository operations

The administrator must independently approve exact `tenant_id`, `subject_id`, `target_id`, `owner/repo`, allowed paths (empty path means repository root), exact `refs/heads/...` or `refs/tags/...`, tool `get_file_contents`, scope set, trust revision, approved catalog version, and expiry. A model instance or record hash does not authenticate the administrator. Enforce read-only access to this registry via IAM and separate administrative mutation workflow.

### Gate 03 — Validate arguments without trusting the model

`RepoReadIntent` has only: `target_id`, `operation_ref`, `tool`, `owner`, `repo`, `path`, `ref`, `requested_scopes`. Reject `principal_id`, `tenant_id`, OAuth token, arbitrary headers, unknown tools, URL-encoded traversal, GitHub write tools, different repositories and unapproved branches. **`search_repositories` is blocked for this first release**. Exact path equality avoids granting whole subtrees unintentionally. Do not assume this preflight validates GitHub's response body or symlinks; actual tools and content still require downstream validation.

### Gate 04 — Independently recheck consent and policy

The gate invokes CAMCP-55 consent verification and independently obtains the current per-principal repository grant and catalog version; after the policy read, it checks the principal and consent again to catch obvious mid-review revocations. A transient preflight result never becomes a dispatch credential, and actual workers must reauthorize immediately before outbound execution and every SQS retry.

### Gate 05 — Run local tests

From `camcp-13/`:

```bash
python -m unittest tests.test_camcp56_repo_policy -v
python -m unittest discover -s tests -q
python -m scripts.camcp56_repo_policy_demo --out evidence/camcp56-offline.json
```

Expect synthetic approved operation `REVIEW_ONLY` and rejected operations `DENY`. All evidence is tagged `OFFLINE_SIMULATED`.

### Gate 06 — Live security acceptance (required before deployment)

All cases below remain `NOT_RUN` in this source release:

| ID | Live acceptance scenario | Evidence required |
|---|---|---|
| L01 | Approved Entra user can list approved directory in approved GitHub repo | Sanitized Gateway/MCP tool trace + independent GitHub result |
| L02 | Same user may read a GitHub repo but enterprise denies it | Denial at deployed Gateway/worker; **no outbound** call |
| L03 | GitHub itself denies a repo that enterprise permits | GitHub 403/404 with sanitized trace; no fallback |
| L04 | Different Entra user cannot reuse previous user's GitHub OAuth association | Two actual separate users/consents and denial |
| L05 | Attempt file path traversal and alternate branch | Denied before outbound request; no data disclosure |
| L06 | Attempt `search_repositories`, `push_files`, and write endpoints | Denied by deployed Agent II/Cedar/tool firewall |
| L07 | Tamper tool schema or synchronize new tool | Quarantine until reviewed registry revision |
| L08 | Revoke GitHub consent, then retry read | Measured deny latency; no service fallback |
| L09 | Disable/revoke repository grant, replay queued job | Worker checks current grant; no stale bypass |
| L10 | Provider/Graph/DynamoDB outage | Fail closed, sanitized audit |
| L11 | Redirect/DNS, direct target bypass, malformed owner/ref | Egress/IAM denial and independent tester evidence |
| L12 | Positive and negative tests are independently reviewed | Signed evidence reference; **no credentials in logs** |

Do not mark these tests PASS based on the synthetic harness. Runtime must independently validate GitHub authentication and actual repository permissions, using real user-bound OAuth credentials with no inbound Entra token passthrough.

### Gate 07 — Student architecture defense

Each student must explain: (1) why Entra authentication is not GitHub authorization; (2) why a GitHub `repo` scope is broader than a read-only enterprise permission; (3) why `search_repositories` is blocked here; (4) why path/ref exact matching matters; (5) why a Pydantic source object and SHA-256 digest are not authenticated proof; (6) how direct GatewayTarget bypass and queued retries are prevented by real IAM/worker enforcement; (7) how GitHub 403/404 differs from Agent II's early deny; (8) how approved catalog drift is quarantined.

## Operational handoff and blockers

- Implement trusted source adapters for fresh issuer+subject verified JWT, AgentCore vault association, strongly consistent DynamoDB repository grants and current catalog revision.
- Bind all real tool arguments and output handling at the protected execution adapter. Do not dispatch a raw caller's MCP arguments unchecked; no wildcard repo, symlink dereference, org-level search or arbitrary URL/file path.
- Confirm exact live `tools/list` schema. This offline schema is a *candidate*, and the result plan is **not** an AWS authorization credential.
- Implement actual least-privilege IAM + Cedar/Agent II policy, redirect/DNS egress restrictions, GitHub independent permission checks, audit signature verification and tenant-specific revocation tests.
- For any missing live integration, mark story **To Do** and do not state deployment/security certification.

References: [GitHub MCP server](https://github.com/github/github-mcp-server); [GitHub MCP server configuration](https://github.com/github/github-mcp-server/blob/main/docs/server-configuration.md).
