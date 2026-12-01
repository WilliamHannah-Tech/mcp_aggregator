# CAMCP-51 — Pin GitHub Remote MCP Endpoint & Read-Only Tool Catalog

**Story:** CAMCP-51 | **Epic:** CAMCP-6 (GitHub Remote MCP Integration) | **Status:** Offline source checkpoint — live acceptance NOT_RUN.

## Student objective

Defend the distinction between (1) an official server advertising a tool, (2) an operator reviewing and approving its exact definition, (3) a currently authorized Entra employee with consent, and (4) GitHub actually enforcing a permission. An advertised or `readOnlyHint`-annotated tool is *not* permission to call it.

## Architecture and threat model

Client -> Entra / Agent II authorization -> CAMCP-43/44 strong registry -> CAMCP-45 delegated GitHub consent -> CAMCP-47 exact GatewayTarget -> **CAMCP-51 approved tool catalog** -> later CAMCP-54 live discovery/reconciliation -> later CAMCP-55/56 independent user/repository access tests.

The only approved endpoint for this first lab is `https://api.githubcopilot.com/mcp/readonly`. It is GitHub's documented hosted MCP `default` toolset in read-only mode. This path is materially different from `/mcp/` and `/mcp/x/all/readonly`. A read-only path **does not** by itself restrict which repositories an authenticated GitHub user can read; enforce a per-user approved repository list and actual GitHub permissions during execution.

GitHub supports configuration headers `X-MCP-Toolsets`, `X-MCP-Tools`, `X-MCP-Readonly`, `X-MCP-Insiders`, and various path modifiers. **CAMCP-51 allows none of these optional headers**, to avoid unintended tool expansion, opt-out of readonly, or insiders mode. `Authorization` headers and session identifiers are also never accepted from the client as configuration. A protected AWS credential broker will handle outbound authentication in later stories.

The initial explicit review candidates are `get_file_contents` and `search_repositories`, **not a claim that the remote server currently exposes either name or schema**. Before production, an administrator must fetch a real consent-backed `tools/list`, record exact observed name and canonical inputSchema SHA-256 under change control, verify `annotations.readOnlyHint`, review tool semantics, approve scopes and repository restrictions, and bind the version to the trusted target revision. Remote schemas and available names can change independently. The SHA-256 seal detects different canonical schema bytes; it does **not** prove tool safety, authentic origin, or signed approval. Only a protected operator workflow can write the approved manifest.

**Important design decision:** `DEFAULT` listing mode supports AgentCore synchronization but may implicitly sync on target creation/update. An approval step and policy gate must precede exposing synced tools to clients. `DYNAMIC` listing is excluded from this baseline; AWS documentation says it is incompatible with outbound authorization-code 3LO. Static `mcpToolSchema` targets cannot use `SynchronizeGatewayTargets` until the static schema is removed. Pending authorization states must not be mistaken for ready.

## Seven gates

### Gate 01 — Workspace and baseline

Unzip the cumulative project; from the `camcp-13/` root run `python -m unittest discover -s tests -q`. Capture Python version, dependency install, test output and source commit hash. Do not include credentials.

### Gate 02 — Verify endpoint pinning

Review `src/mcp_trust/github_catalog.py` and `github_remote.py`. Attempt the `/mcp/`, `/mcp/x/all`, `/mcp/x/all/readonly`, query-string, non-HTTPS, wrong-host and `/insiders` endpoint variants. Confirm rejected by schema. Describe why a broader *read-only* endpoint is still a capability expansion.

### Gate 03 — Approved tool names and schema hashes

Create two synthetic `ToolEvidence` records with reviewed `get_file_contents` and `search_repositories` names and canonical schema digests. Demonstrate deterministic hashing across key order. Remember: input schema hashes are integrity checks, **not cryptographic approval signatures**.

### Gate 04 — Discovery drift and optional headers

Simulate a new tool, removed tool, renamed tool, schema change, missing/false `annotations.readOnlyHint`, or a client-provided `X-MCP-Tools`, `X-MCP-Toolsets`, `X-MCP-Readonly`, `X-MCP-Insiders`, or `Authorization` header. Confirm DENY. Even legitimate new read-only tools need human review before being added.

### Gate 05 — Run offline negative suite

```bash
python -m unittest tests.test_camcp51_catalog -v
python -m scripts.camcp51_catalog_demo --out evidence/camcp51-offline.json
```

Seven simulated scenarios must pass, including added/removed tools, changed schema, removed read-only annotation, expired approval and wrong target. Evidence is clearly marked `OFFLINE_SIMULATED`, never AWS/GitHub success.

### Gate 06 — Live prerequisite plan (DO NOT infer a PASS)

For CAMCP-52–57 in a security-approved AWS account: register GitHub OAuth App and reviewed AgentCore Identity credential provider, complete per-user consent, attach exact approved GatewayTarget, capture `GetGatewayTarget` state and actual signed/credentialed tool discovery, compare against independently approved hash manifest, inspect least privileges and keep dynamically added tools unexposed. Capture real, sanitized AWS request IDs and GitHub repository permission outcomes. Fail closed on drift; revoke on loss of consent. A catalog hash doesn't enforce HTTP egress, or prevent direct MCP target bypass; IAM, policy interceptors and network enforcement are mandatory.

### Gate 07 — Individual architecture defense

Explain to the examiner: Why does `/readonly` not establish per-repository access? What happens if a tool silently changes input parameters? Can `readOnlyHint` alone be trusted? Why does control-plane catalog synchronization differ from an Entra user authorizing GitHub? When must static schema targets be updated rather than synchronized? What happens on provider outage or deleted user consent? Why can't a read-only tool be automatically approved just because GitHub published it? Demonstrate one negative scenario and its sanitized evidence.

## Live acceptance requirements — all NOT_RUN

- Canonical GitHub remote target attached in approved AWS account with audited IAM, reviewed provider, exact tenant and callback.
- User A consents, permitted repository read succeeds; user B cannot reuse A's credential. GitHub independently rejects an unauthorized repository.
- Actual observed `tools/list` names and input schemas reviewed and versioned; none auto-enabled by sync. Unexpected headers/path variants denied by *real* target/egress guardrails.
- Deliberate removal, schema drift and additional read-only tool trigger operational disable and review; no bypass via direct target or background worker.
- Consent revocation and outage fail closed. No raw OAuth tokens, client secrets, authorization URLs/codes, or repository contents in evidence.

## Operator rollback

Immediately disable the affected target in CAMCP-44 registry, deny gateway target tools via Agent II and Cedar ENFORCE, revoke affected delegated access when appropriate, verify no in-flight queue retries use stale authorization, suspend sync, and preserve change/audit references. Never use an approved service credential as fallback for a revoked user.

## References

- GitHub hosted endpoint and toolset controls: https://github.com/github/github-mcp-server/blob/main/docs/remote-server.md
- AWS MCP server targets and listing mode: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html
- AWS synchronize API: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_SynchronizeGatewayTargets.html
