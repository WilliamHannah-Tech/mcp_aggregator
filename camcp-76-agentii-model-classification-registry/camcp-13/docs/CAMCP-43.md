# CAMCP-43 — Tenant-Scoped MCP Trust Registry Contracts

**Scope:** versioned validated record contracts and negative tests. **Not a production registry, secure writer, credential provider, or downstream execution system.**

## Objective

Downstream MCP targets require explicit tenant-scoped approval in existing `camcp-dev-trust` DynamoDB. The key pairs are `pk=TENANT#<tenant-id>`, `sk=SERVER#<target-id>`. Reject unknown/disabled/stale/cross-tenant records, malformed endpoints, inappropriate credential grant and stored secrets.

## Contract v1

`src/mcp_trust/contract_v1.py` defines `RegistryContractV1` with:

- Exact `schema_version=camcp.mcp-trust.v1`, `pk`/`sk` bound to record tenant and target.
- `TargetRecord`: endpoint, grant, state, explicit approved scopes, provider ARN or SigV4 service, role/user bindings, administrative authority, approval window, revision.
- Approval reference (`approval_ticket`, `approval_actor_ref`) and exact sequential revision (`registry_version`, `previous_revision`).
- Deterministic SHA-256 digest of canonical record JSON with scopes and user bindings normalized into sorted arrays.
- Fail-closed `read_contract` with caller-provided trusted tenant and target, minimum revision, now, approved authority and approved hosts.

**Integrity is not authentication.** Anyone able to modify the DynamoDB item can compute another matching SHA-256 digest. IAM-isolated approval writer and authoritative revision-aware reader are delivered in CAMCP-44. A hash is not a signed administrative approval.

**Credential security:** never store access tokens, refresh tokens, passwords or client secrets in the registry. Use only AgentCore Identity provider identifiers, and never pass inbound Entra bearer tokens to downstream tools. `DELEGATED_OAUTH` and `SERVICE_OAUTH` are different grants; no fallback.

**Network security:** the endpoint string validator requires canonical ASCII HTTPS hostname and port 443, prohibits IP literals and URL credentials, ambiguous paths and query/fragment. It cannot prove the hostname resolves to public IPs, disable redirects or prevent DNS rebinding. AWS egress controls and exact host pinning remain essential.

## Seven student gates

### Gate 01: Define the trust boundary
Draw Entra principal -> AgentCore Gateway -> fresh role/revocation -> Agent II policy -> exact-key Dynamo catalog -> Identity provider -> specific downstream MCP target. Explain inbound/outbound audience differences.

### Gate 02: Read contract source and JSON schema
Review `RegistryContractV1`, `TargetRecord`, `GrantMode`, `TrustState`; export `RegistryContractV1.model_json_schema()`. Inspect why extra fields and unknown schema versions are rejected.

### Gate 03: Verify tenant key isolation
Exercise exact tenant and target with expected `TENANT#` and `SERVER#` keys. Demonstrate a wrong tenant or target fails closed, including malformed key fields in a retrieved record.

### Gate 04: Verify lifecycle and revision
Exercise ACTIVE vs DISABLED, approval not-yet-effective, expired approval, stale `minimum_revision`, wrong administrative authority and tampered digest. A record deletion or availability failure must deny.

### Gate 05: Verify grant, credential and endpoint hygiene
Attempt `access_token`, `refresh_token`, unknown grant, OAuth without scoped provider ARN, SigV4 with OAuth credentials, localhost/private IP, userinfo, querystring, path traversal, TLS downgrade and unapproved host.

### Gate 06: Run tests and synthetic evidence
```bash
python -m unittest discover -s tests -q
python -m scripts.camcp43_contract_demo --out evidence/camcp43-offline.json
```
Review the JSON evidence: all statuses must match; `aws_tested`, `github_oauth_tested` and `production_registry_attested` remain `false`.

### Gate 07: Architecture defense and production handoff
Explain who authenticates catalog writes; why SHA-256 is not administrator approval; why consistent GetItem is needed; how revision rollback and disable races work; why DNS pinning and network IAM are separate; why a valid target is not permission to call arbitrary MCP tools. Provide evidence without secrets.

## CAMCP-44 acceptance handoff

1. Deploy IAM-scoped **read-only** DynamoDB registry adapter in trusted runtime (no Scan, only consistent exact-key GetItem).
2. Separate administrative writer, conditional revision transaction and durable audit; no agent runtime PutItem/UpdateItem.
3. Bind tenant from verified Entra principal rather than MCP request JSON.
4. Validate live trust authority and host provenance; review DNS/TLS and redirect protections.
5. Re-check record state and revision immediately before outbound invocation; fail closed during outages.
6. Use scoped AgentCore Identity credential providers and never substitute application privileges for a delegated user grant.
7. Record real, sanitized and independently reviewed AWS acceptance evidence before closing the story.
