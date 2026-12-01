# CAMCP-20 — Register CAMCP Gateway API in Microsoft Entra ID

## Objective and boundary

Create **one** single-tenant *resource API* registration named `CAMCP Gateway API - Dev`, expose an admin-consented delegated permission `MCP.Access`, and request v2-format access tokens. This is NOT a GitHub OAuth application, a test client, or a service credential. There is no need to create a client secret for this resource API. Do not paste bearer access tokens into Jira, GitHub, or CI logs.

## Prerequisites

- Authorized Entra tenant GUID (not `common` / `organizations`).
- Microsoft Azure CLI (`az`) installed on a trusted workstation.
- `az login --tenant <TENANT-GUID>` with sufficient Entra application-registration privileges and delegated Microsoft Graph permissions, as defined by your tenant policy. Consult Graph's `POST /applications` permissions documentation; do not use a permanent global-admin account for routine execution.
- Review your tenant policy restricting application-registration and administrative consent.
- From extracted source directory `camcp-13/` with Python 3.12+ available.

## Safe local plan (NO Microsoft Graph calls)

```bash
python -m scripts.register_gateway_api --tenant "$TENANT_ID"
python -m unittest discover -s tests -v
```

The plan prints a generated scope GUID; because each plan creates a different GUID, preserve one if you need deterministic application creation. Alternatively supply `--scope-id <GUID>`.

## One-time authorized creation (MUTATES Entra)

```bash
az login --tenant "$TENANT_ID"
python -m scripts.register_gateway_api \
  --tenant "$TENANT_ID" \
  --scope-id "$SCOPE_ID" \
  --apply \
  --confirm-name 'CAMCP Gateway API - Dev' \
  --out evidence/camcp20-created.json
```

This workflow creates a single-tenant application and sets the identifier URI to `api://<appId>` using Microsoft Graph. If an application with that display name already exists, creation stops rather than modifying it. A service principal (Enterprise application) and assignment-required setting are addressed in CAMCP-21, along with `MCP_Reader`, `MCP_Developer`, `MCP_Admin` app roles. A missing Enterprise application may need creation in CAMCP-21.

## Read-only verification

```bash
python -m scripts.register_gateway_api \
  --tenant "$TENANT_ID" \
  --verify \
  --out evidence/camcp20-verified.json
```

Verify the generated JSON contains: `verified:true`, `single_tenant:true`, `access_token_v2:true`, `mcp_scope_enabled:true`, `identifier_uri:true`, tenant GUID, client GUID, object GUID, scope GUID, issuer metadata URL. The output contains only nonsecret identifiers, but should still be treated as internal configuration and not published indiscriminately.

## Manual verification through Entra portal

1. Entra admin center → App registrations → `CAMCP Gateway API - Dev` → Overview: record tenant ID, app/client ID, object ID.
2. Authentication / Manifest → `api.requestedAccessTokenVersion` is `2`.
3. Expose an API → Application ID URI `api://<appId>`; scope `MCP.Access` is enabled.
4. Supported account types → Single tenant.
5. No client secret is needed for the resource API; downstream GitHub authentication is unrelated.

## Rollback and failure handling

This script deliberately does not delete applications. To roll back, first review dependencies and granted permissions; then remove the specific, verified app registration in the Entra portal through an authorized administrator. If create succeeds but identifier URI patch fails, **do not rerun create**; inspect that app by ID and repair it manually. Never delete an existing same-named app automatically.

## Security and limitations

- `--apply` requires explicit confirmation and will not modify an existing same-named app. This prevents most accidental duplicate creation, not races against concurrent administrators.
- No `MCP_Reader`/Developer/Admin roles or user access assignments are granted here: that is CAMCP-21.
- No OAuth test client or PKCE login yet: CAMCP-22.
- No live JWT checks or AgentCore Gateway deployed: CAMCP-23/CAMCP-3.
- `MCP.Access` is a delegated API permission. It does not mean the user can read/write any particular GitHub repository.
- Microsoft Graph app creation may fail on restrictive tenants or unsupported API URI policy. Record exact HTTP status and investigate in Entra; never print access tokens or raw Graph error bodies.
- `requestedAccessTokenVersion` is a Graph API `api` property on the application resource, not the *client application's* authorization endpoint version.

## Definition of done

- [ ] Authorized operator created resource registration in intended tenant.
- [ ] Read-only Graph/portal verification showed all four configuration checks true.
- [ ] IDs and scope GUID documented in a controlled location (no secrets).
- [ ] Single-tenant and no unnecessary client secrets validated.
- [ ] CAMCP-21 received required app/object/tenant identifiers.

## References

- https://learn.microsoft.com/en-us/graph/api/application-post-applications
- https://learn.microsoft.com/en-us/graph/api/resources/apiapplication
- https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-expose-web-apis
