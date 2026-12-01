# CAMCP-22 — Public Entra Desktop Client with PKCE

## Goal
Create **CAMCP Test Client - Dev**, separate from the CAMCP Gateway API registered under CAMCP-20. It is a single-tenant **public desktop application**, no client secret, redirect URI `http://localhost`, with declared delegated permission `api://<Gateway API appId>/MCP.Access`. MSAL Python's `PublicClientApplication.acquire_token_interactive` uses authorization code + PKCE.

### Prerequisites
1. CAMCP-20 Gateway API exists, with identifier `api://<gateway-api-client-id>` and enabled `MCP.Access` scope.
2. CAMCP-21 roles and Enterprise Application assignments exist for the intended test employee.
3. Operator signs into the **correct tenant** using Azure CLI, with delegated Microsoft Graph rights to register applications. Approval and admin consent may require an Entra administrator.
4. All GUIDs used below are placeholders, never tenant secrets.

### 1. Offline preview — no tenant changes
```bash
python -m scripts.register_test_client --tenant TENANT_GUID --gateway-api-id GATEWAY_API_CLIENT_GUID --scope-id MCP_ACCESS_SCOPE_GUID
```

### 2. Apply — explicit name confirmation
```bash
az login --tenant TENANT_GUID
python -m scripts.register_test_client --tenant TENANT_GUID --gateway-api-id GATEWAY_API_CLIENT_GUID --apply --confirm-name 'CAMCP Test Client - Dev' --out evidence/camcp22-created.json
```

This uses Microsoft Graph `POST /applications`. It refuses to overwrite an existing same-named test client. The scope GUID is resolved from the authoritative API app. **Declaring API permissions does not grant admin consent.** An administrator must approve permission consent under the intended tenant's policies. Avoid broad default Microsoft Graph permissions.

### 3. Read-only verification
```bash
python -m scripts.register_test_client --tenant TENANT_GUID --gateway-api-id GATEWAY_API_CLIENT_GUID --verify --out evidence/camcp22-verified.json
```

Confirm the Entra portal's **App registrations → Authentication → Mobile and desktop applications** lists `http://localhost`; **API permissions** lists delegated `MCP.Access` for the Gateway API; **Enterprise Applications** shows the expected consent state. The verifier does not independently prove consent or enterprise assignment.

### 4. Interactive PKCE sign-in (requires local browser and MSAL)
```bash
python -m pip install 'msal>=1.31,<2'
python -m scripts.test_pkce_login --tenant TENANT_GUID --client-id TEST_CLIENT_APP_ID --gateway-api-id GATEWAY_API_CLIENT_GUID
```

The diagnostic displays **unverified nonsecret JWT claims only**, never prints/saves the access token. Verify `aud` is the Gateway API, `tid` is the tenant, `scp` includes `MCP.Access`, `azp` is the approved client, and `roles` reflects the user's role assignment. Do **not** use these locally decoded, unsigned claims for authorization; only the protected gateway's validated JWT claims are trusted. `--gateway-url` optionally makes a basic HTTPS request but a true MCP JSON-RPC test requires CAMCP-23/3 transport setup.

### 5. Negative tests and security gates
- No test client registration: acquisition must not work.
- Wrong tenant, wrong API audience, missing consent: deny or refuse token.
- User lacks API assignment/role: policy denies access even if a token is issued.
- No long-lived token cache, no saved bearer token, no client secret.
- Use standard browser interactive login; never user-password collection or ROPC.
- Verify client app has no unrelated Graph permissions and no broad redirect URIs.
- Revoke consent or remove assignment and document token-lifetime/revocation behavior; signed access tokens may stay valid until expiration.

### Rollback
Remove **only** the newly-created test-client app identified by its recorded object ID after operator approval. Inspect consent grants before deletion. Do not delete the CAMCP Gateway API or its roles, do not perform automatic destructive rollback.

### Completion criteria
Live Entra registration exists, admin consent validated, authorized user obtains correct Gateway API **access** token using PKCE, unauthorized identities fail as expected, sanitized evidence recorded, and handoff for CAMCP-23 JWT authorizer prepared. Until then story remains To Do.

### References
- https://learn.microsoft.com/en-us/entra/msal/python/getting-started/acquiring-tokens
- https://learn.microsoft.com/en-us/entra/identity-platform/scenario-desktop-app-registration
- https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis
