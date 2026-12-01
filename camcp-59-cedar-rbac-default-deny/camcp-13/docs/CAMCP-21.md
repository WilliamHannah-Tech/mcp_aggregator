# CAMCP-21 — Entra app roles and controlled user assignment

## Prerequisite
CAMCP-20 Gateway API app must exist in the intended Entra tenant, with its client ID known. Azure CLI must be authenticated (`az login --tenant <tenant>`), and the operator must possess the appropriate Entra directory role and Microsoft Graph delegated permissions, including application write and app-role-assignment write. The API Enterprise Application service principal must already exist (create in Entra admin center if necessary). **No secret, JWT, or access token should be saved in evidence.**

## Role model

| Role value | Initial intent |
|---|---|
| MCP_Reader | May use approved read-only MCP tools |
| MCP_Developer | May request approved repository development actions |
| MCP_Admin | May manage approved gateway capabilities, still subject to Agent II approval |

These are *app roles*, not GitHub repository permissions. The `MCP.Access` delegated scope from CAMCP-20 must ALSO be present in gateway token, and the authorization layer must apply per-tool and per-resource policy. Role IDs are deterministic (UUIDv5) per API app ID and role value.

## Safe workflow

```bash
az login --tenant <TENANT_GUID>
python -m scripts.manage_entra_roles --tenant <TENANT_GUID> --app-id <API_CLIENT_GUID>
python -m scripts.manage_entra_roles --tenant <TENANT_GUID> --app-id <API_CLIENT_GUID> --mode apply-roles --confirm CAMCP-21-APPROVE --out evidence/camcp21-roles-applied.json
python -m scripts.manage_entra_roles --tenant <TENANT_GUID> --app-id <API_CLIENT_GUID> --mode verify --out evidence/camcp21-roles-verified.json
python -m scripts.manage_entra_roles --tenant <TENANT_GUID> --app-id <API_CLIENT_GUID> --mode assign --principal-id <TEST_USER_OBJECT_GUID> --role MCP_Reader --confirm CAMCP-21-APPROVE --out evidence/camcp21-reader-assignment.json
```

Repeat `assign` for separately approved Developer/Admin test user object IDs; the script never fabricates identities. Evidence output paths must be new for each call.

## Implementation decisions

- PATCH `applications/{objectId}.appRoles` preserving unrelated roles. Stop on conflicting existing CAMCP role IDs. Do not remove roles or assignments automatically.
- PATCH `servicePrincipals/{objectId}.appRoleAssignmentRequired = true` to require assignment for that Enterprise Application.
- POST a single direct **User** role assignment to the resource `servicePrincipal/appRoleAssignedTo`, only after validating that application and Enterprise Application roles agree.
- Default Access (`00000000-0000-0000-0000-000000000000`) assignments are flagged as failure, not treated as a role.
- This version assigns users individually to avoid surprise group-based expansion. Group-based authorization may be added later only after transitive membership, licensing, and tenant policy review.
- **Do not use a Global Administrator account as the unassigned-user test subject**; some admin accounts can bypass Enterprise Application assignment requirements.
- Existing access tokens may remain valid until expiry; revocation freshness and reauthorization are CAMCP-25 deliverables.
- A Graph API response proving assignment does not prove an access token contains the `roles` claim. CAMCP-22/23 must validate real signed-in user access tokens and gateway enforcement.

## Live acceptance

1. App registration contains all three enabled roles with `allowedMemberTypes=['User']`.
2. Enterprise Application displays the three roles and `Assignment required? = Yes`.
3. Three actual test users each have only their intended role assignment, verified by Graph and actual user token after CAMCP-22.
4. Unassigned ordinary test user cannot obtain authorized access; gateway also denies missing `roles` claims.
5. Reader, Developer and Admin do not get any GitHub privileges without later independent GitHub OAuth/Agent II policy.
6. Capture sanitized verification evidence with tenant GUID, role IDs, test principal object IDs and assignment counts; do not include bearer tokens or personal profile information.

## Rollback

Never automatically delete application roles that may already have active assignments. Revoke only known CAMCP demo assignments using Entra Enterprise Applications UI or a separately reviewed assignment-ID-specific Graph request. Toggle `Assignment required` only after an explicit access review; turning it off broadens login eligibility. Restore old role manifest after reviewing existing active assignments.

## References
- https://learn.microsoft.com/en-us/graph/api/serviceprincipal-post-approleassignedto?view=graph-rest-1.0
- https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal
- https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/app-integration/error-code-aadsts50105-user-not-assigned-role
