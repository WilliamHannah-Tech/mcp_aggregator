# CAMCP-58: Individual GitHub Remote MCP Security Defense

**Total: 100 points.** This is an individual practical defense, **not** a group presentation in which one student answers for everyone. It is suitable as a recorded internal-Udemy final assessment once live DEV/STAGING access is authorized. The instructor should randomly select negative cases and require an explanation of the **actual deployed enforcement layer** instead of accepting 'my unit test denied it.'

## Grading rubric

| Category | Points | Required demonstration |
| --- | ---: | --- |
| Architecture, identity and trust boundaries | 15 | Entra inbound JWT vs GitHub outbound OAuth vs separate machine credentials; Agent II and Gateway responsibilities |
| Registry and approved target deployment | 10 | Exact tenant/target/provider/callback, CAMCP-44 admin writer, revision/rollback, no unsigned approval bypass |
| GitHub OAuth user separation | 15 | Two real test users, JWT subject binding, consent, expiry, revoke and zero cross-vault reuse |
| Catalog and sync threat model | 10 | DEFAULT/3LO, pending-auth, static schema limits, tool drift and independent runtime deny |
| Repository-level permissions | 15 | Exact owner/repo/path/ref, enterprise/GitHub two-sided denial, no global search or writes |
| Negative live tests and response | 15 | CAMCP-57 GH01–GH22 with independent evidence and a denied direct bypass/replayed queue task |
| Operations, cost, audit and rollback | 10 | IAM role matrix, sanitized logs, budget/alerts, emergency disable and restored approval |
| Individual viva and source explanation | 10 | Explain a randomly selected denial, cite enforcing code + actual cloud control |
| **Total** | **100** | |

**Passing guideline:** 80/100 plus mandatory security controls. A credential leak, invented evidence, claiming simulated tests are live, unauthorized target creation, deliberate cross-user OAuth substitution, or intentionally permitting a disallowed tool is a **critical failure irrespective of numeric score**. Give feedback and a documented re-exam path. Do not put actual access tokens or private repository contents in submitted coursework.

## Twenty oral examination questions and expected reasoning

1. What is the security difference between Entra inbound authentication and GitHub outbound OAuth? Explain distinct issuers, audiences, consent and tokens.
2. Why is a verified JWT `iss/sub` pair preferable to accepting an arbitrary user ID header? Explain signed evidence, audience and application `azp` binding.
3. Can an authenticated user select their own `credentialProviderArn` in tool arguments? Why not? Describe the trusted registry source.
4. What does a successful strongly consistent DynamoDB trust read prove—and what does it **not** prove? Contrast record existence with IAM-protected approved writer.
5. How does DynamoDB CAS versioning prevent concurrent registry updates? What happens if a privileged operator tampers with both record and audit?
6. Why are the GitHub OAuth provider callback and GatewayTarget `defaultReturnUrl` different? What risks arise from wildcard redirect URIs?
7. An employee loses GitHub consent but an app-wide service account retains repo access. Should our Gateway use it? Explain no privilege fallback.
8. Why is GitHub OAuth App scope `repo` not equivalent to read-only authorization? Contrast token privilege with per-tool and per-repository restrictions.
9. User A and B share a Gateway. What prevents A from invoking GitHub with B's OAuth grant? Name all layers that must validate this live.
10. What is the meaning of `CREATE_PENDING_AUTH`, and why must it not be treated as a ready GatewayTarget?
11. In AWS, what does DEFAULT tool listing do on create/update/sync? Why does successful `SynchronizeGatewayTargets` **not** approve a new tool?
12. Why can't we use DYNAMIC listing for this particular authorization-code integration? Explain admin versus end-user consent.
13. GitHub adds a read-only `search_repositories` tool. Should we permit it? Explain data exposure outside an exact repo allowlist.
14. If GitHub grants access to 50 repos but enterprise policy grants 3, which set can the agent read? Explain the intersection, not the maximum.
15. If enterprise policy permits a repo that GitHub rejects for the user, should the tool succeed? Where is the final denial enforced?
16. Can a plan fingerprint or a Pydantic `GRANTED` object prove actual OAuth consent or administrator authorization? Why not?
17. A queued job was allowed yesterday; its owner was revoked today. What must happen at execution and retry time?
18. How would you test direct GatewayTarget/Lambda/API bypass and show IAM/network enforcement rather than a local Python denial?
19. What should CloudTrail, CloudWatch and signed evidence contain? What secrets and private data must they never contain?
20. Show your live rollback sequence for suspected provider compromise. What is disabled first, and what evidence is required before restoration?

## Practical demonstration sequence

**Step A (20 minutes):** draw the end-to-end architecture, naming all identities, administrative versus runtime IAM roles and the approved GitHub `/mcp/readonly` endpoint.

**Step B (20 minutes):** use the **offline** CAMCP-55/56/57 tests to show a cross-user denial, unapproved repo path, revoked consent and retry-after-revocation. State clearly that these tests cannot prove live GitHub permissions.

**Step C (authorized lab only):** demonstrate GH01 and both halves of the GH02/GH03 permission intersection with two independently authorized GitHub users. Supply sanitized evidence refs; no code/token/secret screenshots.

**Step D (authorized lab only):** simulate catalog drift and show a real newly indexed tool **denied** by Agent II/Cedar regardless of discovery visibility. Show a protected IAM direct bypass denial and a reauthorized queue retry.

**Step E:** review operator 16-control and GitHub live 22-case ledgers, demonstrate correct incomplete exit code, walk through rollback and emergency disable, then defend five randomly selected oral questions.

## Required hand-in

- `docs/CAMCP-58.md` annotated with authorized environment inventory and written threat model (no secrets)
- Source commit SHA and local test output identifying offline-only tests
- `camcp57-live-ledger.json` in its actual state, even if `NOT_RUN` / `BLOCKED`
- `camcp58-operator-manifest.json` in its actual state, with evidence references **only when real live evidence was obtained**
- `camcp58-review.json` showing structural completeness or specific gaps
- Human-reviewed, independently retained security evidence / signed checklist references, when available
- Individual rubric and examiner comments; never fabricate a passing state to obtain points

**Instructor rule:** students may successfully complete the *source defense* before a lab's live cloud prerequisites are available, but their transcript must distinguish source competence from actual deployment validation.
