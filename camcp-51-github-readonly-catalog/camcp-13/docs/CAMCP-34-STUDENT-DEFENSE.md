# CAMCP-34 — Student Architecture Defense and Grading Rubric

## Objective
Each student must **deploy, operate, explain, troubleshoot, and defend** the CAMCP enterprise MCP dev platform, including failed authorization. This is not a pass-by-copying exercise. Teams may work collaboratively, but each student must individually explain identity, role freshness, gateway permissions, and one security failure mode.

## Grading (100 points)
| Area | Points | Evidence |
| --- | ---: | --- |
| Architecture and trust boundary diagram | 15 | Correct Entra/API token, AgentCore, interceptor, Graph, Dynamo, Lambda paths |
| IAM and least privilege | 15 | Service role/resource grants, direct Lambda bypass and async path boundaries |
| Live deployment/reproducibility | 15 | Account/tenant verification, CDK synth/diff, guarded target attachment |
| Authorization and revocation demonstration | 20 | Valid tools, wrong client, stale role, emergency deny, fail closed |
| Operations/troubleshooting/cost | 10 | Incident playbook, CloudWatch metric, cost budget and retained data |
| Security evidence and confidentiality | 15 | L01–L18 ledger with truthful BLOCKED/NOT_RUN and no secrets |
| Oral architecture defense | 10 | Precise, independent explanations and tradeoffs |

### Scoring boundary
A student who only passes synthetic tests but presents no live evidence can receive feedback and partial learning credit; **they cannot receive full deployment or live-security points**. An intentional secret/token leak in the submission requires evidence remediation before acceptance. A claimed live result without supporting observed evidence is a failed evidence gate, not a bonus.

## Oral defense questions (with examiner focus)
1. Why isn't a valid signed JWT sufficient for permission to invoke `tools/call`? (Authentication vs policy.)
2. Why does an Entra v2 calling app normally appear as `azp`? How is it allowlisted? (Do not assume a different claim name.)
3. The employee's role is removed at 10:00 but token expires later. What prevents invocation? (Current role check, Graph propagation vs cache TTL.)
4. What happens when Graph is offline? (Fail closed; no stale-token fallback.)
5. How do you stop urgent access NOW? (Privileged strongly consistent Dynamo deny marker, per-call read.)
6. Why can a legitimate same-account IAM principal potentially invoke Lambda directly? (Gateway role restriction is not an IAM perimeter.)
7. Why isn't an SQS message containing `roles=[MCP_Admin]` proof of authorization? (Untrusted serialized context; reauthorization at execution.)
8. What is the difference between Entra inbound JWT and GitHub downstream OAuth? (Independent principals/credentials.)
9. Why can the admin role NOT invoke arbitrary tools? (Exact allowlist, resource-specific policy.)
10. What does an interceptor's `passRequestHeaders=true` require? (In-memory only, no token logging, scoping.)
11. Explain `INDETERMINATE` and why an unrecognized role or policy error must deny. (Fail closed.)
12. How would you prove an HTTP 401 is different from a policy 403 or MCP JSON-RPC denial? (Trust boundary diagnostics without token logs.)
13. Why can the 30-second cache not promise a 30-second revocation SLA? (Graph propagation.)
14. How do you roll back a broken deployment without accidentally disabling enforcement? (Target first, preserve interceptor.)
15. Where are costs likely to accumulate? (Gateway, Lambda/interceptor, Graph, Logs, Dynamo, secrets, audit retention.)
16. What does `whoami` currently prove about user identity? (It reports identity not forwarded; no unverified claims.)
17. Describe a minimum viable migration to Agent II/Cedar. (Tool-by-tool authorization, classification and routing decisions.)
18. How do you test that a security control is genuinely enforced live? (Positive + negative + observed downstream absence.)

## Practical exam (instructor-supervised)
**Part A:** diagram the trust boundaries and identify two bypass routes. **Part B:** produce a valid PKCE session and invoke only two approved tools. **Part C:** demonstrate unauthorized client and unknown tool denial. **Part D:** revoke an assigned role, measure observation lag, then write emergency deny marker using a separate approved operator principal. **Part E:** force approved test dependency failure and prove closed behavior. **Part F:** show sanitized evidence, describe rollback, and identify why queued actions need independent reauthorization.

If no live tenant or AWS dev account is available, use the offline simulation as a **practice exam**, with live sections marked NOT_RUN. Never present a mock result as operational proof.

## Interview artifact
Student can present: a sanitized architecture diagram, CDK review excerpt, IAM matrix, trace of two approved read-only calls, negative tool-call evidence, incident playbook, and explanation of revocation tradeoffs. Do not distribute tenant identifiers, secrets, internal repo metadata, or actual employee information in a public portfolio.
