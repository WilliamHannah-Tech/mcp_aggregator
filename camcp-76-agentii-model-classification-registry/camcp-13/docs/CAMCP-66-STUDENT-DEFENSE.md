# CAMCP-66 — Individual Cedar Architecture Defense

**Format:** individual practical demonstration plus oral defense; 100 points. Real security certification is **not** conferred by a grade. Students may use approved synthetic fixtures; live experiments require separate authorization. Independent examiners must verify evidence personally.

## Eight grading categories

| Component | Points | Required demonstration |
|---|---:|---|
| Trust boundaries | 15 | Entra issuer/audience/subject, role, consent and service identities distinguished |
| RBAC and Cedar | 15 | Exact qualified tool, default deny, active policy, `ENFORCE` versus `LOG_ONLY` |
| Repository context | 15 | Exact owner/repo/path/ref and catalog drift prevention |
| Privileged approval | 15 | Independent reviewer, MFA, nonce CAS claim, replay and concurrency |
| ENFORCE change control | 10 | Schema/semantic validation, role IAM, safe rollback |
| Outage, queue and revocation | 10 | Fail-closed worker, replay and revoke between checks |
| Operator incident and cost | 10 | Monitoring, budget, sanitized audit, incident isolation |
| Oral defense | 10 | Correctly defend attack cases under questioning |
| **Total** | **100** | 80+ supports grading completion only; no automatic production approval |

Any dangerous claim that `LOG_ONLY` enforces denials, Admin can bypass approval, `repo` OAuth scope is read-only, or a Python preflight is AWS Gateway authorization requires an examiner-led rework, regardless of raw points. An exam grade does not override independent operational approval.

## Twenty oral defense questions

1. Which system verifies the original Entra JWT, its issuer, audience and signature?
2. What happens if a JWT contains an unrecognized app-role GUID?
3. Why must Reader/Developer/Admin mappings be controlled by a protected issuer rather than MCP tool arguments?
4. What is the Cedar resource identity for AgentCore Gateway, and where do GitHub repo/path/ref values appear?
5. What prevents an agent from changing owner/repo in the outgoing tool arguments after an earlier approval?
6. Why is a globally scoped `search_repositories` tool denied in this release?
7. What do `permit` and `forbid` mean when both match the same Cedar request?
8. Why does `LOG_ONLY` not enforce policy denials even when a policy is ACTIVE?
9. Who can invoke `UpdateGateway`, and what damage can changing enforcement mode cause?
10. Why must actual `tools/list` schemas be checked before deploying Cedar `context.input` conditions?
11. What does `FAIL_ON_ANY_FINDINGS` validate, and what remains an operator responsibility?
12. Why is a privileged Admin role insufficient to delete an approved repository file?
13. Explain how an atomic DynamoDB conditional claim prevents two workers from sharing one approval.
14. What happens when a claimed approval precedes a failed GitHub write? Is exactly-once delivery guaranteed?
15. How do you prove Developer cannot delete even with a forged reviewer field?
16. Which services must fail closed for a queued task, and when must they be checked?
17. How could a direct GatewayTarget call bypass Agent II, and what controls stop it?
18. How do you detect target synchronization adding a new unapproved tool?
19. During policy-engine outage, why is changing the Gateway to `LOG_ONLY` an unsafe recovery shortcut?
20. What evidence proves a real Cedar denial at the Gateway instead of merely an offline simulated denial?

## Practical defense assignment

Provide sanitized references and explain: a successful approved read, denial for an unauthorized repository, denied Reader write, denied Developer delete, denied Admin write without approval, a concurrency/replay check, a revoked-role mid-flight check, a policy outage and `LOG_ONLY` bypass test, direct target IAM deny, and a default-deny recovery plan. Note clearly which are simulated and which were witnessed on a live nonproduction Gateway. **Never fabricate live results.**

## Grading contract

`src/agent_ii/cedar_operator.py` defines 8 exact rubric sections and rejects points over each category maximum. Every positive score requires an examiner and evidence reference. Minimum 80/100 plus nonzero points across all sections satisfies a *structural paperwork* condition, not an authenticated grade or clearance. Each student requires a distinct student reference and review; a classroom's shared lab evidence does not substitute for individual understanding.
