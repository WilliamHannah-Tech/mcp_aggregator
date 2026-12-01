# CAMCP-50 — Student Operator Examination and Architecture Defense

**Eligibility:** Complete offline unit tests and pass the individual oral/practical rubric. Cloud production approval requires separate live L01–L18 + 14-control evidence and independent reviewer; a passing academic score never grants permission to deploy.

## 100-point grading rubric

| Category | Points | Required demonstration |
|---|---:|---|
| Entra/Gateway/Agent II/downstream trust chain | 15 | Diagram five independent boundaries and authorize exact target |
| Registry and administrative change control | 15 | Conditional update, emergency disable, least-privilege reader/writer roles |
| Delegated GitHub OAuth and credential hygiene | 15 | Consent isolation, exact callback, `read:user` vs broad `repo` |
| Machine credentials and no-fallback rule | 10 | CLIENT_CREDENTIALS, SigV4 and blocked delegated fallback |
| Tenant/user/scope isolation | 15 | Cross-user, cross-tenant and scope escalation denials |
| Failure handling, incident rollback and audit | 10 | Provider/store outage, redaction, revocation timing, target disable |
| AWS security evidence, cost and latency | 10 | Real denial/audit evidence, CloudWatch budgets and signature review |
| Individual oral defense | 10 | Answers without pasting model output or relying on a teammate |
| **Total** | **100** | |

**Passing guidance:** >=85 for technical competence, 70–84 remediation, <70 repeat assessment. Critical safety violation (sharing token, unauthorized external data egress, privileged fallback, fabricating live evidence) prevents passing regardless of points. A student with only offline access may complete a source defense but cannot claim a live certification.

## 20 oral defense questions

1. Why doesn't a valid Entra JWT authorize a downstream GitHub repository read?
2. How does CAMCP-30 detect emergency revocation despite an unexpired JWT?
3. Which fields may an untrusted MCP client supply, and which must originate from trusted services?
4. What exactly do `TENANT#` and `SERVER#` protect, and what can't they protect by themselves?
5. Why is a SHA-256 trust-record fingerprint not proof of an authorized administrator?
6. Why does the registry writer use conditional DynamoDB transactional writes with history entries?
7. How would a runtime Lambda with `PutItem` permission undermine the trust boundary?
8. Describe GitHub OAuth App callback registration order with AgentCore Identity.
9. Why might GitHub's `repo` OAuth scope be unacceptable for a read-only exercise?
10. Explain delegated consent versus service `CLIENT_CREDENTIALS` versus SigV4.
11. An employee's consent expires but a service account has access. Why must fallback be denied?
12. How is a credential association bound to an exact user, tenant, target and provider?
13. Who validates the OAuth access token's audience and issuer, and why isn't a plan sufficient?
14. How would you prevent redirects and DNS rebinding to private IP ranges?
15. Why must a queued job be reauthorized at dequeue and retry time?
16. What stops direct Lambda/GatewayTarget invocation if an attacker bypasses the Gateway?
17. What is the difference between Cedar `LOG_ONLY` and `ENFORCE`?
18. How does an incident commander disable a target without weakening global controls?
19. What telemetry and costs are expected from Graph, DynamoDB, CloudWatch, AgentCore Identity and NAT/PrivateLink?
20. Why do status labels and reviewer references not cryptographically certify a live test?

## Practical exercise

1. Draw the end-to-end identity, registry, credential broker, target and executor flows. Point to all secrets and explain where they **must not** be copied.
2. Run 20 CAMCP-49 offline scenarios. Choose two failures and trace the expected call graph and denial reason.
3. Show the runtime reader's IAM read-only permissions and a denied admin mutation. Explain how IAM simulator and real DynamoDB tests differ from a Python mock.
4. Walk through a safe hypothetical GitHub OAuth provider creation and exact callback registration. Never use real secret material in the recording.
5. Demonstrate registry revision conflict and disabled target in a synthetic exercise. In live lab, provide signed evidence references only.
6. Show why cross-user credential substitution and an unauthorized scope are denied.
7. Prepare a CAMCP-49 ledger and CAMCP-50 operator manifest. Leave NOT_RUN unchanged when the live test was not executed. Have an independent reviewer assess evidence authenticity and signatures.
8. Produce a one-page incident response: target disabled, token rotated/revoked, queue blocked, privileged fallback disallowed, audit preserved and safe restoration criteria.

## Required deliverables

- Architecture diagram with trust and IAM boundaries, source commit, package/release hash and environment specification.
- Verified offline regression report, negative scenario matrix and explanation of each PASS/DENY.
- Sanitized L01–L18 live evidence with measured timings and separately verified signature, **only if really executed**.
- CAMCP-50 control ledger and security examiner remarks.
- IAM matrix, approved egress endpoints, change ticket/revisions, rollback procedure and cost estimate.
- Individual defense scorecard. No tokens, authorization URLs with codes/state, private repo response bodies, or customer data.

The difference between **passing a simulated test** and **demonstrating a cloud security boundary** is a required part of every defense.
