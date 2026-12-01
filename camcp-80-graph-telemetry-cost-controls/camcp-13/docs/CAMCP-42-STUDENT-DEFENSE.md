# CAMCP-42 Student Oral Defense

Students must provide their OWN live evidence, not merely test screenshots from the instructor. Scoring: policy/classification/roles 20, actual IAM and network egress denial 20, audit provenance/revocation/replay 15, Cedar mode and bypass threat modeling 15, response/rollback/cost 10, live reproducibility 10, independent oral examination 10.

## Challenge prompts

1. An E9 document is summarized by CrewAI. Why is the summary still E9?
2. What stops a tool-calling model from declaring its own classification E1?
3. Why are organization and tenant policies intersections, not unions?
4. What changes when a user is revoked after an SQS message was queued?
5. Why is a Dynamo consistent read useful but not sufficient to assure end-to-end identity revocation?
6. Demonstrate an outbound HTTPS connection blocked by real network policy, not just a Python function return.
7. Why is a route with AVAILABLE provider health not automatically authorized?
8. What is the difference between engine LOG_ONLY and policy LOG_ONLY?
9. Show which IAM permission could remove Cedar protection and how the organization denies it to operators.
10. Explain why a SHA-256 digest is not a signature and what would make an evidence manifest independently verifiable.
11. Why must each retry re-check roles, classification, policy version, and obligations?
12. Why can't Security Groups alone enforce a hostname allowlist?
13. How do you ensure audit persistence prior to model dispatch, and what happens if the audit destination fails?
14. Which AWS costs grow with each policy-evaluation round trip?
15. What evidence would justify turning an AgentCore Policy Engine from LOG_ONLY to ENFORCE?
16. Why might a direct Lambda invocation bypass an AgentCore Gateway interceptor?
17. Show that changing provider health cannot make an E8 cloud request eligible.
18. What is still missing before this platform may carry real sensitive data?

**Automatic fail** for storing or presenting raw bearer tokens, actual secrets, E9 content, or fabricating signed live evidence.
