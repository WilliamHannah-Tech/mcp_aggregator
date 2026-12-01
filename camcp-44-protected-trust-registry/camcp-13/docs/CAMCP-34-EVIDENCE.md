# CAMCP-34 — Student Evidence and Operator Signoff

**Evidence collected must not include access/refresh tokens, client secrets, Graph user information, prompts, tool arguments, raw HTTP bodies, or IAM credential material.** Replace IDs with exam-specific opaque references where possible.

## Checklist
- [ ] Target AWS account/Region and tenant validated via approved tooling (no credentials printed)
- [ ] CDK diff and gateway JWT exact issuer/audience/scope reviewed
- [ ] One active REQUEST interceptor, `passRequestHeaders` treated as sensitive
- [ ] Graph current role and Dynamo consistent emergency deny demonstrated
- [ ] Exactly one `CAMCPDemo` target, exactly two read-only tools
- [ ] Direct Lambda bypass denied for unprivileged test role
- [ ] L01–L18 acceptance recorded, blockers explicitly marked
- [ ] 2 positive demo invocations demonstrated with non-sensitive results
- [ ] Unknown tool, extra parameters, wrong audience/client, missing role rejected
- [ ] JWT role removal measured with Graph visibility caveat
- [ ] Emergency deny acknowledgment-to-rejection latency recorded
- [ ] Graph and Dynamo outage fail-closed demonstrated in disposable environment
- [ ] SQS/EventBridge independently reauthorize or mark blocked
- [ ] Sanitized CloudWatch logs/metrics reviewed; log retention checked
- [ ] Financial owner reviews spend and retention cost
- [ ] Independent reviewer signs off; CAMCP-3 remains open if any critical blocker

## Expected artifact paths
`evidence/camcp26-offline.json`, `evidence/camcp32-offline.json`, `evidence/camcp33-offline.json`, `evidence/camcp33-aws-inspection.json`, `evidence/camcp33-negative-http.json`, `evidence/camcp33-positive-http.json`, `evidence/camcp34-review.json`.

Only last four can be live if they are actually produced against an approved AWS/Entra deployment. **Never equate a file name with authentic evidence.** The reviewer must independently inspect the underlying system.

## L01–L18 evidence notes
The exact gate meanings are enumerated in `docs/CAMCP-33.md`. Record distinct, sanitized evidence references per scenario. Avoid reproducing tokens, full email addresses, message bodies, or authorization headers. `PASS` is permitted only when performed in live environment; `BLOCKED` must include dependency and owner. **L16 stays BLOCKED while CAMCP-17 queue executor lacks independent authorization**; the fact that the demo worker cannot perform privileged side effects is not proof future privileged async work is safe.

## Release constraints
A completed scorecard is educational documentation, not evidence of security certification. The release decision requires manual account/tenant checks, validated IAM/SCP bypass analysis and an independent reviewer. Developer conveniences such as `CAMCP-31-REVIEWED` and `CAMCP-32-REVIEWED` are deployment confirmations, not substitutes for live testing.
