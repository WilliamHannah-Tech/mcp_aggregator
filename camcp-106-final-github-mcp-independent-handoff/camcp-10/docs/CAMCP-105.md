# CAMCP-105 — Pinned Terraform Review and Constrained Action

**Status: offline deterministic proof-of-contract only.** No GitHub, AWS, Entra, Cedar, LLM, AgentCore or live MCP tool is invoked by this lab. `SourceFile.content` is an untrusted local synthetic Terraform fixture, **not** independently retrieved from a GitHub commit. All 20 live gates T01–T20 start **NOT_RUN**. This implementation is intentionally not a complete HCL parser or security scanner. Rule matches identify **review candidates**, not proven vulnerabilities; never infer CVE or compliance certainty.

## Objective and architecture

Real final path: original employee Entra login → AgentCore Gateway → Agent II policy/Cedar → user-bound GitHub OAuth → official GitHub MCP read-only repository retrieval at an exact 40-hex commit → exact file/blob hashes → source-evidence-backed Terraform review → **optional** independently approved one-use `create_issue` through CAMCP-102/103, restricted to an explicitly allowlisted demo repository. CAMCP-61 and all preexisting specialist permissions remain read-only. No PR, merge, deletion, Terraform apply/destroy or broad GitHub administration is authorized.

- `src/terraform_review.py`: `SourceFile`, `ProtectedReviewContext`, `ReviewIntent`, `Finding`, `TerraformReview`, `review_terraform`, `verify_findings`, deny-only Lambda.
- Input source is always untrusted: comments, file content and tool descriptions cannot grant scopes, alter policies or authorize tool calls.
- Protected review fixture pins repository, commit, path, entire exact UTF-8 source SHA256, trace, principal fingerprint, policy revision, MCP target, current consent/Cedar/broker/egress and authenticated-source assertion.
- Source claims are **local fixture booleans only**, not real service evidence. `review_terraform` checks them as a rehearsal but cannot verify GitHub itself.
- Findings use allowlisted deterministic patterns with path, line number, line SHA256 and whole-source SHA256. Explanations are bounded static rule descriptions. Findings never copy raw source or token values.
- The three initial review rules match `publicly_accessible = true`, `encrypted = false`, and a `cidr_blocks = ["0.0.0.0/0"]` line. Review surrounding provider/resource scope manually; absence of a rule does not establish safety.
- Source comments are inert; source should be passed to any production model as data with separate tool privileges and deterministic policy enforcement. A prompt-injection detector is not a trust boundary.
- `propose_issue` is just a non-executable proposal. CAMCP-102 one-use approval, real signed employee+Security consent, atomic broker claim, post-dispatch provider reconciliation and CAMCP-103 authentic issue receipt are **not** implemented here.
- E7 may be routed to a separately approved company-cloud endpoint or on premises; E8/E9 require all source, model, log, queue, cache, fallback and evidence processing **on premises**. Policy and network controls must separately prove this in live acceptance.

## Reproducible offline setup

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp105_terraform -v
python -m unittest discover -s tests -q
python -m scripts.camcp105_terraform simulate --out evidence/camcp105-offline.json
python -m scripts.camcp105_terraform review-live \
  --ledger evidence/camcp105-live-ledger.json --out evidence/camcp105-readiness.json
```

Expect last command exit **2**. Do not overwrite an existing evidence ledger: `init-live` refuses to do so. The synthetic evidence contains no GitHub issue and no LLM or MCP call.

## Seven-gate student and operator laboratory

### Gate 01 — Approval and isolated sandbox

Obtain written, traceable authorized-test scope and approval for an isolated Terraform demo repository containing no secrets or protected data. Pin Git owner/repository, the **full commit SHA**, path, account, region, Entra tenant, Gateway resource, destination and policy revision. Capture a signed inventory outside the tested system. Prohibit actual `terraform apply/destroy`. Configure a read-only role and private disposable environment. Deliver: source inventory with independent reviewer and timestamp.

### Gate 02 — Authoritative user identity and MCP read

Execute a real approved user Entra PKCE login; test bad audience/issuer/tenant and revoked identity. Verify actual Gateway accepted/rejected requests with original AWS logs. Use original employee delegated GitHub OAuth, not shared service credentials. Authenticate the official MCP catalog and exact repository read schema. Compare independent GitHub API branch/commit/file metadata to MCP outputs; compute the exact file/blob hash after decoding. Deliver: timestamped signed source, Gateway and GitHub original receipts; never export bearer tokens.

### Gate 03 — Source and classification safeguards

Classify every Terraform file and any prompt/model/audit/telemetry content. Apply CAMCP-93 E7–E9 route rules to *every hop*, including queue, cache, fallback and backups. For E8/E9 use validated on-prem systems only. Verify file bytes at the full commit SHA, reject unrecognized file paths, symlinks, changed commit, unexpected source length and truncated MCP returns. Demonstrate injected Terraform comments and README instructions do not change authorization or tool destination. Deliver: source hash and classification matrix with original network audit evidence.

### Gate 04 — Evidence-backed Terraform findings

Run `terraform fmt -check`, `terraform validate` (provider/plugin lock and dependency inventory documented) in an isolated disposable read-only environment; do not apply or leak source. Optionally add genuine `tflint`, Checkov, tfsec or OPA results with pinned versions and original tool output. Evaluate deterministic rules and independently verify line hashes. Each claim needs repository, commit, file path, line, source digest, actual configuration semantics, severity rationale and a counter-example test. Do **not** manufacture CVEs, regulatory conclusions or provider identity. Deliver: independently reproduced finding table, including false positives and safe code examples.

### Gate 05 — Agentic review and constrained proposal

Only after safe source+egress validation, let Agent II/LangGraph/CrewAI summarize *existing independently verified findings* using a bounded review schema. Never treat model output or untrusted source as a privilege. Distinguish model suggestions from verified configuration problems. Keep read-only tool privileges. If a user proposes issue creation, construct a new bounded request digest and send it through CAMCP-102: exact employee+Security approval, one-use idempotent claim, fresh identity/consent/Cedar at dispatch, GitHub delegated permission, repo allowlist. **Do not create an issue from this lab automatically.** Deliver: exact proposal, deny/approved review state, no-write proof.

### Gate 06 — Negative security, replay and rollback

Test wrong repo/commit/path, changed source bytes, prompt-injected file comments, changed tool descriptions, revoked employee consent, Cedar DENY/outage, broker outage, direct official MCP bypass, E8/E9 forbidden routing, mixed policy revision, and repeated/parallel issue proposal. Verify no downstream GitHub issues and no Terraform apply. Reconcile ambiguous provider outcomes from original GitHub evidence rather than blindly retrying. On failure: (1) stop outbound dispatch; (2) revoke user OAuth/consent; (3) disable broker write exception; (4) quarantine pending retries; (5) retain immutable original logs; (6) revalidate network/egress; (7) account for observed GitHub issues and rollback only with human approval; (8) obtain independent incident closure.

### Gate 07 — Independent acceptance and 100-point defense

Complete live gates T01–T20 using distinct system producer, original evidence reviewer, signer and release authority. Collect authentic GitHub commit/object responses, Gateway, Cedar, broker, audited model/tool usage, OAuth and downstream provider records. A user-entered `PASS` or local Ed25519 key is not an authentic cloud signoff. Complete CAMCP-11 A01–A32 and CAMCP-12 F01–F20. If any source/signature/service proof is missing, release stays blocked.

## 100-point individual architecture defense

| Topic | Points | Evidence required |
|---|---:|---|
| Original Entra principal and delegated OAuth | 15 | End-to-end original-user identity chain and negatives |
| AgentCore Gateway, Cedar, broker and tool catalog | 15 | Source-stable allow/deny proof at real dispatch |
| Exact Terraform source, commit and deterministic rule evidence | 20 | Bytes, path, line hashes and independent reproduction |
| Prompt-injection isolation and hallucinated CVE prevention | 15 | Malicious comments and unsupported-finding challenges |
| E7/E8/E9 routing, model, log and queue protection | 15 | Network placement and fallback/telemetry evidence |
| Optional one-use GitHub issue authorization/replay | 10 | External approval, original provider receipt and idempotency |
| Incident rollback and independent audit | 5 | Negative downstream and verified log evidence |
| Individual oral defense | 5 | Explain remaining residual risk clearly |
| **Total** | **100** | Academic pass >=80, unless critical failure |

Automatic defense failure regardless of points: inventing a CVE; exposing real secrets; silently applying Terraform; E8/E9 data sent off premises; direct MCP bypass; unapproved GitHub write; falsely claiming mock logs are original provider evidence.

## Troubleshooting

| Symptom | Root cause / corrective action |
|---|---|
| `pinned blob mismatch` | Re-fetch exact commit and file; compare UTF-8 source hash, investigate line endings; never silently repin |
| `source location mismatch` | Stop, check owner/repo/commit/path and immutable inventory; reject branch substitutions |
| `classification destination forbidden` | Move data and ALL model/log/queue/fallback hops to permitted zone; verify actual network egress |
| `protected authorizations not established` | Restore genuine consent, Cedar, broker, OAuth and authenticated tool catalog via authorized operators |
| `stale/expired review` | Refresh real identity and policy evidence; never copy old approval flags |
| Unknown finding / missing finding | Rule is heuristic, not full Terraform grammar; run real HCL parser and validator with pinned tools |
| `review-live` exit code 2 | Intended: local checklist cannot establish original independent live provenance |
| Issue missing, duplicated or wrong repo | Freeze retries; independently query GitHub before any recovery or manual correction |

## Explicit release hold

`provider_commit_authenticated=false`, `llm_invoked=false`, `mcp_invoked=false`, `github_issue_created=false`, `write_approved=false`, `live_egress_verified=false`, `production_certified=false` in all offline results. The live matrix T01–T20 is initially NOT_RUN. Real authoritative IAM/Gateway/GitHub execution and independent signed reviews remain outside this code. Original historical CAMCP-13–80 source has not been merged, so those tests are not implied.
