# CAMCP-72 — Idempotent GitHub Writes and Unknown-Outcome Reconciliation

**Status:** OFFLINE_SIMULATED; **no GitHub writes**, no real DynamoDB claim, no Cedar live evaluation, no approved write-capable GitHub target. Seven-gate lab for SEIR / Central Agentic MCP.

## Mission and security invariant

A successful Step Functions task does not prove an external GitHub write occurs exactly once. If the network fails between sending a write and receiving confirmation, the result is **UNKNOWN_OUTCOME**. A second write is forbidden until independent reconciliation establishes what happened. Even after reconciliation, automatically resending the previous command is not authorized by this source.

The existing GitHub `/mcp/readonly` target and CAMCP-61 explicit Cedar write `forbid` policies **remain unchanged**. The approved implementation of any actual GitHub write needs a separate reviewed write-capable target, live Cedar ENFORCE, current Entra/Graph roles, repository scope, human approval, delegated user credential, and full outgoing-byte binding.

### Gate 1 — Trust and operation envelope

Inspect `src/workflows/github_idempotency.py`, `WriteIntent`, `TrustedWrite`, `RemoteObservation`. The untrusted event contains only `operation_ref`, `args_sha256`, and `expected_ledger_version`. Never accept caller-provided username, role, policy approval, callback token, or OAuth token.

A trusted adapter must pin `owner/repo/path/ref`, user/tenant, exact content digest, GitHub blob precondition and branch revision, unique operation marker, current approval and policy revisions, and a single-account idempotency ledger entry. Treat Pydantic structures as **interfaces** rather than proof of actual authenticated sources.

### Gate 2 — First-write reservation and atomic concurrency

The local `InjectedLedger.claim_new()` demonstrates a DynamoDB conditional `NEW -> RESERVED` transition tied to operation key, version, user, tenant, digest and expiry. Run its mock tests. In production, isolate the table in IAM, use strongly consistent reads, keep a tamper-evident audit and enforce an irreversible status transition. Two workers racing for the same operation may only have one successful first reservation. This does **not** atomically commit to GitHub.

**Do not wire the injected ledger directly to a live client** without the live dispatch-time protected authorization adapter. A successful mock claim never returns an execution permit.

### Gate 3 — GitHub write preconditions

GitHub REST `PUT /repos/{owner}/{repo}/contents/{path}` requires the existing blob `sha` for an update. The target branch and a unique operation marker should be pinned and validated. Keep base commit preconditions, commit provenance and branch protections under separate review. GitHub's REST contents API does not offer a general idempotency key that alone guarantees exactly-once commits. Sending a SHA-preconditioned update **again** can conflict or cause a distinct commit; never automatically retry an ambiguous write.

A more advanced Git Trees/Refs flow can build a deterministic commit and advance a branch only under reviewed fast-forward/branch-head preconditions, but its live behavior and authorization still require tests. `force=false` on a ref update is not an exact compare-and-swap of an expected branch HEAD; never claim it is.

### Gate 4 — Unknown-outcome recovery

Represent operation states: `NEW`, `RESERVED`, `IN_FLIGHT`, `UNKNOWN_OUTCOME`, `CONFIRMED`, `CANCELLED`. An ambiguous transport result moves the durable ledger to UNKNOWN_OUTCOME with no blind retry. The protected reconciler reads GitHub **using the same user-bound permission**, verifies exact repository/path/ref, branch lineage, intended file digest, unique commit marker, and verifiable commit provenance. A file-content match **alone** is insufficient. Absence of evidence or a conflicting branch means `MANUAL_REVIEW`, not permission to resend. Even a synthetic matching observation returns a **REVIEW_ONLY** receipt; a protected real adapter must authenticate and persist the outcome.

### Gate 5 — Negative security tests

Run:

```bash
python -m unittest tests.test_camcp72_idempotency -v
python -m unittest discover -s tests -q
python -m scripts.camcp72_idempotency_demo --out evidence/camcp72-offline.json
```

Demonstrate rejected role/repo/consent changes, `LOG_ONLY`, expired/current operation mismatch, repository path traversal, stale snapshots, duplicate/unknown claims, missing commit marker, fake commit provenance, and injection via `model_copy(update=...)`. The Lambda stub always returns `DENIED`.

### Gate 6 — Live DEV/STAGING acceptance (all NOT_RUN)

| Case | Required evidence |
|---|---|
| W01 | Fresh Entra/Graph + Cedar ENFORCE + exact repository allowlist |
| W02 | Real GitHub user-bound delegated access; separate reviewed write-capable target |
| W03 | Caller cannot supply role, tenant, approval or OAuth credentials |
| W04 | Concurrent DynamoDB first claim: exactly one winner |
| W05 | Claimed operation unavailable to duplicate SQS or workflow execution |
| W06 | GitHub update with exact current blob SHA and branch review |
| W07 | GitHub 409/conflict handled without second side effect |
| W08 | Inject drop-after-commit response; durable UNKNOWN_OUTCOME |
| W09 | Verified commit marker/lineage resolves exact outcome |
| W10 | Same content without marker does not certify success |
| W11 | Change file/branch/repo/argument digest: operation denied |
| W12 | Revoke approval/Entra/consent during queued retry |
| W13 | DynamoDB/S3 outage denies; no operation released |
| W14 | Unknown outcomes and orphaned S3 records reconciled without blind writes |
| W15 | Direct target invocation blocked by IAM and network egress |
| W16 | Audit/CloudTrail/GitHub evidence sanitized and correlated |
| W17 | Time-bound rollback, incident containment and reviewer signoff |
| W18 | Two-user, cross-tenant, and GitHub-native repository denial independently tested |

Keep all checks NOT_RUN until an authorized operator provides genuine time-stamped evidence. No source-level simulation constitutes live acceptance.

### Gate 7 — Architecture defense / rollback

Explain why a DynamoDB CAS claim isn't exactly-once GitHub execution, why an unchanged blob isn't a unique commit proof, why GitHub SHA checking can conflict with concurrent writers, and why an ambiguous timeout must not cause a retry. Prove direct-bypass IAM rejection and measured permission revocation before enabling GitHub writes. On incident, quarantine the write target / deny execution, **do not downgrade Cedar to LOG_ONLY**, preserve checkpoint/ledger evidence, and require an independently approved manual recovery.

## Source references

- GitHub contents REST: https://docs.github.com/en/rest/repos/contents
- GitHub reference API: https://docs.github.com/en/rest/git/refs
- DynamoDB conditional writes: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithItems.html
- DynamoDB multi-region caveat: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BestPractices_ImplementingVersionControl.html
