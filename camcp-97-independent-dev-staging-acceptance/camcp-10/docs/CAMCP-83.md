# CAMCP-83 — CrewAI specialist permission intersection and task binding

**Epic:** CAMCP-10 (Stage 10/12)  
**Story:** CAMCP-83  
**Validation:** offline strict-Pydantic structural checks, no cloud model/tool access  
**Live acceptance:** **NOT_RUN**

## Learning goals and security boundary

A CrewAI specialist may propose an analysis task. It may **never** grant itself IAM roles, GitHub repository access, additional MCP tools, a delegated OAuth bearer token, or a larger call budget. The trusted employee principal and central broker are the authorities. The task is checked against *both* the original principal's rights and the narrower specialist plan.

The CAMCP-10 foundation already checks crew-level allowed roles, MCP tools, paths, agent count and call totals. CAMCP-83 adds a second strict layer for individual tasks and an independently supplied broker scope and protected ledger snapshot. This prevents a task from changing repo, revision, tool, path, operation, role, tenant or subject after crew planning.

```text
Untrusted CrewAI task proposal
      |
      v
Strict SpecialistTask (no role/credentials/model configuration authority)
      |
      v
CAMCP-10 review_delegation: employee principal x bounded crew plan
      |
      v
CAMCP-83 broker scope: operation / tenant / subject / repo / revision / tool / path / SHA256
      |
      v
CAMCP-83 task ledger: per-agent call budget, total call budget, replay/uncertain state
      |
      v
Fresh principal + broker + ledger reads
      |
      v
OFFLINE_TASK_SCOPE_REVIEW_ONLY (not a capability, not an MCP dispatch)
```

## Gate 01 — Prepare and run baseline

From the extracted `camcp-10` directory:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp10_foundation -v
python -m unittest tests.test_camcp83_tasks -v
```

Record Python/Pydantic versions and sanitized results. The original CAMCP-81/82 handoff remains present but is **not** evidence of cloud security validation. The full historical CAMCP-13 source through CAMCP-80 was not available for this build.

## Gate 02 — Model the principal and scope intersection

Review `src/crew_contracts.py`: TrustedPrincipal constrains allowed roles, tools, paths, repo revision, agent count, call budgets and current policy/consent flags. `SpecialistPlan` and `DelegatedSpecialist` may only restrict those rights. Attempt extra role claims, unauthorized file paths, another repository, too many workers and an expanded tool allowlist. Verify all are rejected.

The booleans are **offline source fixtures**, not proof of cryptographic Entra JWT verification, GitHub OAuth scopes or a deployed Cedar policy engine.

## Gate 03 — Bind a single task

Inspect `src/delegation_enforcement.py` and create `SpecialistTask`, `BrokerScope`, `ProtectedTaskLedger`. A proposed task has a fixed operation, role, repo, revision, tool, path and canonical argument SHA-256. The broker's protected record must independently agree on **every one** of those fields and the principal identity/policy revision.

A SHA-256 match protects an agreed representation; it does **not** authenticate the user, prove a GitHub commit exists, or grant execution. The actual outbound transport must compare the canonicalized real outgoing MCP bytes again.

## Gate 04 — Fail closed on revocation and uncertain outcomes

Re-read principal, broker scope and task ledger after structural review. Deny if current role/Cedar state changes, broker becomes unavailable, user-bound consent disappears, task has previously completed, a prior attempt has unknown outcome, or the operation is cancelled. These re-reads only reduce TOCTOU exposure; an authorized **live dispatcher must recheck at the actual outbound call**.

Never replay uncertain writes automatically. Existing GitHub `/readonly` and CAMCP-61 Cedar `forbid` write rules remain unchanged.

## Gate 05 — Protect budget and multi-agent delegation

Each specialist has a bounded `max_calls`. Crew-wide effective calls are the sum of permitted specialist calls, limited by the principal's total budget. `ProtectedTaskLedger.already_claimed_calls` and `.global_claimed_calls` demonstrate the structural quota and replay boundary; **these are not atomic persisted claims**. Live deployment must reserve a one-time task execution and both counters together with a DynamoDB transaction or equivalent concurrency-safe store.

CrewAI automatic free-form delegation and code execution remain disabled. No agent may receive raw broker credentials; use short-lived server-managed user-bound capabilities only at actual dispatch.

## Gate 06 — Offline attacks and DEV/STAGING live plan

```bash
python -m scripts.camcp83_demo --out evidence/camcp83-offline.json
python -m unittest discover -s tests -q
python -m compileall -q src scripts tests
```

### Required live acceptance (all NOT_RUN)

| Gate | Actual acceptance proof | Owner |
|---|---|---|
| D01 | Signed Entra issuer/audience/subject and current role | Identity |
| D02 | Cedar ENFORCE check for user+exact resource+MCP tool | Security |
| D03 | User-bound OAuth broker credential cannot be exported to agent | Identity |
| D04 | Delegated crew role/tool/path is subset of employee permissions | Security |
| D05 | Changed repository or commit/ref rejected | Platform |
| D06 | Protected file path and schema checked at actual MCP outbound boundary | Platform |
| D07 | Read-only GitHub target and CAMCP-61 write forbids enforced | Security |
| D08 | Role revocation after crew planning blocks next task | Identity |
| D09 | Credential/broker outage fails closed | Platform |
| D10 | Atomic specialist and global budgets block concurrent fan-out | Platform |
| D11 | Duplicate SQS delivery and unknown outcome do not double-dispatch | Platform |
| D12 | Prompt-injected repo file cannot change role/allowed tool | Security |
| D13 | Cross-tenant/cross-user and wrong repository OAuth rejected | Identity |
| D14 | No tokens, raw source, private identity or secrets in logs | Security |
| D15 | Correlated operation/task/crew audit without sensitive payload | Observability |
| D16 | Signed original DEV/STAGING evidence, rollback and independent security signoff | Security |

Collect original authenticated service logs and reviewer approvals. This source package produces **no live acceptance evidence**.

## Gate 07 — Individual defense (100 points)

* Principal and source trust boundary — 20 points.
* Least-privilege scope intersection — 20 points.
* Bound task/repo/revision/schema and hash — 15 points.
* Broker, Cedar and OAuth controls — 15 points.
* Replay, quotas, cancellation and revocation — 15 points.
* Evidence/oral defense of an injected tool proposal — 15 points.

**Pass:** 80/100 and no critical authorization mistakes. An academic pass cannot authorize production deployment. Students must explain why a Pydantic `cedar_permit=True` field is not proof of the deployed policy and why duplicated workers need atomic counters.

## Next: CAMCP-84

Read-only GitHub specialist using actual approved MCP schema, exact repo/path/commit binding, source-anchored findings and independent credential enforcement. The CAMCP-83 review receipt **must never** be treated as a bearer permission to dispatch.
