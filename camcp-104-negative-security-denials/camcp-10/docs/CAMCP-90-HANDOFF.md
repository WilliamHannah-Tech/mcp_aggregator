# CAMCP-90 — Epic 10 handoff and release register

**Jira:** [CAMCP-10](https://theowaf.atlassian.net/browse/CAMCP-10) / [CAMCP-90](https://theowaf.atlassian.net/browse/CAMCP-90)  
**Handoff classification:** OFFLINE CONTRACT AND OPERATOR TRAINING COMPLETE; **LIVE ACCEPTANCE NOT RUN**.

| Story | Available deliverable | Outstanding live proof |
|---|---|---|
| CAMCP-83 | Per-task delegation intersection and broker source contracts | Actual delegated Entra/Cedar broker and atomic task quota at dispatch |
| CAMCP-84 | Revision-pinned read-only repository observation, digest binding | Actual GitHub MCP server, remote commit/blob and backend read/write denial |
| CAMCP-85 | Bounded risk candidate patterns and prompt-injection isolation | Live tool-response injection, source provenance, validated security findings |
| CAMCP-86 | NIST/CIS/SOC2 candidate relevance, `UNDETERMINED` and human review | Current framework control validity, auditor, deployed-environment evidence |
| CAMCP-87 | Bounded sequential three-stage orchestration and graph blueprint | Installed/pinned actual CrewAI, compiled/invoked real LangGraph and broker dispatch |
| CAMCP-88 | Thread-safe local budget ledger, hashed audit, retry and cancellation | Durable cross-worker and cross-run atomic quotas, provider usage reconciliation |
| CAMCP-89 | 32 offline adversarial probes and 32 locked DEV/STAGING gate definitions | All 32 actual DEV/STAGING security outcomes with original evidence and independent signoff |
| CAMCP-90 | Seven-gate operator lab, rollback, troubleshooting, 100-point defense, 24 controls | All 24 live operator controls, original reviewer authorization, independent release approval |

## Immediate operator sequence

1. **Merge complete source:** obtain historical CAMCP-13–80 repository from the actual code system. This archive extends only available CAMCP-81/82 and CAMCP-10–89 local worktrees. Rerun historical tests after integration. No earlier outputs are cryptographically attested by this document.
2. **Pin versions and deploy controlled environment:** install reviewed LangGraph/CrewAI/provider SDKs and integrate verified Entra/Cedar, readonly MCP and user-bound OAuth; satisfy operator controls O01–O16.
3. **Deploy durable metering:** implement and independently test transactional shared per-user/per-run/per-agent quotas and SQS replay; satisfy controls O17–O19.
4. **Run adversarial acceptance:** use `docs/CAMCP-89.md` and `docs/CAMCP-90-OPERATOR-HANDBOOK.md`, collect genuine remote logs, preserve immutable evidence, and fill live ledger S01–S32 with observed results.
5. **Conduct student assessment:** follow `docs/CAMCP-90-STUDENT-DEFENSE.md`. Numeric grades cannot waive critical failures or production holds.
6. **Verify safe logs, cancellation, rollback and reviews:** satisfy O20–O24 and obtain independent original Security/Identity/Cloud/FinOps/Compliance signoffs outside this structural checker.
7. **Release decision:** require governance owner to validate original evidence and issue separate authorization. The checker always sets `production_certified=false`.

## Outputs and commands

```bash
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m scripts.camcp89_acceptance simulate --out evidence/camcp89-offline.json
python -m scripts.camcp90_handoff review --live evidence/camcp89-live-ledger.json --operator evidence/camcp90-operator-manifest.json --defense evidence/camcp90-student-defense.json --out evidence/camcp90-review.json
```

The review exits **2** while reporting status, even when every self-entered field says PASS. Original evidence cannot be authenticated by this library, so a return code 0 would be misleading. For new environments, use `python -m scripts.camcp90_handoff init --environment DEV --live <new-file> --operator <new-file> --defense <new-file>` (replace placeholders with valid paths). Existing ledgers are not overwritten by init.

**Security hold:** keep CAMCP-10 and CAMCP-90 Jira status To Do pending the real integration, regression and independent signoff. Never claim that the demo repo security findings, offline simulation or evidence hashes prove production security or compliance.
