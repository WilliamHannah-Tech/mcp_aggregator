# CAMCP-9 — Source and Live-Readiness Handoff (CAMCP-75 through CAMCP-82)

| Story | Scope | Source checkpoint | Remaining live blocker |
|---|---|---|---|
| CAMCP-75 | Graph state / direct MCP bypass | Previous conversation reported offline test pass | Real dispatcher and authenticated source checks |
| CAMCP-76 | Model registry, data classification | Previous conversation reported offline test pass | AWS/GCP live model/Region/role/retention enforcement |
| CAMCP-77 | Bounded StateGraph source | Previous conversation reported mock builder tests | Actual LangGraph import/compile/invoke |
| CAMCP-78 | Provider recipes and isolation | Previous conversation reported offline tests | Pinned SDK clients, IAM and real inference |
| CAMCP-79 | Tool-call normalization and plan security | Previous conversation reported offline tests | Real MCP schema and dispatch-time Cedar/consent |
| CAMCP-80 | Telemetry, cost and cancellation | Previous conversation reported offline tests | Real conditional ledger, billing and usage meter |
| CAMCP-81 | Adversarial live acceptance | Jira remains To Do | 32 independently verified tests NOT_RUN |
| CAMCP-82 | Operator handbook and student defense | This standalone source delivered | 24 operator controls NOT_RUN, grade 0/100, independent security review |

**Important:** This handoff does not reproduce or re-test source packages from CAMCP-75 through CAMCP-80; they were not available in the current file runtime. Existing test totals referenced in conversation are historical, not a rerun in this deliverable. Install this package into the original cumulative repo, rerun the upstream suite, and then execute the real CAMCP-81 acceptance program before discussing epic closure.

## Artifact contents

- `src/operator_handoff.py`: strict 32-gate acceptance, 24 operator-control and 100-point student evidence schemas. Outputs `production_certified=false` even with synthetically passing refs.
- `scripts/camcp82_handoff.py`: create templates and structural review. No API, deployment, or cloud access.
- `tests/test_camcp82_handoff.py`: negative tests and evidence-structure checks.
- `evidence/camcp81-live-ledger.json`: all 32 gates NOT_RUN.
- `evidence/camcp82-operator-manifest.json`: all 24 controls NOT_RUN, student 0 points.
- `evidence/camcp82-review.json`: structural incomplete status (exit code 2).

## Local reproduction

```bash
cd camcp-82
export PYTHONPATH=.
python -m unittest discover -s tests -v
python -m scripts.camcp82_handoff --mode template-live --environment DEV --out evidence/camcp81-live-ledger.json
python -m scripts.camcp82_handoff --mode template-operator --environment DEV --out evidence/camcp82-operator-manifest.json
python -m scripts.camcp82_handoff --mode review --live-ledger evidence/camcp81-live-ledger.json --operator-manifest evidence/camcp82-operator-manifest.json --out evidence/camcp82-review.json
```

The last command intentionally exits **2**, because live acceptance has not been completed.

## Security release decision

**HOLD / NOT PRODUCTION CERTIFIED.** A real environment owner must demonstrate 32 live security checks with original trace/log evidence and 24 operator controls; an independent reviewer must validate signed artifacts and rollback. Human security approval—not the CLI—determines release.
