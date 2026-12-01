# CAMCP-82 — LangGraph/LangChain Operator Handbook & Individual Defense

Standalone offline deliverable for [CAMCP-82](https://theowaf.atlassian.net/browse/CAMCP-82), parent CAMCP-9. Includes seven-gate operator lab, 100-point student defense, 32 CAMCP-81 live test placeholders, 24 operator controls, strict evidence checker, and local negative tests.

**Not cumulative:** previous CAMCP-80 code archive is unavailable in the current runtime. This package must be merged into the main `camcp-13` repository before claiming upstream regression or live runtime acceptance. No AWS/GCP/GitHub/MCP/LLM calls or deployments performed. All 56 acceptance checks are NOT_RUN.

Read `docs/CAMCP-82-OPERATOR-HANDBOOK.md`, `docs/CAMCP-82-STUDENT-DEFENSE.md` and `docs/CAMCP-82-HANDOFF.md` first.

```bash
export PYTHONPATH=.
python -m unittest discover -s tests -v
python -m scripts.camcp82_handoff --mode review --live-ledger evidence/camcp81-live-ledger.json --operator-manifest evidence/camcp82-operator-manifest.json --out evidence/camcp82-review.json
```

Expected review exit code: **2**, incomplete. A fully populated ledger is only structural review, never a production security certificate.
