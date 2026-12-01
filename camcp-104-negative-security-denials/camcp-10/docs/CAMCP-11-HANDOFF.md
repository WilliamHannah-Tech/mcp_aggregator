# CAMCP-11 Initial Engineering Handoff

## Source status

The CAMCP-11 epic was verified in Jira. Eight child stories CAMCP-91–CAMCP-98 were created. This package adds tested offline foundational contracts, not a deployment or completion of all child stories.

| Component | Implemented offline | Still requires live acceptance |
|---|---|---|
| Pydantic action and policy boundary | Yes | Verified Entra JWT/JWKS, OAuth consent, Cedar authz at dispatch |
| E7–E9 data placement and inherited labels | Yes, contract | Actual network/model/storage/queue/export egress enforcement |
| Redaction-aware correlated audit | Yes, allowlisted fields | Genuine broker, tool, graph and principal correlation IDs |
| SHA-256 audit record chain | Yes, local | Independently signed roots, Object Lock/WORM and retention |
| Thirty-two pinned acceptance tests | Yes, metadata ledger | Actual DEV/STAGING tests with signed original evidence |
| Service-outage, cancellation, queue replay | Test plan only | SQS/DynamoDB/cloud fault-injection and idempotency proof |
| GitHub direct-MCP bypass | Fail-closed fixture flag | Separate enterprise-layer control or explicitly retained limitation |

Run from `camcp-10/`:

```bash
export PYTHONPATH=.
python -m unittest discover -s tests -q
python -m scripts.camcp11_demo offline --out evidence/camcp11-offline.json
python -m scripts.camcp11_demo review-live --ledger evidence/camcp11-live-ledger.json --out evidence/camcp11-readiness.json
```

A live-readiness exit code 2 is deliberate. Never change the local simulator to report production certification based on typed policy flags, JWT claim literals, self-supplied hash records or unconstrained test ledger PASS values. The older CAMCP-13–80 historical code is not in this package; this extends the actually available CAMCP-10/83–90 and CAMCP-81/82 source.
