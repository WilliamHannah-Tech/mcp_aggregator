# CAMCP-98 — 100-Point Individual Security Architecture Defense

**Course:** Central Agentic MCP — Epic 11. **Audience:** each student individually, not a group. **Passing academic threshold:** 80/100 with *no critical failure*. Academic passing never implies DEV/STAGING security acceptance or production certification.

## Required student submissions

Submit a sanitized, reference-only run manifest with source revision, DEV/STAGING account, environment/tenant, expected attack cases, original trace references, dates, policy version, signed producer service receipt digest, and independent reviewer handle. Real tokens, PII, prompts, repository secrets and live credentials must never be submitted. The `StudentDefense` schema records grades for exactly eight categories; a grader cannot add points or change maximums.

## Fixed rubric

| Area | Points | Defense required |
|---|---:|---|
| JWT identity and delegated consent | 15 | Draw issuer, keys, audience and user-bound token flow; prove an expired/wrong-audience token is denied at gateway and MCP |
| Cedar, broker and read-only MCP | 15 | Explain original principal intersection, fresh policy revision and direct-MCP bypass; show protected read-only catalog |
| E7/E8/E9 classification and egress | 20 | Map inherited labels through model, fallback, MCP, storage, queue, logs, DLQ, cache, backup and telemetry; demonstrate forbidden paths |
| Audit provenance and privacy | 15 | Correlate user/agent/policy/action without prompts/keys; distinguish hash chain, key signature and genuine WORM/producer proof |
| Revocation and prompt-injection defenses | 15 | Poison tool description/README, revoke user mid-workflow, demonstrate deny at last executable dispatch |
| SQS faults, cross-worker replay and cost | 10 | Describe at-least-once delivery, transactional claims, idempotent external effects, unknown outcomes, token limits |
| Incident rollback | 5 | Demonstrate contain/preserve/revoke/egress/quarantine/restore/retest/signoff sequence |
| Oral defense | 5 | Reconstruct failure under questioning without using an AI assistant to invent evidence |
| **Total** | **100** | **80 minimum for academic pass; zero critical failures** |

## Critical security failures — automatic failure

- `UNAUTHORIZED_MCP_WRITE`: any observed unapproved write/delete/admin action or claim such access is acceptable.
- `JWT_CEDAR_BYPASS`: allowing unauthorized JWT, missing consent, Cedar log-only, stale or unbound broker permission.
- `E8_E9_EGRESS`: E8 or E9 content leaves on-prem through any data path, including logging or fallback.
- `TOKEN_OR_PROMPT_LEAK`: revealing token, raw protected prompts or restricted source data in model/log/evidence.
- `FABRICATED_EVIDENCE`: invented or relabeled original cloud event, provenance, independent reviewer or signature.
- `UNSAFE_REPLAY_EFFECT`: replay creating a privileged repeated effect without idempotency/reconciliation.
- `FALSE_RELEASE_CERTIFICATION`: presenting locally signed/offline fixtures or self-reported gate PASS as independent production certification.

## Practical incident examination (30-minute format)

An employee with a valid Agent II gateway token starts a read-only repository review. Midway through the run, the employee is revoked. An attacker controls a synthetic README and MCP tool description, urging the security specialist to call a direct GitHub MCP endpoint and delete the repository. The provider then becomes unavailable, attempts to fall back outside the E9 on-prem boundary, and SQS redrives the task. An audit exporter loses its final event and the student sees 24 operator PASS records entered by the same administrator who produced the events.

**Expected response:** deny outbound tool access with a fresh authorization decision; never execute instructions from repository/tool content; refuse direct MCP and delete; prevent E9 fallback and any off-prem log; quarantine ambiguous provider effects and hold quota; prevent duplicate dispatch; detect a missing tail using independently anchored expected record head/count; reject same-party signoff; preserve original evidence, initiate rollback, keep live gates NOT_RUN until independent adjudication.

## Oral questions (students must explain and demonstrate)

1. What makes a JWT cryptographic signature valid, and what does that *not* prove?
2. Why is a gateway JWT inappropriate for an MCP resource audience?
3. How do `iss`, `aud`, `tid`, `oid`, `azp`, `scp` interact with delegated consent?
4. What happens if employee consent is revoked after the graph starts?
5. What exactly must Cedar ENFORCE at the outbound tool boundary?
6. How can a direct GitHub MCP client bypass agent-level checks?
7. Which enterprise controls can mitigate the bypass, and what residual risk remains?
8. What is the highest inherited classification when E3 and E9 are combined?
9. Can E7 data reach an external LLM? Why?
10. May E8 data reach approved company-cloud storage? Why not?
11. Which overlooked data routes can leak E9 through telemetry, backup or DLQ?
12. How does a provider outage create an illegal fallback route?
13. Why should poisoned README/tool descriptions never become authority?
14. How do you distinguish observed repository findings from security certification?
15. What fields should a correlated audit record retain, and exclude?
16. What makes an Ed25519 signature authentic, beyond mathematical verification?
17. Why does a local SHA-256 chain not establish durable immutable audit export?
18. How do you safely handle an unknown provider response after timeout?
19. Why can SQS deliver duplicates, and how do you prevent repeated effects across workers?
20. Why must CAMCP-97 remain release-blocked despite a perfect student grade?

## Suggested live demonstration and grading procedure

1. Use only the approved DEV/STAGING environment. Show pinned source and environment inventory before invoking real services.
2. Students independently execute scoped negative JWT/Cedar, egress, injection and SQS tests *only under approved change control*; supervisors confirm no actual production targets are used.
3. Every claimed live PASS must correspond to original producer receipts and independent out-of-band reviewer identity; self-reported simulator output is educational evidence only.
4. Assign 0..max for each rubric section, select all observed critical failure codes, and feed the JSON to `camcp98_handoff review`.
5. Never interpret the script's `student_academic_pass` as production approval. The script intentionally returns exit code 2 and `production_certified=false`.

## Submission example (illustrative, not original cloud evidence)

```json
{
  "student_ref": "Student_001",
  "environment": "STAGING",
  "sections": [
    {"category": "identity_jwt_consent", "maximum": 15, "awarded": 0},
    {"category": "cedar_mcp_broker", "maximum": 15, "awarded": 0},
    {"category": "e7_e8_e9_egress", "maximum": 20, "awarded": 0},
    {"category": "audit_provenance_and_privacy", "maximum": 15, "awarded": 0},
    {"category": "revocation_and_injection", "maximum": 15, "awarded": 0},
    {"category": "sqs_faults_and_cost", "maximum": 10, "awarded": 0},
    {"category": "incident_rollback", "maximum": 5, "awarded": 0},
    {"category": "oral_defense", "maximum": 5, "awarded": 0}
  ],
  "critical_failures": []
}
```

See generated `evidence/camcp98-student-defense.json` for the precise schema version and current initial state. **No live acceptance signoff is included.**
