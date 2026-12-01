# CAMCP-36 — Authoritative Classification & Provenance

**Stage:** CAMCP-4 / Agent II; classification security contract (offline implementation).  
**Status:** Python source and unit tests completed; authentic registry and cloud execution **not deployed**.

## Mission

Implement source-verified E1–E9 labels across AI data transformations and multi-agent operations. A model cannot downgrade E9 to E1 by summarizing, paraphrasing, chunking, or transferring data to a different agent. When two sources are combined, their derived output inherits the *most restrictive* label. Unknown classification is **DENY**, not E1.

This lab does **not** declare a model-generated label to be authoritative. Catalog writes, approvals, audit history and service-to-service identity are future integration work.

## Prerequisites

- Complete CAMCP-35 strict input boundary and enum contracts.
- Understand E1–E9 ordering, approved policy catalog ownership, Pydantic v2 and how a data lineage DAG works.
- Read `src/agent_ii/classification.py` and `src/agent_ii/contract_boundary.py`.
- Use synthetic fixtures for the local lab; do not upload real E8/E9 documents to public development services.

## Classification rules

| Label | Allowed model routes | Additional requirement |
|---|---|---|
| E1–E6 | External, company cloud, company on-prem as otherwise permitted | Organization/user restrictions still apply |
| E7 | Company-managed cloud or company on-prem | Prohibit external FM |
| E8–E9 | Company on-prem only | Prohibit external/cloud inference and egress |
| Missing/unknown | None | Deny and investigate |

The resolver enforces these classification rules using the canonical CAMCP-4 routing table. It does **not** prove that network egress or model credentials are appropriately restricted. That is part of CAMCP-38/39/40/42.

## Data model and trusted source

`ClassificationRecord` includes tenant ID, resource ID, E1–E9 label, approved catalog authority, authority record reference, monotonic revision and zero or more parent resource references. This immutable validated *record* is meaningful only after it has been retrieved by an authenticated `RegistryReader` implementation.

Production `RegistryReader` MUST:

1. Authenticate to an approved catalog through a restricted service role, scoped by the **trusted** tenant ID (never the body of an MCP request).
2. Read the complete record and the authoritative lineage parent references. Don't accept client-supplied record JSON or parent lists as trusted evidence.
3. Enforce writer privileges, revision concurrency and append-only approval/audit history. Reject race conditions or missing parent records.
4. Use strongly consistent reads / transactional record publishing when serving a security authorization decision. If the catalog is stale, unavailable, or ambiguous, deny.
5. Never allow agents, queue messages, or LLMs to directly label their own outputs as lower classification.
6. Re-resolve and atomically verify every source revision before a derived record is committed; `classification_for_derived_record()` **prepares** a value and is not a transaction.

The current package implements a reader protocol and pure resolution, **not** the authenticated catalog or revision-pinned transaction.

## Seven student gates

### Gate 01 — Verify source and enum compatibility

Run `python -m unittest discover -s tests -v`; inspect `DataClassification`, `TrustedClassification` and canonical E7/E8/E9 route rules. Record test output without credentials.

### Gate 02 — Understand the catalog authority boundary

Inspect `ClassificationRecord`, `RegistryReader`, `ClassificationResolver`. Explain why a Pydantic instance is not a verified catalog record, why the tenant comes from the trusted principal, and why a SHA-256 digest does not authenticate its publisher.

### Gate 03 — Verify inherited classification

Run:

```bash
python -m scripts.camcp36_classification_demo --out evidence/camcp36-offline.json
```

The synthetic `generated-summary` reads E2 and E9 sources and inherits E9. Verify it offers only `COMPANY_ONPREM_LLM`.

### Gate 04 — Attempt a downgrade

Try a malicious catalog fixture with E1 child of E9 parent. It must raise `ClassificationDenied('UNAUTHORIZED_CLASSIFICATION_DOWNGRADE')`. Any downgrade workflow must be separately approved, authenticated and audited; none exists here.

### Gate 05 — Fail closed on provenance gaps

Test missing source, unknown label, unapproved authority, cross-tenant lookup, registry outage, lineage cycle, excessive depth and stale record revision. All deny.

### Gate 06 — Validate multi-agent propagation

Have Agent A consume E9. Agent B combine Agent A's output with E2 and produce an artifact. The artifact is E9, irrespective of how either agent describes it. Source IDs and parent revisions come from the trusted workflow/catalog layer, **not** an LLM response. A queued/async worker must independently resolve the classification before execution.

### Gate 07 — Architecture defense and evidence

Provide: a lineage DAG diagram, approved authority list, one safe derived record, one attempted downgrade, an outage-denial result, tenant-scoping result, E7/E8/E9 route matrix, sanitized report and a plan for real catalog adapter authorization. Be prepared to explain why label integrity is different from label authenticity and why physical egress controls are required.

## Acceptance matrix

| Scenario | Expected |
|---|---|
| E9 parent -> E9 derived output | ALLOW classification resolution; route remains on-prem-only |
| E9 parent -> E1 claimed summary | DENY downgrade |
| E2 + E9 merge | E9 |
| E7 alone | No external FM |
| E8/E9 alone | Only on-prem model route |
| Unlabeled source | DENY |
| Cross-tenant ancestor | DENY |
| Reader exception | DENY |
| Cyclic or excessive lineage | DENY |
| Missing revision freshness | DENY |

## Enforcement and delivery limitations

The lab's `ResolvedClassification.to_trusted_classification()` creates a typed value for the CAMCP-35 binder only inside a trusted process. Neither that type nor the lineage digest provides an unforgeable identity or provenance attestation across a service boundary. Use authenticated service calls and policy-approved registry reads. Never accept a serialized `TrustedClassification` from the client.

Even a correct `E9` decision does not prevent unauthorized network traffic. CAMCP-38 and CAMCP-42 must enforce actual provider IAM/network egress, while CAMCP-40 must reauthorize every Gateway and asynchronous tool path. Any policy denial must stop execution. The existing AgentCore/Cedar deployment remains unverified.

### Remaining live acceptance gates

- Deploy approved tenant-isolated catalog adapter with audited writer restrictions, transactionally protected revisions, and reliable source linkage.
- Run concurrent writes / version racing negative tests and cross-tenant isolation in AWS.
- Verify E7/E8/E9 actual provider and egress restrictions in AWS (not only offline route selection).
- Verify classification cannot be lowered by LangGraph/CrewAI or replayed SQS messages.
- Obtain independent security reviewer approval and preserve redacted evidence.

**Next:** CAMCP-37 organization, user, role, tool and capability policy intersection.
