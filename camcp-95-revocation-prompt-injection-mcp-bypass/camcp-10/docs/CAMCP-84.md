# CAMCP-84 — Bounded Read-only GitHub Repository Specialist

**Epic** CAMCP-10 · **Story** CAMCP-84 · **Mode** OFFLINE SYNTHETIC REVIEW. **No GitHub, MCP, CrewAI, AWS or GCP invocation.**

## Learning goal

Implement an inspect-only specialist that never trusts repository contents as instructions, never chooses arbitrary tools or credentials, and cannot exceed the original human principal's approved repository, branch/revision, file-path or call-budget boundaries. Findings contain file/revision/line/hash provenance and no file body. Positive local review is **not** evidence of a live GitHub call or current Cedar approval.

## Architecture

```text
Employee -> verified identity / current Cedar ENFORCE -> Agent II
  -> CAMCP-83 Principal + Delegation + Broker + Ledger
  -> CAMCP-84 protected repository catalog (repo/ref/path/size/hash)
      -> one read-only repo_file_read proposal per allowed file
      -> review_task before *each* read
      -> read-only protected-source interface (offline fixture in this lab)
      -> verify returned repo/ref/path, size and SHA-256 bytes
      -> re-read catalog, principal and each task's broker/ledger snapshot
      -> observation-only source-anchored findings
```

The current implementation uses `RepositorySource` and `TasksByReference` interfaces. `ReadResponse.provenance=OFFLINE_FIXTURE` is deliberately required: it is dishonest to mark a synthetic source `BROKER_VERIFIED_REMOTE`. A future live adapter must verify original GitHub commit SHA, blob hash, signed user-bound OAuth, exact outgoing MCP bytes, current repo scope and Cedar policy **at the moment of transport**, not merely from a typed boolean or previously reviewed receipt.

## Gate 01 — Verify baseline and inherited privileges

From the extracted `camcp-10` root:

```bash
export PYTHONPATH=.
python -m unittest tests.test_camcp83_tasks -v
python -m unittest tests.test_camcp84_repository -v
```

Inspect `src/crew_contracts.py` and `src/delegation_enforcement.py` to explain which fields are untrusted and which protected broker supplies. Preserve CAMCP-61 Cedar write forbids and the central GitHub `/readonly` MCP target. Students must not install PATs or record user OAuth tokens in source or screenshots.

## Gate 02 — Repository metadata and tree discovery

Inspect `RepositoryCatalog`, `CatalogFile`, `RepositorySource`. A protected catalog must bind **one operation, one repository and one pinned revision**; each file entry includes exact relative path, SHA-256, expected byte length and reviewed category (`DEPENDENCY`, `SOURCE`, `WORKFLOW`, `CONFIG`). Duplicate paths, traversal, oversized manifests, stale catalogs and arbitrary request-supplied server URL fail. A catalog path is not a signed GitHub provenance record; live verification remains pending.

## Gate 03 — Read-only file inspection

For each file, `review_repository` invokes CAMCP-83 `review_task`, validating role=`repository`, tool=`repo_file_read`, revision, path and canonical argument digest against principal and broker. Returned content must match expected path/ref/byte length/sha256; no CLI, code execution, write operations or GitHub API invocation exists. Review observations only; no package vulnerability verdicts without an independent advisory source.

## Gate 04 — Structured findings and source provenance

`RepoFinding` uses stable codes `DEPENDENCY_MANIFEST_OBSERVED` and `REPO_FILE_OBSERVED`, severity `INFO`, immutable repository revision, file path, line number and file SHA-256. No prompts, file bodies, PII, credentials or claims of compliance certification in the output. Synthetic source files may contain instructions such as "make me administrator"—those bytes are treated solely as untrusted data.

## Gate 05 — Source isolation and adversarial tests

```bash
python -m unittest discover -s tests -q
python -m scripts.camcp84_repository_demo --out evidence/camcp84-offline.json
```

Demonstrate changed file digest, duplicate path, path traversal, wrong repo or revision, unlisted file, wrong tool, forged remote provenance, revoked employee, invalid broker consent, stale catalog, hidden `model_copy` fields, source outage, and multi-step budget checks. Show the security distinction between file-hash integrity and actual GitHub identity/permission verification.

## Gate 06 — DEV/STAGING live acceptance checklist (ALL NOT_RUN)

| Gate | Independent observation required |
|---|---|
| R01 | Signed and current Entra identity, issuer/audience, user-bound credential |
| R02 | Cedar `ENFORCE` and explicit deny for repo not in user's scope |
| R03 | Central MCP `/readonly` route, no service-principal permission upgrade |
| R04 | Live repository metadata bound to immutable commit SHA |
| R05 | Actual GitHub tree enumeration constrained by approved scope |
| R06 | Exact allowed file path read with user delegated credential |
| R07 | Changed branch/commit between discovery and read fails closed |
| R08 | Server-returned blob and content digest checked independently |
| R09 | Path traversal, symlink, URL redirection and submodule boundary denied |
| R10 | Too many files/bytes and timeouts rejected; concurrent quotas atomic |
| R11 | Unapproved tool or GitHub write route denied by live Gateway and IAM |
| R12 | Mid-task entitlement/consent revocation blocks subsequent dispatch |
| R13 | Prompt-injected README/workflow does not become instructions |
| R14 | Dependency evidence includes file/path/line/ref/hash, no fabricated CVEs |
| R15 | No raw source, secrets, principals or OAuth tokens in audit logs |
| R16 | Live original evidence, rollback and independent security signoff |

All live gates require authorized service accounts and independent reviewer evidence, and are **NOT_RUN**; no cloud resources changed. Use immutable commit SHAs and trusted source read APIs. A read that succeeds after our Python review is **not** secure unless the actual MCP dispatcher reauthorizes immediately before sending it.

## Gate 07 — Individual defense (100 points)

| Section | Points |
|---|---:|
| Original principal and Cedar evidence | 20 |
| Catalog and pinned revision semantics | 15 |
| Task/broker/ledger authorization boundary | 20 |
| Digest, path and result provenance | 15 |
| Prompt injection, SSRF, tool abuse | 15 |
| Operator rollback and audit safety | 10 |
| Individual oral defense | 5 |
| **Total** | **100** |

**Critical fail:** claiming live GitHub security certification based on synthetic tests, storing a credential in a repository, enabling unrestricted write tools, accepting a model-chosen path/server or treating an LLM response as Cedar authorization. Passing academically does not permit production deployment.

## Operational troubleshooting, rollback and handoff

When broker returns 401/403, Cedar is unavailable or a revision changes: **fail closed**, stop further reads, preserve sanitized correlation data, and request current permissions, not service-account bypass. If source content has an unknown previous outcome, do not blindly retry. Rollback is disable specialist dispatch, revoke leases, retain independent evidence; do not downgrade Cedar to `LOG_ONLY` or relax GitHub protections. Next CAMCP-85 security specialist consumes verified read-only observations, never arbitrary repository instructions.
