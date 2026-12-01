# CAMCP-54 — GitHub Remote MCP Tool Synchronization and Catalog Reconciliation

> SOURCE LAB ONLY. No AWS/GitHub/Entra resources are created or modified. No access or OAuth token is used. All supplied tool schemas and target observations are *synthetic* until independently collected, reviewed and approved.

## Learning objectives

1. Separate **AWS capability indexing** (`tools/list`, `prompts/list`, `resources/list`) from **enterprise authorization** (Agent II + current user/tenant OAuth binding).
2. Know the AgentCore `DEFAULT` vs `DYNAMIC` listing semantics, implicit vs explicit synchronization, pending-authorization states and static-schema restrictions.
3. Detect catalog drift, credential provider substitution, lost consent, stale approval, unauthorized optional headers and target lifecycle anomalies.
4. Produce auditable, sanitized, **REVIEW_ONLY** sync plans. Never treat an API 202 response or catalog comparison as end-to-end security proof.

## Architecture and operator invariant

```
GitHub remote MCP /readonly
   | observed tools/list (UNTRUSTED)
   v
AgentCore GatewayTarget DEFAULT listing
   | independently acquired, sanitized observation
   v
CAMCP-54 target state + credential association + CAMCP-51 catalog hash
   | current CAMCP-44 trust + CAMCP-45 OAuth receipt + CAMCP-47 binding
   v
  DRIFT / PENDING -> DENY, QUARANTINE, ALERT
  READY + EXACT MATCH -> REVIEW_REQUIRED; still no AWS sync or tool execution
   | IAM-isolated operator admission, reviewer evidence and current re-read
   v
Controlled SynchronizeGatewayTargets (NOT IMPLEMENTED IN THIS LAB)
   | inspect post-sync target and gateway catalog, compare again
   v
Explicit, separately approved Agent II + Cedar tool permission
```

**Critical:** AWS's implicit discovery on CreateGatewayTarget/UpdateGatewayTarget can already index previously unknown tools. This offline source contract **does not guarantee the Gateway itself is incapable of exposing new tools**. Before any live synchronization, the operator must deploy an independent Gateway/tool-execution default-deny policy that blocks unknown tools **even if they are indexed**, with negative tests through the real Gateway. Don't rely on an approval hash for runtime enforcement.

### AWS API behavior (verified against official AWS docs)

- `DEFAULT` mode automatically discovers and indexes capabilities at target creation and update. Explicit `SynchronizeGatewayTargets` refreshes capabilities for DEFAULT targets.
- `DYNAMIC` mode discovers capabilities at invocation and is *not compatible with 3-legged OAuth*.
- `CREATE_PENDING_AUTH`, `UPDATE_PENDING_AUTH`, `SYNCHRONIZE_PENDING_AUTH`: AWS forbids further synchronization, updates or deletes until authorization resolves.
- Targets with explicit `mcpToolSchema` cannot be synchronized until that schema is removed by a separately reviewed update.
- `SynchronizeGatewayTargets` request: `gatewayIdentifier` (Gateway ID, not ARN) and `targetIdList` (list). An HTTP 202 / `SYNCHRONIZING` is not successful catalog approval.
- The real AWS `GetGatewayTarget` response may include `authorizationData` with an OAuth authorization URL. **Never log or publish that URL**. This lab accepts only a boolean presence marker.

Sources:
- https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-target-MCPservers.html
- https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_SynchronizeGatewayTargets.html
- https://docs.aws.amazon.com/boto3/latest/reference/services/bedrock-agentcore-control/client/get_gateway_target.html

## Seven student gates

### Gate 01 — Review the trust boundary

Read `src/mcp_trust/github_catalog.py` and `src/mcp_trust/github_sync.py`. Explain why `ToolEvidence.read_only_hint` is descriptive input, not a permission. Pin `https://api.githubcopilot.com/mcp/readonly` and **do not enable GitHub write tools**.

### Gate 02 — Verify current approved catalog and source ownership

Use the existing CAMCP-44 strong-consistent, tenant-scoped registry reader; CAMCP-45 credential provider validation; CAMCP-47 target binding; CAMCP-51 independently approved tool hashes. Confirm the reviewer and change ticket through an IAM-isolated operator service. A Pydantic object or SHA-256 digest alone is **not approval evidence**.

### Gate 03 — Offline AgentCore state machine

Run:

```bash
python -m scripts.camcp54_sync_demo --out evidence/camcp54-offline.json
```

Identify pending consent, `READY`, static schema, and incompatible DYNAMIC listing. Students must distinguish administrative OAuth authorization used for synchronization from each employee's own GitHub consent at invocation.

### Gate 04 — Inject catalog drift and metadata substitution

```bash
python -m unittest tests.test_camcp54_sync -v
```

Test unexpected tool addition, removal, schema hash change, loss of read-only hint, altered provider ARN, wrong tenant/target/Gateway, and an unapproved optional header. All must block reconciliation and produce a sanitized reason, without a token or raw user identity.

### Gate 05 — Review sync request WITHOUT performing synchronization

The `REVIEW_REQUIRED` response can contain a **plan only**:

```json
{"gatewayIdentifier":"abc123456","targetIdList":["github_mcp"]}
```

`validate_sync_request_shape()` uses the locally installed botocore AgentCore model. Do not pass a synthetic fixture into a privileged AWS client. The lab provides **no `--apply` or network synchronization command**.

### Gate 06 — Live acceptance checklist (NOT_RUN)

An independently approved operator in the dev account must collect and verify all of the following, without exposing secrets:

- `L01` Verified AWS account/Region, Gateway ARN, existing target ownership, configured outbound provider and read-only endpoint
- `L02` IAM denies a student or Gateway runtime principal `SynchronizeGatewayTargets`, `UpdateGatewayTarget` and `CreateGatewayTarget`
- `L03` Guarded admin sees `CREATE_PENDING_AUTH`; no sync until 3LO completes (auth URLs redacted)
- `L04` Confirm admin consent for *catalog synchronization*, separately from each user's OAuth grant
- `L05` Capture live `tools/list` with protected collector; compare against independently approved schemas and explicitly reject new tools
- `L06` Confirm `DEFAULT` listing, no `mcpToolSchema`; verify SDK request and invoke sync with separately authenticated change-control admission
- `L07` Observe target transition, timeouts, errors and successful ready state; independently fetch post-sync catalog, diff again
- `L08` Confirm unknown newly indexed tool cannot be called through real Gateway even when discovery shows it (Agent II/Cedar deny)
- `L09` Two-user consent isolation and GitHub repository permissions through actual scoped invocations
- `L10` Rollback: quarantine target, revoke specific grant, restore approved catalog/policy, audit operator and re-test old tools

The above are *checklist items*, not completed tests. No source script claims AWS identity, OAuth consent or synchronization has been verified.

### Gate 07 — Security viva and rollback

Explain: (a) why a successful sync cannot authorize new tools, (b) why 3LO and DYNAMIC listing do not combine, (c) how you handle 3LO pending status, (d) why a static schema requires update before sync, (e) how to quarantine unknown tools **outside** the catalog service, (f) who can perform protected AWS sync, (g) the distinction between GitHub admin sync consent and end-user delegated consent, and (h) how you prevent OAuth authorization URLs and tokens entering evidence.

## Required student artifacts

Sanitized `evidence/camcp54-offline.json`, unit-test output, a signed-by-reviewer *external* change record, target and catalog snapshots (no authentication URLs/tokens), IAM negative evidence, approved tool inventory hash, and a rollback verification report. The signed review and live evidence are **NOT** generated by this package.

## Handoff

CAMCP-55: verified per-user GitHub OAuth association and consent. CAMCP-56: runtime tool/argument/repository enforcement. CAMCP-57: real negative security and resilience acceptance. CAMCP-58: final operator runbook and student defense.
