# CAMCP-63 — AgentCore Gateway Cedar ENFORCE Rollout

**Delivery: offline-only, review-only request compiler. No AWS resource was created, modified, inspected or tested. A successful synthetic preview is NOT Cedar schema validation, deployment approval, or an executed security decision.**

## Mission and prerequisites

Build a defensible transition from a reviewed Cedar policy pack (CAMCP-61) and atomic approval model (CAMCP-62) to a real AgentCore policy engine that enforces decisions at the Gateway. Required: CAMCP-2 verified Entra JWT and current role/revocation source; CAMCP-43/44 protected registry; CAMCP-47 target association; CAMCP-51 pinned tool catalog; CAMCP-59/60 exact role and resource context; CAMCP-61 Cedar source; CAMCP-62 approval obligations. GitHub `/mcp/readonly` remains read-only and CAMCP-61 forbids write operations; **do not relax these controls to demonstrate a write**.

### Read this distinction first

- A **Gateway engine** in `LOG_ONLY` evaluates policies but **does not block calls**, even if a policy itself is ACTIVE.
- A **policy** in `LOG_ONLY` mode is a different concept. Test the engine's effective mode, not merely the individual policy's status.
- An `ENFORCE` setting is necessary but not sufficient: the IAM roles, active reviewed policies, Gateway schema, current user and tool context, target bypass restrictions, and actual negative calls must all be verified.
- `bedrock-agentcore:UpdateGateway` can change `ENFORCE` to `LOG_ONLY` or remove the engine entirely. AWS has no field-specific condition to prevent this. Restrict it to a dedicated release principal and audit updates.

## Architecture

`Verified Entra JWT → AgentCore Gateway → policyEngineConfiguration(arn, ENFORCE) → Cedar principal/action/Gateway resource + context.input → approved target → GitHub, with independent repository and identity authorization at actual dispatch.`

The `GatewaySnapshot`, `RolloutEvidence`, and `RolloutIntent` classes represent **trusted adapter projections**, NOT proof of AWS identity, human approval, signed evidence, or completed security gates. A local digest is not an authorization token or signed attestation. `compile_enforce_plan` constructs a small SDK-shaped `UpdateGateway` preview only. **There is no `--apply` command or `update_gateway()` call.**

## Seven gates

### Gate 01 — Confirm real identity, target and engine configuration

In an independently approved development account, obtain `GetGateway` with authorized read-only credentials. Confirm Gateway ID, ARN, account, Region, current IAM execution role, JWT authorizer, approved target names and exact tool catalog. Confirm real `policyEngineArn` and engine ID are distinct, and that the Gateway and engine belong to the same AWS account and Region. Store only sanitized evidence references. No raw Entra tokens, GitHub authorization URLs or secret headers.

### Gate 02 — Validate Cedar source and live schema

Review CAMCP-61 policy source and the actual schema generated from the current Gateway MCP tool manifest. Confirm the exact `Target___Tool` names and **actual** `context.input` fields. Use AWS validation with `FAIL_ON_ANY_FINDINGS`; document zero schema and semantic findings. If a forbid generates a semantic finding, resolve it through policy review; do not bypass validation with `IGNORE_ALL_FINDINGS`. Inspect the generated policy pack digest and active policy modes. The local generator itself has not parsed the Cedar language or verified the actual AWS schema.

### Gate 03 — Observe LOG_ONLY without trusting it

Associate the reviewed engine in `LOG_ONLY` through a separately approved administrative workflow. Capture an explicit positive canary and negative canary for the exact employee/target/tool/repository/path/ref. Verify that evaluation telemetry reflects correct proposed permit/deny for both. `LOG_ONLY` does not stop a denied tool call; do not interpret a completed call as successful enforcement. Ensure the Gateway execution role has the necessary policy-engine read and authorization permissions (`GetPolicyEngine`, `AuthorizeAction`, `PartiallyAuthorizeActions`), scoped appropriately. Record sanitized CloudWatch/X-Ray references, not OAuth tokens.

### Gate 04 — Review release and rollback

Independent security reviewer validates policy digest, catalog digest and approved release ticket; confirm canary and bypass-denial evidence, current approval expiry, signed evidence in the organization's real attestation store, IAM separation, and a tested rollback procedure. Prevent `bedrock-agentcore:UpdateGateway` access from application/user/agent principals. Rollback is a privileged emergency action that may deliberately reduce policy protection; prefer isolating or disabling traffic while restoring a known-good **ENFORCE** policy pack rather than leaving traffic in `LOG_ONLY`.

### Gate 05 — Run offline compiler and adversarial tests

From `camcp-13`:

```bash
python -m unittest tests.test_camcp63_rollout -v
python -m unittest discover -s tests -q
python -m scripts.camcp63_enforce_demo --out evidence/camcp63-offline.json
```

The example snapshot, IAM role, receipts and evidence references are synthetic. `validate_sdk_shape()` checks botocore request structure only. `aws_update_request` and `rollback_request` are **not complete operational runbooks**: a production administrative adapter must re-fetch **all** live Gateway configuration (including protocol, authorizer configuration, interceptors, error settings and other fields), compare against an approved baseline, preserve unchanged fields, confirm no concurrent update, and only then form the full update. Never blindly apply the compact previews. The current package intentionally does not include such an adapter.

### Gate 06 — Controlled ENFORCE canary (NOT_RUN)

Only after Gates 1–4 are genuinely verified in a dedicated DEV/STAGING environment should the security owner approve an actual Gateway update. Observe status until ready; verify `GetGateway.policyEngineConfiguration.arn` and `.mode == ENFORCE`. Test: (1) approved exact repository read succeeds, (2) Reader write denied, (3) Developer unauthorized repo/path/ref denied, (4) Admin delete denied while CAMCP-61 forbids it, (5) unapproved target/tool denied even after sync drift, (6) revoked user/consent denied, (7) policy-engine permission or service outage fails closed, (8) direct target API and SQS retry cannot bypass current authorization. Recheck exact actor/arguments and user-bound OAuth at dispatch. Measure revocation latency, attach sanitized AWS evidence and independent reviewer.

### Gate 07 — Individual defense, rollback and release handoff

Students defend why an engine in `LOG_ONLY` is insecure despite ACTIVE policies; why target-level IAM/direct invocation must be separately denied; why `UpdateGateway` must be privileged; why actual runtime enforcement and queue worker checks supplement Cedar; why approving a write in CAMCP-62 does not override CAMCP-61's explicit forbids or GitHub's `/readonly` endpoint. Present a fail-closed operational procedure for policy-engine outages and an emergency rollback with traffic isolation, not a silent downgrade to unprotected `LOG_ONLY`. Submit source/test evidence plus a separate `NOT_RUN` live matrix; never mark a synthetic event as AWS validation.

## Operator live acceptance matrix (all NOT_RUN)

| ID | Live gate |
|---|---|
| E01 | Verified Gateway, target and policy engine ARNs, account, Region, execution IAM role |
| E02 | Actual Gateway tool schema and Cedar source validate with zero findings |
| E03 | All expected policies ACTIVE and version/policy digest approved |
| E04 | Gateway execution role has least privilege for policy-engine APIs |
| E05 | Engine attached in LOG_ONLY; positive canary logs expected allow |
| E06 | LOG_ONLY negative canary logs expected deny (not enforce) |
| E07 | Separate release role and independently signed approval verified |
| E08 | `UpdateGateway` cannot be called from user/agent/Gateway runtime role |
| E09 | All non-policy Gateway configuration preserved during mode change |
| E10 | Actual Gateway in ENFORCE, independently read back |
| E11 | Approved read returns success for correct user/repository/path/ref |
| E12 | Role, repository, path/ref, write and unknown-tool denials proven live |
| E13 | Dynamic catalog drift does not expose unapproved tools |
| E14 | Policy engine outage and IAM denial block execution |
| E15 | Direct target and async/SQS invocation cannot bypass policy/revocation |
| E16 | Credential isolation, OAuth revocation and no service fallback proven |
| E17 | Measured audit/revocation latency and sanitized evidence reviewed |
| E18 | Rollback, traffic containment, monitoring and on-call ownership exercised |

**All eighteen E01–E18 are unexecuted in this source delivery.** Complete them only in the authorized development account and have a second reviewer verify actual AWS results. Next: CAMCP-64 adds robust policy-outage and execution-time reauthorization interfaces; CAMCP-65/66 deliver adversarial acceptance and operator defense.

## References

- [AWS policy enforcement modes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html)
- [AWS update existing Gateway with Policy Engine](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/update-gateway-with-policy.html)
- [AWS Policy Engine IAM permissions](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-permissions.html)
- [AWS Gateway policy modes and testing](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-test-a-policy.html)
