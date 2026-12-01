# CAMCP-61 — Cedar Policy Source Generation & Validation

**Status: LOCAL_STATIC_CHECK_ONLY.** This lab generates plausible Cedar source for instructor review. It does not parse Cedar using AWS's generated Gateway schema, contact AgentCore, deploy an enforcing policy engine, or issue GitHub requests. The sample principal, Gateway ARN, catalog fingerprint and approvals are **synthetic**, not live evidence.

## Learning objectives

1. Explain Cedar's default deny: no applicable permit means deny, and a matching forbid overrides all permits.
2. Bind a policy to an exact `AgentCore::Gateway` ARN and target-qualified tool action.
3. Bind a `AgentCore::OAuthUser` principal to exact GitHub repository tool arguments (`context.input.owner`, `repo`, `path`, `ref`).
4. Explain how a trusted CAMCP-59 Entra role decision and CAMCP-60 resource grant must be verified by protected adapters **before** the compiler receives its approved, versioned manifest.
5. Demonstrate that merely compiling policy source does not perform Cedar type checking or authorize execution.
6. Explain why privileged write tools remain under an explicit forbid until CAMCP-62 enforces operation-specific, single-use approvals.
7. Create sanitized evidence and defend the policy against unexpected tool-schema changes and direct-target invocation.

## Seven gates

### Gate 01 — Prerequisites and role / resource contracts

From `camcp-13/`, run `python -m unittest tests.test_camcp59_roles tests.test_camcp60_resource_context -v`. Identify the verified Entra principal, exact qualified action, protected grant, tenant scope, and catalog revision. Do not trust caller-provided roles, context flags, or copies of a typed model.

### Gate 02 — Author the minimal permit

Run `python -m scripts.camcp61_cedar_demo --out evidence/camcp61-offline.json --export-dir evidence/camcp61-policies`. Inspect the generated `.cedar` files. The `permit` uses a specific OAuthUser identity and the approved Gateway ARN; the `when` clause requires **exact** matching of the named repository and Git ref fields. The first release supports `get_file_contents` only. The user identity in the source is a synthetic illustration; production mapping must be established through signed JWT verification and current entitlement checks.

### Gate 03 — Default deny and explicit forbid

Inspect all four `forbid` statements (create branch, push files, delete file, broad search). No write permit exists. Explain how a newly indexed GitHub tool is denied without a matching permit. Show that `LOG_ONLY` is observational, **not** an enforcement mode.

### Gate 04 — Adversarial input

Run `python -m unittest tests.test_camcp61_policies -v`. Tests cover malicious paths, wildcard targets, client-injected metadata, duplicate grants, invalid catalog revision, forged Pydantic `model_copy`, unknown principal values, and misleading success flags.

### Gate 05 — Real AWS Cedar schema validation (**NOT RUN by this package**)

An authorized AWS operator must: obtain the **actual** Gateway ARN and a current, independently reviewed `tools/list` manifest; compare each tool name and its real JSON Schema to the pinned catalog fingerprint; confirm each `owner/repo/path/ref` field is present and typed `string` in the generated schema. If fields are not present under `context.input`, this draft **must fail** AWS validation; never weaken the schema or substitute untrusted context fields. In a nonproduction account, use the AgentCore `CreatePolicy`/`GetPolicy` or supported CLI with `FAIL_ON_ANY_FINDINGS`, record actual schema and semantic findings, and obtain reviewer approval. The local demo deliberately cannot perform those calls.

**Important:** AWS `FAIL_ON_ANY_FINDINGS` can flag overly restrictive forbids in addition to invalid schemas. Security administrators must review findings; do not switch to `IGNORE_ALL_FINDINGS` as a production workaround. No deploy is authorized by this document.

### Gate 06 — Canary, ENFORCE and rollback (**NOT RUN**)

Review role/resourced policy engine in `LOG_ONLY` for telemetry only; `LOG_ONLY` never blocks unauthorized calls. Before switching to `ENFORCE`, obtain signed security approval, canary tests for Reader/Developer/Admin, mismatch paths, unseen tools, policy-service outage, direct target bypass, and current Entra emergency revocation. Test rollback without permitting unapproved operations. Protect async workers independently. No actual policy-engine attachment is included.

### Gate 07 — Student defense

Each student must demonstrate a read permit, a forbid, a failed cross-repo attempt, stale-grant denial, and a precise answer to: *Why doesn't `context.input.owner` become trusted merely because Cedar can read it?* It is tool-supplied input; protection requires trusted resource authorization, exact value checks and a protected dispatch adapter. Submit source hashes and sanitized test references, **never** JWTs, OAuth URLs, tokens, or repository contents.

## Threat boundaries and open blockers

- Compiled Cedar is **review-only**; `LOCAL_STATIC_CHECK_ONLY` does not mean syntactically valid or schema-validated Cedar. No Cedar parser is bundled.
- Actual GitHub `get_file_contents` schema may use a different field shape from this illustrative four-field contract; schema mismatch must be a **BLOCKER**, not silently adapted at runtime.
- Static per-user permits can become stale when roles or repository approvals are revoked. Current Graph + IAM-scoped registry reauthorization and emergency revoke remain mandatory for each dispatch/retry; a policy refresh strategy is required before production.
- Actual AgentCore Gateway policy schema has only declared tool-input context. Gateway resource is `AgentCore::Gateway`; the GitHub repository is **not** a free-standing Cedar resource entity.
- This draft forbids all writes even for Admin. CAMCP-62 must implement independently authenticated, CAS-consumed human approval and a separate reviewed GitHub write target before considering narrower write permits.
- A generated SHA-256 hash supports source comparison, not administrative authenticity or execution permission.
- Official documentation: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-schema-constraints.html ; https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-validate-policies.html ; https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-validation-overview.html
