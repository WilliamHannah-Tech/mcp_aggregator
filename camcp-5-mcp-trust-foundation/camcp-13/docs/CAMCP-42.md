# CAMCP-42 — Enterprise Agent II Policy Audit, Egress & Student Defense

> STATUS: OFFLINE SOURCE CHECKPOINT. No AWS deployment, AgentCore ENFORCE validation, egress-blocking or signed independent live review has occurred.

## Learning goals

This final Agent II lab distinguishes (1) authorization decision, (2) tamper-evident policy metadata, (3) actual execution/egress enforcement and (4) independent evidence signing. Passing local Python tests is not proof of an isolated network. Do not invoke privileged agents or sensitive real prompts before all live security gates are closed.

## Architecture and trust boundaries

- CAMCP-24/25 Entra JWT, fresh Graph roles and emergency revocation; CAMCP-29/30/32 interceptor; CAMCP-41 Policy Engine attached to Gateway in LOG_ONLY until approved and canaried in ENFORCE.
- CAMCP-35 versioned policy digests and immutable snapshots; CAMCP-36 authoritative data lineage; CAMCP-37 intersection; CAMCP-38 approved fallback; CAMCP-39 verified obligations; CAMCP-40 independent executor-time reauthorization.
- CAMCP-42 AuditEnvelope has strict, sanitized fields only: HMAC pseudonym references, digests, effect, route, reason, obligation IDs, time and policy version. No JWT, username, prompt, model output, query, secret, raw tenant ID or source document.
- The keyed digest uses a protected 32+ byte salt. Rotate, version and retain access controls. A digest is NOT an immutable durable audit record or a signed assertion. Production requires delivery to an append-only protected log with reliable acknowledgment and retention.
- EgressRule and `plan_egress` are pure preflight validations. They are NOT packet filters and MUST NOT be exposed as executable permissions.

## Seven gates

### Gate 01 — Prerequisite architecture
Review all CAMCP-27–41 deployment gates. Confirm one Gateway, mandatory request interceptor, current role and revocation service, protected targets, authorized queue consumers and independent per-execution obligation checks. If any missing, stop.

### Gate 02 — Versioned provenance and audit
Test deterministic policy and audit digests; reject unexpected fields or raw identity. Configure protected HMAC secret and durable append-only audit destination with AWS-native immutability/retention, least-privilege writer and separate auditor. Verify audit write acknowledgment before dispatch. Never dump prompts, bearer tokens or original classification documents.

### Gate 03 — Routing and egress
Validate E1–E6 optional external, E7 only company-cloud/onprem, E8/E9 only onprem. `plan_egress` is merely an early assertion. Production must configure real isolation: private execution subnet, no accidental NAT/Internet Gateway egress, restrictive IAM model invoke permissions, private endpoints and DNS controls, firewall/endpoint rules, and detection/denial of non-approved destinations. Security groups alone do not provide domain-name allowlisting. AWS model endpoint and on-prem transport authorization must be tested with the actual worker identity and routing configuration. A VPC-only Lambda without NAT may still access private endpoints: verify exact routes and policies. Deny on unavailable network-policy evidence.

### Gate 04 — Positive/negative runtime acceptance
Prove allowed E7 company-cloud and onprem, permitted E9 onprem with genuine obligation evidence, denied E7 external and E8/E9 cloud/external, missing/cross-tenant classification, stale policy digest, unapproved model credentials, forged SQS message, replay, expired approval, direct Lambda bypass, Graph/Dynamo outages and wrong policy engine mode. Simulated HTTP status is not evidence of network isolation: probe actual provider destinations using a controlled test workload and collect VPC Flow Logs, DNS resolver/firewall logs and credential-denial records.

### Gate 05 — Cost and performance
Measure p50/p95/p99 additional latency across Entra signature/JWKS, Graph, Dynamo consistent-read revocation, Cedar evaluation, classification catalog, audit, and model dispatch; track extra failed dependencies and request fan-out. Check AgentCore Gateway/Policy, CloudWatch, DynamoDB, Secrets Manager, Lambda, network endpoints, logs and model usage pricing in the chosen AWS region. Set budget alarms and retention policies. Never invent cost figures without deployed usage measurements.

### Gate 06 — Evidence collection and independent signoff
Generate the 18-gate template: `python -m scripts.camcp42_evidence --mode template --out evidence/camcp42-ledger.json`. Record only safe evidence **references**, never bearer tokens or source documents. Each PASS requires actual cloud trace references and reviewer references. Sign a canonical bundle manifest with a separate reviewer-controlled signing key (e.g. AWS KMS asymmetric signing). Independently verify public key, signature, manifest hash and reviewer authority outside this script; the ledger checker checks only shape. Review: `python -m scripts.camcp42_evidence --mode review --manifest evidence/camcp42-ledger.json --out evidence/camcp42-review.json`. Incomplete evidence deliberately exits 2. A filled ledger cannot certify itself.

### Gate 07 — Architecture defense and handoff
Students defend how a verified user can still be DENIED, why an E9 summary inherits E9, why RESTRICT without audit+egress evidence fails, why LOG_ONLY cannot block, why SQS requires reauthorization, how retry prevents privilege escalation, and how IAM/network prevent forbidden egress even if an agent lies. Attach the graded assessment and reviewer signoff. Keep CAMCP-4 and CAMCP-42 open until independent AWS evidence is present.

## Live evidence matrix

| ID | Requirement |
|---|---|
| L01 | Approved user and known read-only tool executes |
| L02 | Unapproved tool and extra parameters denied |
| L03 | Expired, wrong-issuer, wrong-audience token denied |
| L04 | Removed Entra role denies current request |
| L05 | Dynamo emergency revocation denies |
| L06 | Graph outage fails closed |
| L07 | Dynamo outage fails closed |
| L08 | E7 company-cloud operation allowed when authorized |
| L09 | E7 external invocation refused |
| L10 | E8 cloud/external model traffic blocked |
| L11 | E9 cloud/external model traffic blocked |
| L12 | E9 on-prem model only with actual obligations enforced |
| L13 | Missing classification or lineage fails closed |
| L14 | Unknown/stale provider health and unsafe fallback denied |
| L15 | Actual audit redaction and durable record confirmed |
| L16 | SQS replay, revoked queued employee and direct Lambda bypass denied |
| L17 | Cedar LOG_ONLY/ENFORCE mode promotion and negative canary verified |
| L18 | Independent evidence signature verification and approval |

## IAM and rollback

Separate deployer, Gateway execution, protected model-dispatch, catalog writer, audit writer, emergency-revoke writer and independent reviewer roles. The model-dispatch role has no public network route or broad invoke-model scope. A Lambda permission boundary must prevent direct invocation by unauthorized principals; network policies must apply to every executor and async worker. Only a tightly controlled administrator can change `bedrock-agentcore:UpdateGateway`, or the policy engine can be bypassed by switching ENFORCE to LOG_ONLY. Rollback must never remove interceptor or broaden egress; detach targets or disable execution first. Preserve evidence retention on teardown.

## Interview examination (100 points)

- 20: policy classification, role, tenant and route intersection
- 20: proof of actual egress isolation and IAM constraints
- 15: real audit provenance and revocation/replay evidence
- 15: Cedar LOG_ONLY/ENFORCE and Gateway bypass threat model
- 10: incident response, rollback, cost and latency
- 10: reproducible student live test execution
- 10: independent oral defense and evidence integrity

The source package supports preparation and offline validation only. Production certification requires independent live evidence review.

## Handoff

Further stages: protected provider adapters and real VPC egress, transactional async jobs, a signed policy registry, full E1–E9 Agent II rules in an authoritative enforcement location, Cedar versioned policy compilation and end-to-end security audits. Do not interpret this reference implementation as a live authorization plane.
