# CAMCP-33 — Live Gateway Security & Resilience Acceptance

**Gate status:** OFFLINE SOURCE PREPARED — AWS and Microsoft Entra live acceptance NOT RUN.

## Purpose for students
This is a practical security examination, not another deployment exercise. Students must prove that the Central MCP's *complete* security boundary works: **Entra identity → AgentCore JWT → mandatory interceptor → current entitlements → emergency deny → exact tool policy → GatewayTarget Lambda**. Show evidence for both acceptance and rejection, describe failure modes, and use repeatable tests. The next CAMCP-34 story will consolidate grading and operator defense.

## Hard prerequisites
- CAMCP-20/21: Entra Gateway API, role assignments and consent are verified in the approved tenant.
- CAMCP-22: PKCE test client obtains a real token for CAMCP Gateway API. No Microsoft Graph token substitution.
- CAMCP-27: deployed Gateway has expected tenant issuer, API audience, `MCP.Access` scope; negative auth already proven.
- CAMCP-28: demo Lambda exists, strict `{}` input, limited role and logs.
- CAMCP-29: one mandatory REQUEST interceptor deployed with passRequestHeaders=true; interceptor output and errors fail closed; secrets never logged.
- CAMCP-30: Graph permissions/role lookup and DynamoDB emergency-deny store work in AWS; verify consistent reads on every request.
- CAMCP-31: exactly one demo GatewayTarget, narrow invocation grant, no other attached targets.
- CAMCP-32: tool policy explicitly enabled, known two tool names only, denied operation metric configured.
- Independent security reviewer approves Lambda direct-invoke and queued-event bypass controls **before making tools available to ordinary employees**. This lab's read-only Lambda does not make the infrastructure automatically safe for future write-capable tools.

## Gate 01 — Local acceptance and offline evidence
From extracted `camcp-13` directory:

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m scripts.camcp33_acceptance --mode offline --out evidence/camcp33-offline.json
```

Observe `mode=OFFLINE_SIMULATED`, `live_end_to_end_passed=false`. These are local simulations only. The test runner does not create AWS resources.

## Gate 02 — Live AWS metadata inspection (read-only)
Use the *approved* development credentials with the expected account ID, Region and Gateway identifier:

```bash
python -m scripts.camcp33_acceptance --mode inspect \
  --account 123456789012 --region us-east-1 \
  --profile camcp-dev --gateway-id ACTUAL_GATEWAY_ID \
  --tenant-id REAL_TENANT_GUID --api-client-id REAL_API_GUID \
  --out evidence/camcp33-aws-inspection.json
```

The script refuses mismatched STS account and checks Gateway READY, MCP, CUSTOM_JWT, scope, exact tenant-specific OIDC discovery URL, exact Gateway API audience, approved HTTPS domain, exactly one interceptor and exactly one CAMCPDemo target. Review the *actual* interceptor Lambda configuration, `passRequestHeaders`, presence of CAMCP-30/32 feature flags, IAM policies, and complete Lambda ARNs separately; metadata checks alone **cannot** prove working enforcement.

## Gate 03 — Live HTTP missing-token and malformed-token probes
Use only the approved HTTPS Gateway URL from `get_gateway`:

```bash
python -m scripts.camcp33_acceptance --mode probe \
  --gateway-url 'https://ACTUAL.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp' \
  --region us-east-1 --out evidence/camcp33-negative-http.json
```

The harness sends `tools/list` with no bearer and with a constant malformed JWT. Both are expected to return HTTP 401. It refuses redirects and destinations outside the regional AgentCore HTTPS domain; no response bodies or Authorization headers are saved. If a provider returns 403 instead, record the actual outcome and confirm documented Gateway behavior instead of weakening test assertions silently.

## Gate 04 — Positive Entra PKCE and demonstration calls
Sign in with the approved CAMCP-22 client. Provide token to the process through an approved non-logged stdin channel (e.g., secure secret injection), **never type it in terminal history, pass it as CLI argument, paste it into documentation, or store it in evidence**.

```bash
# Example only: supply a bearer through a protected stdin channel.
python -m scripts.camcp33_acceptance --mode probe \
  --gateway-url 'https://ACTUAL.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp' \
  --region us-east-1 --token-stdin --execute-demo-tools \
  --out evidence/camcp33-positive-http.json
```

The harness initializes MCP, expects the exact `CAMCPDemo___whoami` and `CAMCPDemo___gateway_status` tools, invokes only those two tools with `{}`, and saves only statuses / success booleans. **Protocol note:** JSON streaming/SSE response framing and session semantics vary by client/server version; this limited stdlib harness expects simple JSON responses and may need a version-matched MCP SDK client. A failed JSON parser is an INCONCLUSIVE test, not proof the Gateway is insecure. Verify token audience and roles using a **trusted** server-side check; locally decoded claims are not authentication evidence.

## Gate 05 — Live negative identity tests (security reviewer supervised)
Generate distinct **real** Entra tokens using controlled test registrations/identities. A forged local JWT does not prove that a deployed Gateway validates tenant or audience. Negative cases: missing token, malformed bearer, wrong tenant and issuer, wrong API audience, expired/not-yet-valid token, missing `MCP.Access`, unapproved `azp`, missing app role, app-only identity in a delegated flow. Some cases cannot be minted in the approved tenant without separate test clients; record NOT TESTED rather than inventing evidence. Test discovery and tool invocation independently.

## Gate 06 — Current roles and emergency revocation
With a signed still-valid PKCE token and verified `MCP_Developer`, remove assignment in Entra; measure time from Graph-visible removal to first denied operation. Graph propagation is eventually consistent; 30-second local cache is **not** an end-to-end revocation SLA. Restore the role only with approval. Independently, set `revoked=true` via the CAMCP-30 privileged operator path, measure write acknowledgment to first denial using the same token, and prove that a different tenant user remains unaffected. No direct-write privilege for agent execution role.

## Gate 07 — Dependency failures and isolation
Using a disposable dev environment and approved controls, fail Microsoft Graph assignment lookup or deny its permission; verify authorization denies. Simulate DynamoDB revocation-read error; verify fail closed. Do **not** deliberately break shared enterprise services. Verify an unprivileged same-account IAM identity cannot invoke demo Lambda (and interceptor) directly; a missing resource policy is insufficient to guarantee this. Document known admin paths and SCP/permission boundary exceptions.

## Gate 08 — Asynchronous replay and cross-boundary controls
CAMCP-17 SQS/EventBridge does **not** automatically enforce Gateway authorization. Inject a harmless, synthetic message containing fake `verified_principal`/`roles` fields into a disposable test queue with explicit permission: the worker must not perform a privileged side effect. If the async worker is not yet enforcing its own role checks, mark **BLOCKED**, do not claim replay resistance. For later real tools, each queued action must carry a correlation reference and be independently reauthorized at execution time, without storing a raw Entra bearer token in the queue.

## Gate 09 — Logs, metrics and redaction
Check CloudWatch for interceptor `ALLOW`/`DENY` metadata, the CAMCP/Authorization `DemoToolDenied` metric, event counts and any configured alarms. Validate no JWTs, refresh tokens, Authorization headers, graph payloads, user names or tool arguments appear in logs. Record only sanitized generated request IDs, anonymized scenario IDs, expected/observed status and time intervals. Confirm retention settings.

## Gate 10 — Final certification, cleanup, handoff
Deliver a one-page architecture decision record, AWS CloudFormation/iam metadata evidence, 2 successful tool invocations, 8+ denied scenarios, emergency kill-switch demonstration, outage deny, unprivileged IAM negative test, sanitized metrics, and security-review notes. Operator signs off before Jira moves to Done. Disable test identities/credentials, remove emergency deny records only by authorized operator, and detach demo targets when required. Never delete retained security data casually.

### Mandatory pass/fail matrix (live)
| ID | Scenario | Expected | Evidence | State |
|---|---|---|---|---|
| L01 | Trusted PKCE `tools/list` | Exact two demo tools | MCP JSON-RPC response summary | NOT RUN |
| L02 | Trusted `whoami` | Success, no identity leaks | Status/sanitized response summary | NOT RUN |
| L03 | Trusted `gateway_status` | Success | Status summary | NOT RUN |
| L04 | No token | Reject | HTTP status | NOT RUN |
| L05 | Forged/expired token | Reject | HTTP status | NOT RUN |
| L06 | Wrong tenant/audience/scope | Reject | Separate test identities | NOT RUN |
| L07 | Unapproved azp | Reject | Interceptor audit | NOT RUN |
| L08 | No application role | Reject | Interceptor audit | NOT RUN |
| L09 | Unknown or write tool | Reject | JSON-RPC/CloudWatch | NOT RUN |
| L10 | Extra tool arguments | Reject | JSON-RPC/CloudWatch | NOT RUN |
| L11 | Current role removed | Reject after observed Graph change | Timed sanitized evidence | NOT RUN |
| L12 | Emergency DynamoDB deny | Reject on next consistent read | Write/deny timing | NOT RUN |
| L13 | Graph outage | Fail closed | Sanitized logs | NOT RUN |
| L14 | DynamoDB outage | Fail closed | Sanitized logs | NOT RUN |
| L15 | Unauthorized direct Lambda invoke | AWS deny | IAM test evidence | NOT RUN |
| L16 | Async forged principal replay | No privileged side effects | Queue/test evidence | BLOCKED until async authorization |
| L17 | Metrics/redaction | Deny count, no credentials | CloudWatch samples | NOT RUN |
| L18 | Reviewer-approved teardown | Safe restoration | Operator signoff | NOT RUN |

### IAM and risk briefing
- AWS operator identity requires read-only Bedrock AgentCore, IAM and Lambda inspections, plus restricted privileged deployment permissions for CDK under independent authorization.
- AgentCore Gateway service role invokes only the demo Lambda; Gateway request-interceptor Lambda has Graph credential secret read plus strictly scoped DynamoDB GetItem; revocation writes are separate operator-only.
- Microsoft Graph Directory.Read.All is broad; require an explicit security approval and consider a curated entitlement service.
- No real GitHub MCP tool is connected; this test validates only two read-only tools. Agent II/Cedar and downstream OAuth will provide later authorization stages.

### Interview defense
Ask the student to trace a single request end to end, explain why a valid signed token does not survive role revocation, contrast Graph eventual consistency with DynamoDB strongly consistent emergency deny, explain direct Lambda IAM bypass and queued work replay, and identify the limitations of the current demo policy. Give highest marks for demonstrable **denial evidence** and honest descriptions of untested controls.
