# CAMCP-4 Test matrix and security handoff

| Case | Classification / input | Expected |
| --- | --- | --- |
| E7 + external requested, NONE | E7 | DENY |
| E7 + company cloud | E7 | RESTRICT + COMPANY_CLOUD_LLM |
| E8 + external/cloud | E8 | DENY |
| E8 + on-prem available | E8 | RESTRICT + ONPREM_ONLY |
| E9 + on-prem not available | E9 | DENY / NO_VIABLE_ROUTE |
| E9 + explicit external but fallback NEXT_VIABLE | E9 | only on-prem if authorized; never external |
| Unknown tool or capability | any | DENY |
| Role-tool missing | any | DENY |
| RESTRICT obligations not met | any | deny execution |
| INDETERMINATE from external failure | any | deny execution |
| Stale/revoked Entra user | any | deny before Agent II |
| Forged data classification or route metadata | any | trusted adapter rejects; pending live integration |
| Bypass via direct inference endpoint | E8/E9 | network/IAM egress deny; pending live integration |
| SQS replay after revocation | any | deny at worker; pending future stage |

Offline evidence MUST include `mode=OFFLINE_SIMULATED`; do not mark any live gate PASS using mock providers.
