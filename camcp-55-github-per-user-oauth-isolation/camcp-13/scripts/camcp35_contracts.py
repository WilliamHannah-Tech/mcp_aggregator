"""Offline-only Agent II schema export / trusted-boundary demonstration."""
import argparse
import json
from pathlib import Path
from src.agent_ii.contract_boundary import (
    CONTRACT_VERSION, DecisionWireV1, TrustedProviderSnapshot,
    UntrustedToolIntent, policy_digest,
)
from src.agent_ii.contracts import OrganizationPolicy, PolicyRequest


def generate(root: Path) -> dict:
    policy = OrganizationPolicy.model_validate_json((root/'config/agent_ii.example.json').read_text())
    return {
        'execution_mode': 'OFFLINE_SCHEMA_ONLY',
        'contract_version': CONTRACT_VERSION,
        'trusted_identity_verified_live': False,
        'classification_provenance_verified_live': False,
        'gateway_policy_enforced_live': False,
        'organization_policy_sha256': policy_digest(policy),
        'schemas': {
            'untrusted_tool_intent': UntrustedToolIntent.model_json_schema(),
            'trusted_provider_snapshot': TrustedProviderSnapshot.model_json_schema(),
            'policy_request_internal': PolicyRequest.model_json_schema(),
            'organization_policy': OrganizationPolicy.model_json_schema(),
            'decision_wire_v1': DecisionWireV1.model_json_schema(),
        },
    }


def main():
    ap=argparse.ArgumentParser(description='CAMCP-35 offline schema export (no AWS or Graph calls)')
    ap.add_argument('--out', required=True)
    args=ap.parse_args()
    root=Path(__file__).resolve().parents[1]
    target=Path(args.out)
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(generate(root),indent=2,sort_keys=True)+'\n')
    print('CAMCP-35 OFFLINE_SCHEMA_ONLY; no trusted identity or AWS enforcement validated')

if __name__=='__main__':main()
