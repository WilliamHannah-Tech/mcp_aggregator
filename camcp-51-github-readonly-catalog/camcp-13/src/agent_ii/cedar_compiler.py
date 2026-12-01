"""CAMCP-41: narrow Cedar contract for the first two MCP demo actions.

This compiler does not replace CAMCP-29/30/32 identity and entitlement checks,
CAMCP-39 obligations, or CAMCP-40 protected execution. Real Cedar syntax and
schema conformance must be checked by the AWS AgentCore validation service.
"""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import re

DEMO_ACTIONS = ('CAMCPDemo___whoami', 'CAMCPDemo___gateway_status')
_GW_ARN = re.compile(r'^arn:(aws|aws-us-gov|aws-cn):bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:gateway/[A-Za-z0-9_-]+$')


class CedarContractError(ValueError):
    pass


@dataclass(frozen=True)
class CedarPlan:
    gateway_arn: str
    statement: str
    sha256: str
    actions: tuple[str, ...]
    schema_validated_live: bool = False
    engine_enforced_live: bool = False


def compile_demo_readonly(gateway_arn: str, *, allow_cdk_token: bool = False) -> CedarPlan:
    """Produce exact-action OAuth-user allowlist; implicit deny for all else.

    No client/role claims here: Entra azp/current roles/revoke are checked by
    the mandatory CAMCP-29/30 interceptor, not by untrusted Cedar input tags.
    """
    if not isinstance(gateway_arn, str) or (not _GW_ARN.fullmatch(gateway_arn) and not (allow_cdk_token and gateway_arn.startswith('arn:') and '${Token[' in gateway_arn)):
        raise CedarContractError('Expected exact AgentCore gateway ARN')
    actions = ',\n        '.join(f'AgentCore::Action::"{a}"' for a in DEMO_ACTIONS)
    statement = (
        'permit(\n'
        '    principal is AgentCore::OAuthUser,\n'
        '    action in [\n        ' + actions + '\n    ],\n'
        '    resource == AgentCore::Gateway::"' + gateway_arn + '"\n'
        ');'
    )
    return CedarPlan(gateway_arn, statement, sha256(statement.encode('utf-8')).hexdigest(), DEMO_ACTIONS)


def guard_policy_configuration(*, attach_target: bool, interceptor: bool,
                               freshness: bool, tool_policy: bool,
                               mode: str, confirmation: str = '',
                               canary_evidence: str = '') -> str:
    """Opt-in gate; evidence string is a review pointer, not a validation proof."""
    if not all((attach_target, interceptor, freshness, tool_policy)):
        raise CedarContractError('Cedar attachment requires protected demo target, interceptor, freshness and exact tool policy')
    if mode not in ('LOG_ONLY', 'ENFORCE'):
        raise CedarContractError('Invalid policy engine mode')
    if mode == 'ENFORCE':
        if confirmation != 'CAMCP-41-ENFORCE-REVIEWED' or not isinstance(canary_evidence, str) or not canary_evidence.startswith('reviewed:') or len(canary_evidence) < 18:
            raise CedarContractError('ENFORCE requires explicit independent canary review reference')
    return mode


def cfn_policy_properties(engine_id: object, statement: str) -> dict:
    if not isinstance(statement, str) or len(statement) < 35 or len(statement) > 10000:
        raise CedarContractError('Invalid Cedar statement length')
    return {
        'Name': 'CAMCPDemoReadOnly',
        'PolicyEngineId': engine_id,
        'Description': 'CAMCP-41: exact two read-only tools; interceptor independently enforces identity and current entitlement',
        'Definition': {'Cedar': {'Statement': statement}},
        'EnforcementMode': 'ACTIVE',
        'ValidationMode': 'FAIL_ON_ANY_FINDINGS',
    }
