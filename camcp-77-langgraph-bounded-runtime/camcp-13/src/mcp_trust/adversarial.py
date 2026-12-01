"""CAMCP-49 synthetic failure injection: cannot verify AWS, OAuth, IAM or egress."""
from __future__ import annotations
from typing import Callable
from src.mcp_trust.registry import GrantMode, TargetRecord, TrustDenied, TrustState
from src.mcp_trust.contract_v1 import build_contract
from src.mcp_trust.gateway_binding import ApprovedGatewayBinding
from src.mcp_trust.principal_isolation import (
    CurrentPrincipal, CredentialAssociation, DownstreamIntent, plan_isolated_call)

# Fixture-only synthetic sources; never loaded into a production executor.
from tests.test_camcp48_isolation import Source, INTENT, PRINCIPAL, ASSOC, REC, BIND, GW

INJECTED = (
    'approved_read_only','wrong_audience','scope_escalation','expired_consent',
    'revoked_current_user','disabled_target','credential_broker_outage',
    'cross_tenant','cross_user','registry_outage','emergency_revoked',
    'stale_revision','delegated_to_service_fallback','wrong_provider',
    'stale_entitlement','missing_current_role','retry_after_revocation',
    'target_binding_outage','expired_credential','unknown_target',
)

def run_offline() -> dict:
    cases=[]
    for name in INJECTED:
        source=Source()
        intent=INTENT
        now=2000
        if name=='wrong_audience': source.association=CredentialAssociation(**(ASSOC|{'audience':'https://evil.example.com/mcp'}))
        elif name=='scope_escalation':intent=DownstreamIntent(target_id='github_mcp',operation_ref='operation_1234567',requested_scopes=('repo',))
        elif name=='expired_consent':source.association=CredentialAssociation(**(ASSOC|{'consent_current':False}))
        elif name=='revoked_current_user':source.principal=CurrentPrincipal(**(PRINCIPAL|{'currently_authorized':False}))
        elif name=='disabled_target':source.contract=build_contract(TargetRecord(**(REC|{'state':TrustState.DISABLED})),approval_ticket='SEC-1048',approval_actor_ref='admin_1234')
        elif name=='credential_broker_outage':source.credential_association=lambda **kw: (_ for _ in ()).throw(ConnectionError('redacted'))
        elif name=='cross_tenant':source.association=CredentialAssociation(**(ASSOC|{'tenant_id':'tenant_999'}))
        elif name=='cross_user':source.association=CredentialAssociation(**(ASSOC|{'principal_id':'subject_other'}))
        elif name=='registry_outage':source.current_contract=lambda **kw: (_ for _ in ()).throw(ConnectionError('redacted'))
        elif name=='emergency_revoked':source.principal=CurrentPrincipal(**(PRINCIPAL|{'emergency_revoked':True}))
        elif name=='stale_revision':source.association=CredentialAssociation(**(ASSOC|{'registry_revision':2}))
        elif name=='delegated_to_service_fallback':source.association=CredentialAssociation(**(ASSOC|{'grant':GrantMode.SERVICE_OAUTH}))
        elif name=='wrong_provider':source.association=CredentialAssociation(**(ASSOC|{'credential_provider_arn':ASSOC['credential_provider_arn'].replace('github-main','unexpected')}))
        elif name=='stale_entitlement':source.principal=CurrentPrincipal(**(PRINCIPAL|{'authorization_checked_at':1900}))
        elif name=='missing_current_role':source.principal=CurrentPrincipal(**(PRINCIPAL|{'approved_targets':()}))
        elif name=='target_binding_outage':source.approved_binding=lambda **kw: (_ for _ in ()).throw(ConnectionError('redacted'))
        elif name=='expired_credential':source.association=CredentialAssociation(**(ASSOC|{'expires_at':1999}))
        elif name=='unknown_target':intent=DownstreamIntent(target_id='other_mcp',operation_ref='operation_1234567',requested_scopes=('read:user',))
        expected='ELIGIBLE_NONEXECUTABLE_PLAN' if name=='approved_read_only' else 'DENY'
        def attempt() -> str:
            try:
                plan=plan_isolated_call(execution_ref='execution_1234567',intent=intent,source=source,
                    gateway_arn=GW,approved_hosts=frozenset({'github.example.com'}),
                    approved_authorities=frozenset({'security_team'}),now_epoch=now)
                if plan.execution_permitted_by_this_plan or plan.broker_exchange_performed:
                    return 'UNSAFE_EXECUTION'
                return 'ELIGIBLE_NONEXECUTABLE_PLAN'
            except TrustDenied:
                return 'DENY'
        if name=='retry_after_revocation':
            first=attempt()
            source.principal=CurrentPrincipal(**(PRINCIPAL|{'emergency_revoked':True}))
            actual=attempt() if first=='ELIGIBLE_NONEXECUTABLE_PLAN' else 'UNSAFE_EXECUTION'
        else: actual=attempt()
        cases.append({'case':name,'expected':expected,'observed':actual,'status':'PASS' if expected==actual else 'FAIL'})
    return {'story':'CAMCP-49','mode':'OFFLINE_SIMULATED','count':len(cases),
        'passed':sum(c['status']=='PASS' for c in cases),
        'live_aws_tested':False,'live_github_tested':False,'live_entra_tested':False,
        'live_iam_bypass_tested':False,'live_network_redirect_tested':False,
        'actual_downstream_invocations':0,'production_certified':False,'cases':cases}
