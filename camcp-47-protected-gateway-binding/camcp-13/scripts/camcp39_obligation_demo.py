"""Offline CAMCP-39 examples; no execution, egress, approval or durable audit."""
import argparse
import json
from pathlib import Path
from src.agent_ii.contracts import AIRoute, PolicyDecision, PolicyEffect, RoutingStatus
from src.agent_ii.obligations import (Obligation, ExecutionContext, VerifiedEvidence,
    authorize_execution, EnforcementDenied)

class SyntheticVerifier:
    """TEST ONLY. Do not deploy. Always separate from protected production adapters."""
    def __init__(self, now, broken=None): self.now,self.broken=now,broken
    def verify(self, obligation, ctx):
        if self.broken == obligation: raise RuntimeError('synthetic source outage')
        return VerifiedEvidence(obligation=obligation, request_id=ctx.request_id,
            policy_version=ctx.policy_version, route=ctx.route,
            operation_digest=ctx.operation_digest, verified_at_epoch=self.now,
            expires_at_epoch=self.now+30, evidence_reference='demo.'+obligation.value)

def run():
    now=1796000000
    context=ExecutionContext(request_id='CAMCP39DEMO01',policy_version='v39',
         organization_policy_digest='a'*64,lineage_digest='b'*64,
         tenant_id='synthetic-tenant',route=AIRoute.COMPANY_ONPREM_LLM,
         tool_name='CAMCPDemo___whoami',operation_digest='c'*64)
    obligations=('AUDIT_DECISION','REDACT_SECRETS','ONPREM_ONLY','PROHIBIT_EXTERNAL_EGRESS','REQUIRE_APPROVAL')
    def decision(effect, obs=obligations, route=AIRoute.COMPANY_ONPREM_LLM):
        return PolicyDecision(policy_version='v39',request_id=context.request_id,
          effect=effect,routing_status=RoutingStatus.SELECTED if route else RoutingStatus.BLOCKED,
          selected_route=route,reason_code='DEMO', obligations=obs,
          considered_routes=(route,) if route else ())
    scenarios=[('restrict_all_verified',decision(PolicyEffect.RESTRICT),SyntheticVerifier(now)),
       ('approval_service_unavailable',decision(PolicyEffect.RESTRICT),SyntheticVerifier(now,Obligation.REQUIRE_APPROVAL)),
       ('deny_never_executes',decision(PolicyEffect.DENY,(),None),SyntheticVerifier(now)),
       ('indeterminate_never_executes',decision(PolicyEffect.INDETERMINATE,(),None),SyntheticVerifier(now)),
       ('missing_audit',decision(PolicyEffect.RESTRICT,('REDACT_SECRETS',)),SyntheticVerifier(now))]
    outcome=[]
    for name, d, verifier in scenarios:
        try:
            authorize_execution(decision=d,context=context,verifier=verifier,now_epoch=now)
            effect='ELIGIBLE_IN_SYNTHETIC_TEST_ONLY'
        except EnforcementDenied: effect='DENY'
        outcome.append({'scenario':name,'result':effect})
    return {'execution_mode':'OFFLINE_SIMULATED', 'live_enforcement_verified':False,
            'live_audit_storage_verified':False,'network_egress_verified':False,
            'approval_service_verified':False,'scenarios':outcome}

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--out',required=True)
    args=parser.parse_args(); report=run(); output=Path(args.out); output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'execution_mode':report['execution_mode'],'scenarios':len(report['scenarios']), 'file':str(output)}))
if __name__=='__main__':main()
