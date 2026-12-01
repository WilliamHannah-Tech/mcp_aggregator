"""CAMCP-38 offline inference routing demonstration: never calls a model."""
import argparse
import json
from pathlib import Path
from src.agent_ii.contracts import AIRoute, DataClassification, FallbackStrategy
from src.agent_ii.routing import ProviderState
from tests.test_camcp38_routing import TestRouting38


def generate():
    f=TestRouting38('test_e7_onprem_default')
    f.setUp()
    scenarios=[]
    examples=[
        ('e7-primary', DataClassification.E7, f.health, frozenset(), f.intent),
        ('e7-onprem-down', DataClassification.E7,
         f.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE}), frozenset(), f.intent),
        ('e7-retry-after-failure', DataClassification.E7, f.health,
         frozenset({AIRoute.COMPANY_ONPREM_LLM}), f.intent),
        ('e8-onprem-down', DataClassification.E8,
         f.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE}), frozenset(), f.intent),
        ('e9-onprem-down', DataClassification.E9,
         f.mkhealth(**{AIRoute.COMPANY_ONPREM_LLM:ProviderState.UNAVAILABLE}), frozenset(), f.intent),
        ('e9-failed-onprem', DataClassification.E9, f.health,
         frozenset({AIRoute.COMPANY_ONPREM_LLM}), f.intent),
        ('e7-fallback-disabled', DataClassification.E7, f.health,
         frozenset({AIRoute.COMPANY_ONPREM_LLM}),
         f.intent.model_copy(update={'fallback':FallbackStrategy.NONE})),
    ]
    for name,label,health,failed,intent in examples:
        p=f.run_plan(intent=intent,classification=f.classify(label),health=health,failed_routes=failed)
        scenarios.append({'scenario':name,'data_classification':label.value,
                          'selected_route':p.decision.selected_route.value if p.decision.selected_route else None,
                          'effect':p.decision.effect.value,'reason':p.decision.reason_code,
                          'eligible_routes':[r.value for r in p.eligible_routes],
                          'failed_routes':[r.value for r in p.failed_routes],
                          'actual_model_invocation':False,'obligations_enforced':False})
    return {'execution_mode':'OFFLINE_SIMULATED','live_gateway_tested':False,
            'live_inference_tested':False,'live_provider_health_tested':False,
            'classification_catalog_tested':False,'model_egress_verified':False,
            'scenarios':scenarios}


def main():
    p=argparse.ArgumentParser(description='CAMCP-38 synthetic inference fallback scenarios')
    p.add_argument('--out');args=p.parse_args();report=generate()
    expected={'e7-primary':'COMPANY_ONPREM_LLM','e7-onprem-down':'COMPANY_CLOUD_LLM',
              'e7-retry-after-failure':'COMPANY_CLOUD_LLM','e8-onprem-down':None,
              'e9-onprem-down':None,'e9-failed-onprem':None,'e7-fallback-disabled':None}
    if any(s['selected_route']!=expected[s['scenario']] for s in report['scenarios']):
        raise SystemExit('Unexpected routing decision')
    rendered=json.dumps(report,indent=2,sort_keys=True)+'\n'
    if args.out:
        out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(rendered)
    print(rendered)
if __name__=='__main__': main()
