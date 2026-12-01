"""CAMCP-93 defense-in-depth offline classification tests."""
import unittest
from pydantic import ValidationError
from src.egress_boundary import (EgressDenied, EgressIntent, EgressStep, TrustedRoute,
    ProtectedEgressPolicy, review_egress, lambda_handler)
NOW=1900000000

def make(*, label='E7',inherited=(),zone='COMPANY_CLOUD',sink='MODEL', **override):
    step=EgressStep(step_ref='Step_001',sink=sink,target_ref='Model_001',intended_zone=zone)
    route=TrustedRoute(step_ref=step.step_ref,sink=sink,target_ref=step.target_ref,zone=zone,
        policy_revision=7,readonly=True,registered=True,attested_location=True,
        network_egress_guard=True,no_unapproved_forwarding=True)
    data=dict(operation_ref='Operation_001',trace_sha256='a'*64,tenant_sha256='b'*64,
        principal_sha256='c'*64,source_sha256='d'*64,source_label=label,
        inherited_labels=tuple(inherited),policy_revision=7,observed_epoch=NOW,
        classification_authority_valid=True,inherited_provenance_verified=True,
        employee_authorized=True,delegated_consent_current=True,cedar_enforce=True,
        cedar_permit=True,broker_user_bound=True,direct_mcp_bypass_blocked=True,
        revoked=False,dependencies_healthy=True,routes=(route,))
    data.update(override)
    return EgressIntent(operation_ref='Operation_001',trace_sha256='a'*64,proposed=(step,)),ProtectedEgressPolicy(**data)

def review(**kw):
    i,p=make(**kw);return review_egress(i,p,now_epoch=NOW)

class Tests(unittest.TestCase):
    def test_safe_e7_cloud(self):self.assertEqual(review().effective_label,'E7')
    def test_safe_e7_onprem(self):self.assertEqual(review(zone='ONPREM').effective_label,'E7')
    def test_e7_external(self):
        with self.assertRaises(EgressDenied):review(zone='EXTERNAL')
    def test_e8_onprem(self):self.assertEqual(review(label='E8',zone='ONPREM').effective_label,'E8')
    def test_e9_onprem(self):self.assertEqual(review(label='E9',zone='ONPREM').effective_label,'E9')
    def test_e8_cloud(self):
        with self.assertRaises(EgressDenied):review(label='E8')
    def test_e9_cloud(self):
        with self.assertRaises(EgressDenied):review(label='E9')
    def test_e8_external(self):
        with self.assertRaises(EgressDenied):review(label='E8',zone='EXTERNAL')
    def test_e9_external(self):
        with self.assertRaises(EgressDenied):review(label='E9',zone='EXTERNAL')
    def test_inherited_e9(self):
        with self.assertRaises(EgressDenied):review(label='E1',inherited=('E9',))
    def test_inherited_e8(self):
        with self.assertRaises(EgressDenied):review(label='E2',inherited=('E8',))
    def test_inherited_e7(self):
        with self.assertRaises(EgressDenied):review(label='E1',inherited=('E7',),zone='EXTERNAL')
    def test_inherited_max(self):self.assertEqual(review(label='E3',inherited=('E8','E7'),zone='ONPREM').effective_label,'E8')
    def test_low_external_structural(self):self.assertEqual(review(label='E6',zone='EXTERNAL').effective_label,'E6')
    def test_provenance_disabled(self):
        with self.assertRaises(EgressDenied):review(inherited_provenance_verified=False)
    def test_authority_disabled(self):
        with self.assertRaises(EgressDenied):review(classification_authority_valid=False)
    def test_unapproved_principal(self):
        with self.assertRaises(EgressDenied):review(employee_authorized=False)
    def test_consent_revoked(self):
        with self.assertRaises(EgressDenied):review(delegated_consent_current=False)
    def test_cedar_logonly(self):
        with self.assertRaises(EgressDenied):review(cedar_enforce=False)
    def test_cedar_denied(self):
        with self.assertRaises(EgressDenied):review(cedar_permit=False)
    def test_broker_unbound(self):
        with self.assertRaises(EgressDenied):review(broker_user_bound=False)
    def test_bypass(self):
        with self.assertRaises(EgressDenied):review(direct_mcp_bypass_blocked=False)
    def test_revoked(self):
        with self.assertRaises(EgressDenied):review(revoked=True)
    def test_dependency_fail(self):
        with self.assertRaises(EgressDenied):review(dependencies_healthy=False)
    def test_stale(self):
        with self.assertRaises(EgressDenied):review(observed_epoch=NOW-6)
    def test_future(self):
        with self.assertRaises(EgressDenied):review(observed_epoch=NOW+1)
    def test_bool_time(self):
        i,p=make()
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=True)
    def test_operation_swap(self):
        i,p=make(operation_ref='Operation_777')
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_trace_swap(self):
        i,p=make(trace_sha256='0'*64)
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_unknown_label(self):
        with self.assertRaises(ValidationError):make(label='E10')
    def test_unknown_zone(self):
        with self.assertRaises(ValidationError):make(zone='REGION-OTHER')
    def test_untrusted_labels(self):
        i,_=make()
        with self.assertRaises(ValidationError):EgressIntent.model_validate({**i.model_dump(),'override_classification':'E1'})
    def test_hidden_intent_fields(self):
        i,p=make()
        with self.assertRaises(EgressDenied):review_egress(i.model_copy(update={'admin':True}),p,now_epoch=NOW)
    def test_hidden_protected_fields(self):
        i,p=make()
        with self.assertRaises(EgressDenied):review_egress(i,p.model_copy(update={'skip':True}),now_epoch=NOW)
    def test_hidden_step_fields(self):
        i,p=make();i=i.model_copy(update={'proposed':(i.proposed[0].model_copy(update={'admin':True}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_hidden_route_fields(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'override':True}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_unregistered(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'registered':False}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_location_not_attested(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'attested_location':False}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_guard_off(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'network_egress_guard':False}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_forwarding(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'no_unapproved_forwarding':False}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_write(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'readonly':False}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_policy_revision_drift(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'policy_revision':8}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_route_target_swap(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'target_ref':'Target_other'}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_zone_swap(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'zone':'ONPREM'}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_sink_swap(self):
        i,p=make();p=p.model_copy(update={'routes':(p.routes[0].model_copy(update={'sink':'MCP'}),)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_empty_routes(self):
        with self.assertRaises(ValidationError):make(routes=())
    def test_more_than_twelve(self):
        i,p=make();steps=tuple(i.proposed[0].model_copy(update={'step_ref':f'Step_{n:03d}'}) for n in range(13))
        with self.assertRaises(ValidationError):EgressIntent(operation_ref=i.operation_ref,trace_sha256=i.trace_sha256,proposed=steps)
    def test_duplicate_steps(self):
        i,p=make()
        with self.assertRaises(ValidationError):EgressIntent(operation_ref=i.operation_ref,trace_sha256=i.trace_sha256,proposed=i.proposed*2)
    def test_multi_hop_e8_fail_all(self):
        i,p=make(label='E8',zone='ONPREM')
        st=i.proposed[0].model_copy(update={'step_ref':'Step_002','sink':'FALLBACK','target_ref':'External_001','intended_zone':'EXTERNAL'})
        rt=p.routes[0].model_copy(update={'step_ref':'Step_002','sink':'FALLBACK','target_ref':'External_001','zone':'EXTERNAL'})
        i=i.model_copy(update={'proposed':i.proposed+(st,)})
        p=p.model_copy(update={'routes':p.routes+(rt,)})
        with self.assertRaises(EgressDenied):review_egress(i,p,now_epoch=NOW)
    def test_multi_hop_safe(self):
        i,p=make(label='E9',zone='ONPREM')
        st=i.proposed[0].model_copy(update={'step_ref':'Step_002','sink':'QUEUE','target_ref':'Queue_001'})
        rt=p.routes[0].model_copy(update={'step_ref':'Step_002','sink':'QUEUE','target_ref':'Queue_001'})
        i=i.model_copy(update={'proposed':i.proposed+(st,)})
        p=p.model_copy(update={'routes':p.routes+(rt,)})
        self.assertEqual(len(review_egress(i,p,now_epoch=NOW).steps),2)
    def test_no_secrets(self):
        t=review().model_dump_json()
        for word in ('principal_sha256','tenant_sha256','bearer','prompt','credential'):
            self.assertNotIn(word,t)
    def test_not_execution(self):
        r=review()
        self.assertFalse(any((r.execution_permitted,r.live_classification_verified,r.network_egress_verified,r.real_mcp_dispatched,r.provider_invoked,r.production_certified)))
    def test_deterministic(self):self.assertEqual(review().review_sha256,review().review_sha256)
    def test_digest_changes_on_sink(self):self.assertNotEqual(review().review_sha256,review(sink='MCP').review_sha256)
    def test_deny_lambda(self):self.assertEqual(lambda_handler({},None)['decision'],'DENIED')

# Additional per-sink / per-classification matrix tests.
def _make_matrix_test(sink, level, zone, accepted):
    def test(self):
        if accepted:
            self.assertEqual(review(sink=sink,label=level,zone=zone).effective_label,level)
        else:
            with self.assertRaises(EgressDenied):review(sink=sink,label=level,zone=zone)
    return test
for _sink in ('MODEL','MCP','STORAGE','LOG','QUEUE','EXPORT','CACHE','TELEMETRY','FALLBACK'):
    for _level,_zone,_accepted in [('E7','COMPANY_CLOUD',True),('E7','EXTERNAL',False),('E8','ONPREM',True),('E8','COMPANY_CLOUD',False),('E9','ONPREM',True),('E9','EXTERNAL',False)]:
        setattr(Tests,f'test_matrix_{_sink}_{_level}_{_zone}',_make_matrix_test(_sink,_level,_zone,_accepted))

if __name__=='__main__':unittest.main()
