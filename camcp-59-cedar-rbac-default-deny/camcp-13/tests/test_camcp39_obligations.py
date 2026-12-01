import unittest
from src.agent_ii.contracts import AIRoute, PolicyDecision, PolicyEffect, RoutingStatus
from src.agent_ii.obligations import *
from scripts.camcp39_obligation_demo import run

NOW=1796000000
OB=('AUDIT_DECISION','REDACT_SECRETS','ONPREM_ONLY','PROHIBIT_EXTERNAL_EGRESS','REQUIRE_APPROVAL')

def context(**kw):
    d=dict(request_id='TESTREQ0001',policy_version='p1',organization_policy_digest='a'*64,
      lineage_digest='b'*64,tenant_id='tenant',route=AIRoute.COMPANY_ONPREM_LLM,
      tool_name='demo___whoami',operation_digest='c'*64)
    d.update(kw);return ExecutionContext(**d)

def decision(effect=PolicyEffect.RESTRICT,obs=OB,route=AIRoute.COMPANY_ONPREM_LLM,**kw):
    d=dict(policy_version='p1',request_id='TESTREQ0001',effect=effect,
       routing_status=RoutingStatus.SELECTED if route else RoutingStatus.BLOCKED,
       selected_route=route,reason_code='VALID',obligations=obs,
       considered_routes=(route,) if route else ())
    d.update(kw);return PolicyDecision(**d)

class Verifier:
    def __init__(self,mode=None):self.mode=mode;self.calls=[]
    def verify(self, obligation, ctx):
        self.calls.append(obligation)
        if self.mode=='outage':raise RuntimeError('failed')
        data=dict(obligation=obligation,request_id=ctx.request_id,policy_version=ctx.policy_version,
           route=ctx.route,operation_digest=ctx.operation_digest,verified_at_epoch=NOW,
           expires_at_epoch=NOW+30,evidence_reference='ref.'+obligation.value)
        if self.mode=='request':data['request_id']='WRONGREQ'
        if self.mode=='route':data['route']=AIRoute.COMPANY_CLOUD_LLM
        if self.mode=='operation':data['operation_digest']='f'*64
        if self.mode=='policy':data['policy_version']='old'
        if self.mode=='expired':data['expires_at_epoch']=NOW
        if self.mode=='future':data['verified_at_epoch']=NOW+1
        if self.mode=='stale':data['verified_at_epoch']=NOW-61;data['expires_at_epoch']=NOW+30
        if self.mode=='wrong_obligation':data['obligation']=Obligation.AUDIT_DECISION
        if self.mode=='duplicate':data['evidence_reference']='same.ref'
        if self.mode=='bad_type':return {'verified':True,**data}
        return VerifiedEvidence(**data)

class ObligationTests(unittest.TestCase):
    def execute(self,d=None,c=None,v=None,now=NOW):
        return authorize_execution(decision=d or decision(),context=c or context(),verifier=v or Verifier(),now_epoch=now)
    def test_valid_restrict(self):
        result=self.execute();self.assertEqual(len(result.evidence_refs),5)
    def test_valid_allow_with_audit(self):
        self.assertEqual(self.execute(decision(effect=PolicyEffect.ALLOW,obs=('AUDIT_DECISION',))).route,AIRoute.COMPANY_ONPREM_LLM)
    def test_explicit_deny(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(PolicyEffect.DENY,(),None))
    def test_indeterminate(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(PolicyEffect.INDETERMINATE,(),None))
    def test_no_audit(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(obs=('REDACT_SECRETS',)))
    def test_missing_obligation(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(obs=()))
    def test_unknown_obligation(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(obs=('AUDIT_DECISION','FAKE_APPROVAL')))
    def test_route_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(c=context(route=AIRoute.COMPANY_CLOUD_LLM))
    def test_request_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(c=context(request_id='DIFFERENTREQ'))
    def test_policy_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(c=context(policy_version='p2'))
    def test_non_onprem_enforcement(self):
        with self.assertRaises(EnforcementDenied):self.execute(decision(route=AIRoute.COMPANY_CLOUD_LLM))
    def test_company_only_external_denied(self):
        d=decision(obs=('AUDIT_DECISION','COMPANY_INFERENCE_ONLY'),route=AIRoute.EXTERNAL_FM)
        with self.assertRaises(EnforcementDenied):self.execute(d,c=context(route=AIRoute.EXTERNAL_FM))
    def test_outage(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('outage'))
    def test_request_evidence_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('request'))
    def test_route_evidence_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('route'))
    def test_operation_evidence_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('operation'))
    def test_policy_evidence_mismatch(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('policy'))
    def test_expired_evidence(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('expired'))
    def test_future_evidence(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('future'))
    def test_stale_evidence(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('stale'))
    def test_wrong_obligation(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('wrong_obligation'))
    def test_duplicate_evidence_reference(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('duplicate'))
    def test_dict_evidence_rejected(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=Verifier('bad_type'))
    def test_invalid_now(self):
        with self.assertRaises(EnforcementDenied):self.execute(now=0)
    def test_no_verifier(self):
        with self.assertRaises(EnforcementDenied):self.execute(v=object())
    def test_decision_dict_not_accepted(self):
        with self.assertRaises(EnforcementDenied):self.execute(d=decision().model_dump())
    def test_context_dict_not_accepted(self):
        with self.assertRaises(EnforcementDenied):self.execute(c=context().model_dump())
    def test_verifier_called_for_all_obligations(self):
        v=Verifier();self.execute(v=v);self.assertEqual([x.value for x in v.calls],list(OB))
    def test_no_call_on_denial(self):
        v=Verifier()
        with self.assertRaises(EnforcementDenied):self.execute(decision(PolicyEffect.DENY,(),None),v=v)
        self.assertEqual(v.calls,[])
    def test_untrusted_fields_rejected(self):
        with self.assertRaises(Exception):context(approval='yes')
    def test_demo_modes(self):
        demo=run();self.assertEqual(demo['execution_mode'],'OFFLINE_SIMULATED');self.assertEqual(len(demo['scenarios']),5)
        self.assertEqual(demo['scenarios'][0]['result'],'ELIGIBLE_IN_SYNTHETIC_TEST_ONLY')
        self.assertTrue(all(x['result']=='DENY' for x in demo['scenarios'][1:]))

if __name__=='__main__':unittest.main()
